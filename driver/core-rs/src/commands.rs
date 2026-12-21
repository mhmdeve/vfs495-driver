//! Port of `vfs495-commands.c`: the command data file parser.
//!
//! Every bound of the C parser is kept: command count, payload and data
//! lengths, phase order, the one known flag, the key field fitting the
//! payload, signed-patch minimum size, the descramble table being a
//! permutation, and the required phases. Error messages and the reported
//! offset (which, as in C, has already advanced past a malformed descramble
//! entry) are identical.

use std::ffi::{c_char, c_int, c_void};

use crate::{
    g_bytes_new, g_bytes_unref, g_file_get_contents, g_free, g_io_error_quark, g_malloc0,
    g_ptr_array_add, g_ptr_array_new_with_free_func, g_ptr_array_unref, g_set_error, gboolean,
    gsize, guint, guint16, guint32, guint8, GBytes, GError, GPtrArray, FALSE,
    G_IO_ERROR_INVALID_DATA, TRUE, VFS495_FLAG_FLASH_SIGNATURE, VFS495_KEY_FIELD_LEN,
    VFS495_LINE_WIDTH, VFS495_NO_KEY,
};

/// `Vfs495Phase` (vfs495-commands.h); a C enum, so `c_int` at the ABI.
pub type Vfs495Phase = c_int;
pub const VFS495_PHASE_PRE: Vfs495Phase = 0;
pub const VFS495_PHASE_HELLO: Vfs495Phase = 1;
pub const VFS495_PHASE_SETUP: Vfs495Phase = 2;
pub const VFS495_PHASE_REARM: Vfs495Phase = 3;
pub const VFS495_PHASE_ARM: Vfs495Phase = 4;
pub const VFS495_PHASE_DESCRAMBLE: Vfs495Phase = 5;
pub const VFS495_PHASE_CLOSE: Vfs495Phase = 6;

#[repr(C)]
pub struct Vfs495Command {
    pub phase: Vfs495Phase,
    pub flags: guint8,
    pub data_len: guint32,
    pub key_offset: guint16,
    pub payload: *mut GBytes,
}

#[repr(C)]
pub struct Vfs495Commands {
    pub commands: *mut GPtrArray,
    pub descramble: [guint16; VFS495_LINE_WIDTH as usize],
}

const HEADER_LEN: gsize = 12; // magic, u32 count
const ENTRY_LEN: gsize = 12; // u8 phase, u8 flags, u16 key offset, u32 data length, u32 length
                             /* Bounds from the real command file (26 commands, the largest payload the 3033-byte arming
                              * program, the largest data block the 512 KB flash read), with generous headroom. The driver
                              * runs as root inside fprintd and sends payload[0] as the command byte, so an empty or absurd
                              * entry must be refused here, not trusted there. */
const MAX_COMMANDS: guint32 = 256;
const MAX_PAYLOAD: guint32 = 16384;
const MAX_DATA_LEN: guint32 = 1024 * 1024;

extern "C" fn command_free(p: *mut c_void) {
    unsafe {
        let c = p as *mut Vfs495Command;
        g_bytes_unref((*c).payload);
        g_free(p);
    }
}

/// little-endian reads that are valid at any alignment
unsafe fn le16(p: *const guint8) -> guint16 {
    unsafe { (*p as guint16) | ((*p.add(1) as guint16) << 8) }
}

unsafe fn le32(p: *const guint8) -> guint32 {
    unsafe {
        *p as guint32
            | (*p.add(1) as guint32) << 8
            | (*p.add(2) as guint32) << 16
            | (*p.add(3) as guint32) << 24
    }
}

/// The decoder writes pixel i of a line to column descramble[i], so the table
/// must be a permutation of the line's columns.
unsafe fn read_descramble(p: *const guint8, table: *mut guint16) -> gboolean {
    let mut seen = [FALSE; VFS495_LINE_WIDTH as usize];
    for k in 0..VFS495_LINE_WIDTH {
        let v = unsafe { le16(p.add(2 * k as usize)) };
        if v as c_int >= VFS495_LINE_WIDTH || seen[v as usize] != FALSE {
            return FALSE;
        }
        seen[v as usize] = TRUE;
        unsafe { *table.add(k as usize) = v };
    }
    TRUE
}

/// where a phase sits in the file; the descramble table is written last
/// although its phase number (5) is lower than close (6)
fn phase_rank(phase: guint8) -> c_int {
    if phase as c_int == VFS495_PHASE_DESCRAMBLE {
        VFS495_PHASE_CLOSE + 1
    } else {
        phase as c_int
    }
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_commands_parse(
    data: *const guint8,
    len: gsize,
    name: *const c_char,
    error: *mut *mut GError,
) -> *mut Vfs495Commands {
    let mut pos: gsize = HEADER_LEN;
    let mut seen = [0 as guint; (VFS495_PHASE_CLOSE + 1) as usize];
    let mut last_phase: c_int = -1;

    if len < HEADER_LEN
        || data.is_null()
        || unsafe { std::slice::from_raw_parts(data, 8) } != b"VFS495C2"
    {
        unsafe {
            g_set_error(
                error,
                g_io_error_quark(),
                G_IO_ERROR_INVALID_DATA,
                c"%s: not a VFS495 command file".as_ptr(),
                name,
            )
        }
        return std::ptr::null_mut();
    }
    let count = unsafe { le32(data.add(8)) };
    if count == 0 || count > MAX_COMMANDS {
        unsafe {
            g_set_error(
                error,
                g_io_error_quark(),
                G_IO_ERROR_INVALID_DATA,
                c"%s: implausible command count %u".as_ptr(),
                name,
                count,
            )
        }
        return std::ptr::null_mut();
    }
    let cmds = unsafe { g_malloc0(std::mem::size_of::<Vfs495Commands>()) } as *mut Vfs495Commands;
    unsafe {
        (*cmds).commands = g_ptr_array_new_with_free_func(Some(command_free));
    }
    // The C `goto bad`: report the offset as it stands, free, return NULL.
    macro_rules! bad {
        () => {{
            unsafe {
                g_set_error(
                    error,
                    g_io_error_quark(),
                    G_IO_ERROR_INVALID_DATA,
                    c"%s: malformed entry at offset %zu".as_ptr(),
                    name,
                    pos,
                );
                vfs495_commands_free(cmds);
            }
            return std::ptr::null_mut();
        }};
    }
    for _ in 0..count {
        if len - pos < ENTRY_LEN {
            bad!();
        }
        let e = unsafe { data.add(pos) };
        let n = unsafe { le32(e.add(8)) };
        let key_offset = unsafe { le16(e.add(2)) };
        let phase = unsafe { *e };
        let flags = unsafe { *e.add(1) };
        /* phases in file order (pre, hello, setup, rearm, arm, close, descramble -- note the
         * descramble phase number is lower than close, so rank by file order, not by number),
         * each entry bounded, no empty payload, only the one known flag, key field fits */
        if len - pos - ENTRY_LEN < n as gsize
            || phase as c_int > VFS495_PHASE_CLOSE
            || phase_rank(phase) < last_phase
            || n == 0
            || n > MAX_PAYLOAD
            || unsafe { le32(e.add(4)) } > MAX_DATA_LEN
            || (flags & !VFS495_FLAG_FLASH_SIGNATURE) != 0
            || (key_offset != VFS495_NO_KEY
                && key_offset as gsize + VFS495_KEY_FIELD_LEN as gsize > n as gsize)
            || ((flags & VFS495_FLAG_FLASH_SIGNATURE) != 0 && n < 8 + 5 + 256)
        {
            bad!();
        }
        last_phase = phase_rank(phase);
        seen[phase as usize] += 1;
        pos += ENTRY_LEN + n as gsize;
        if phase as c_int == VFS495_PHASE_DESCRAMBLE {
            if seen[phase as usize] > 1
                || n != 2 * VFS495_LINE_WIDTH as guint32
                || unsafe {
                    read_descramble(
                        e.add(ENTRY_LEN),
                        std::ptr::addr_of_mut!((*cmds).descramble) as *mut guint16,
                    )
                } == FALSE
            {
                bad!();
            }
            continue;
        }
        let c = unsafe { g_malloc0(std::mem::size_of::<Vfs495Command>()) } as *mut Vfs495Command;
        unsafe {
            (*c).phase = phase as Vfs495Phase;
            (*c).flags = flags;
            (*c).key_offset = key_offset;
            (*c).data_len = le32(e.add(4));
            (*c).payload = g_bytes_new(e.add(ENTRY_LEN) as *const c_void, n as gsize);
            g_ptr_array_add((*cmds).commands, c as *mut c_void);
        }
    }
    /* exactly the entries the count promised, and every phase the driver needs to run a
     * session: without a hello or an arming command it could only fail later, mid-claim */
    if pos != len
        || seen[VFS495_PHASE_PRE as usize] == 0
        || seen[VFS495_PHASE_HELLO as usize] != 1
        || seen[VFS495_PHASE_SETUP as usize] == 0
        || seen[VFS495_PHASE_ARM as usize] != 1
        || seen[VFS495_PHASE_DESCRAMBLE as usize] != 1
    {
        bad!();
    }
    cmds
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_commands_load(
    path: *const c_char,
    error: *mut *mut GError,
) -> *mut Vfs495Commands {
    let mut data: *mut c_char = std::ptr::null_mut();
    let mut len: gsize = 0;
    if unsafe { g_file_get_contents(path, &mut data, &mut len, error) } == FALSE {
        return std::ptr::null_mut();
    }
    let cmds = unsafe { vfs495_commands_parse(data as *const guint8, len, path, error) };
    unsafe { g_free(data as *mut c_void) };
    cmds
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_commands_free(cmds: *mut Vfs495Commands) {
    if cmds.is_null() {
        return;
    }
    unsafe {
        if !(*cmds).commands.is_null() {
            g_ptr_array_unref((*cmds).commands);
        }
        g_free(cmds as *mut c_void);
    }
}
