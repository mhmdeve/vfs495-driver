//! Regression tests for the VFS495 driver code, run by `meson test`.
//! Rust port of tests/vfs495-test.c; same CLI, output and exit codes.
//!
//! ```text
//! vfs495-test GOLDEN CAPTURES           run all tests
//! vfs495-test --update GOLDEN CAPTURES  recompute the expected results in GOLDEN
//! ```
//!
//! The test data is private (recordings of HP's tool, fingerprint scans)
//! and lives in the git-ignored captures/ folder; GOLDEN only holds
//! verdicts, sizes and hashes. Tests whose data is missing are skipped,
//! and without any data the run reports a skip (exit 77).
//!
//! ```text
//! commands  captures/vfs495-commands.bin has the structure the driver relies on
//! crypto    captures/test-vectors/NAME.vec: key derivation, Finished, and
//!           every record of a recorded HP session, byte for byte
//! decode    captures/test-vectors/NAME.stream + .key: a swipe HP's tool received
//! swipe     a saved scan (PATH.lines.raw): stitcher verdict, size and image
//! recipe    captures/recipe/built.bin, as sent to this sensor with the
//!           recorded flash block, equals the recorded command file
//! ```

#![allow(clippy::missing_safety_doc)]

use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::sync::atomic::{AtomicU32, Ordering};

use vfs495_core::assemble::{
    vfs495_assemble, vfs495_swipe_verdict, vfs495_swipe_verdict_name, Vfs495AssembleInfo,
};
use vfs495_core::commands::*;
use vfs495_core::image::{vfs495_decode_stream, Vfs495DecodeInfo};
use vfs495_core::protocol::*;
use vfs495_core::{
    gboolean, GByteArray, GBytes, GError, FALSE, VFS495_FLASH_BLOCK_LEN, VFS495_KEY_FIELD_LEN,
    VFS495_LINE_WIDTH, VFS495_MAIN_WIDTH, VFS495_NO_KEY,
};

static PASSED: AtomicU32 = AtomicU32::new(0);
static FAILED: AtomicU32 = AtomicU32::new(0);
static SKIPPED: AtomicU32 = AtomicU32::new(0);

extern "C" {
    fn g_print(format: *const c_char, ...);
    fn g_printerr(format: *const c_char, ...);
    fn g_free(mem: *mut c_void);
    fn g_error_free(error: *mut GError);
    fn g_error_matches(error: *const GError, domain: u32, code: c_int) -> gboolean;
    fn g_file_error_quark() -> u32;
    fn g_file_get_contents(
        filename: *const c_char,
        contents: *mut *mut c_char,
        length: *mut usize,
        error: *mut *mut GError,
    ) -> gboolean;
    fn g_file_set_contents(
        filename: *const c_char,
        contents: *const c_char,
        length: isize,
        error: *mut *mut GError,
    ) -> gboolean;
    fn g_bytes_new_take(data: *mut c_void, size: usize) -> *mut GBytes;
    fn g_bytes_get_data(bytes: *mut GBytes, size: *mut usize) -> *const c_void;
    fn g_bytes_get_size(bytes: *mut GBytes) -> usize;
    fn g_bytes_unref(bytes: *mut GBytes);
    fn g_byte_array_new() -> *mut GByteArray;
    fn g_byte_array_append(array: *mut GByteArray, data: *const u8, len: c_uint)
        -> *mut GByteArray;
    fn g_byte_array_unref(array: *mut GByteArray) -> c_int;
    fn g_compute_checksum_for_data(
        checksum_type: c_int,
        data: *const u8,
        length: usize,
    ) -> *mut c_char;
    fn g_malloc(n_bytes: usize) -> *mut c_void;
    fn g_memdup2(mem: *const c_void, byte_size: usize) -> *mut c_void;
}

const G_CHECKSUM_SHA256: c_int = 2;
const G_FILE_ERROR_NOENT: c_int = 4;

fn print_text(text: String) {
    if let Ok(c) = CString::new(text) {
        unsafe { g_print(c"%s".as_ptr(), c.as_ptr()) };
    }
}

fn result(ok: bool, name: &str, detail: Option<&str>) {
    if ok {
        PASSED.fetch_add(1, Ordering::Relaxed);
    } else {
        FAILED.fetch_add(1, Ordering::Relaxed);
    }
    print_text(format!(
        "{} {}{}{}\n",
        if ok { "ok  " } else { "FAIL" },
        name,
        if detail.is_some() { ": " } else { "" },
        detail.unwrap_or("")
    ));
}

fn skip(name: &str, why: &str) {
    SKIPPED.fetch_add(1, Ordering::Relaxed);
    print_text(format!("skip {name}: {why}\n"));
}

unsafe fn error_message(error: *mut GError) -> String {
    if error.is_null() || unsafe { (*error).message }.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr((*error).message) }
            .to_string_lossy()
            .into_owned()
    }
}

fn cstring(s: &str) -> CString {
    CString::new(s).unwrap_or_else(|_| CString::new("").unwrap())
}

/// g_file_get_contents: (data, len) or the error.
unsafe fn file_get_contents(path: &str, error: *mut *mut GError) -> Option<(*mut c_char, usize)> {
    let mut data: *mut c_char = std::ptr::null_mut();
    let mut len: usize = 0;
    if unsafe { g_file_get_contents(cstring(path).as_ptr(), &mut data, &mut len, error) } == FALSE {
        None
    } else {
        Some((data, len))
    }
}

fn unhex(hex: &str) -> *mut GBytes {
    let n = hex.len() / 2;
    let out = unsafe { g_malloc(n.max(1)) } as *mut u8;
    let bytes = hex.as_bytes();
    let value = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0,
        }
    };
    for i in 0..n {
        unsafe { *out.add(i) = value(bytes[2 * i]) << 4 | value(bytes[2 * i + 1]) };
    }
    unsafe { g_bytes_new_take(out as *mut c_void, n) }
}

unsafe fn bytes_equal(b: *mut GBytes, data: *const u8, len: usize) -> bool {
    let mut n: usize = 0;
    let p = unsafe { g_bytes_get_data(b, &mut n) } as *const u8;
    n == len && unsafe { std::slice::from_raw_parts(p, n) == std::slice::from_raw_parts(data, len) }
}

unsafe fn bytes_data(b: *mut GBytes) -> *const u8 {
    unsafe { g_bytes_get_data(b, std::ptr::null_mut()) as *const u8 }
}

fn sha16(data: *const u8, len: usize) -> String {
    let full = unsafe { g_compute_checksum_for_data(G_CHECKSUM_SHA256, data, len) };
    let text = unsafe { CStr::from_ptr(full) }
        .to_string_lossy()
        .into_owned();
    unsafe { g_free(full as *mut c_void) };
    text[..16].to_string()
}

// ---- command file ------------------------------------------------------------

fn test_commands(captures: &str) -> *mut Vfs495Commands {
    let path = format!("{captures}/vfs495-commands.bin");
    let mut error: *mut GError = std::ptr::null_mut();
    let cmds = unsafe { vfs495_commands_load(cstring(&path).as_ptr(), &mut error) };
    let mut count = [0u32; (VFS495_PHASE_CLOSE + 1) as usize];
    let mut flash = false;
    let mut key = false;
    let mut perm = true;
    let mut seen = [false; VFS495_LINE_WIDTH as usize];

    if cmds.is_null() {
        unsafe {
            if g_error_matches(error, g_file_error_quark(), G_FILE_ERROR_NOENT) != FALSE {
                skip("commands", "no command file");
            } else {
                result(false, "commands", Some(&error_message(error)));
            }
            g_error_free(error);
        }
        return std::ptr::null_mut();
    }
    unsafe {
        for i in 0..(*(*cmds).commands).len {
            let c = *(*(*cmds).commands).pdata.add(i as usize) as *const Vfs495Command;
            count[(*c).phase as usize] += 1;
            flash |=
                (*c).phase == VFS495_PHASE_PRE && (*c).data_len as c_int == VFS495_FLASH_BLOCK_LEN;
            key |= (*c).phase == VFS495_PHASE_ARM && (*c).key_offset != VFS495_NO_KEY;
        }
        for k in 0..VFS495_LINE_WIDTH as usize {
            let v = (*cmds).descramble[k];
            perm &= (v as c_int) < VFS495_LINE_WIDTH && !seen[v as usize];
            if (v as c_int) < VFS495_LINE_WIDTH {
                seen[v as usize] = true;
            }
        }
    }
    let detail = format!(
        "{} pre-session, {} setup, {} re-arm, {} close",
        count[VFS495_PHASE_PRE as usize],
        count[VFS495_PHASE_SETUP as usize],
        count[VFS495_PHASE_REARM as usize],
        count[VFS495_PHASE_CLOSE as usize]
    );
    result(
        count[VFS495_PHASE_HELLO as usize] == 1
            && count[VFS495_PHASE_ARM as usize] == 1
            && count[VFS495_PHASE_SETUP as usize] > 0
            && count[VFS495_PHASE_CLOSE as usize] > 0
            && flash
            && key
            && perm,
        "commands",
        Some(&detail),
    );
    cmds
}

// ---- crypto against a recorded session ---------------------------------------

fn test_crypto(path: &str) {
    let name = std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut error: *mut GError = std::ptr::null_mut();
    let Some((data, len)) = (unsafe { file_get_contents(path, &mut error) }) else {
        skip(&name, "unreadable");
        unsafe { g_error_free(error) };
        return;
    };
    let text = unsafe {
        String::from_utf8_lossy(std::slice::from_raw_parts(data as *const u8, len)).into_owned()
    };
    unsafe { g_free(data as *mut c_void) };
    let lines: Vec<&str> = text.split('\n').collect();
    let mut fields: std::collections::HashMap<String, *mut GBytes> = Default::default();
    for line in &lines {
        let mut w = line.splitn(2, ' ');
        if let (Some(k), Some(v)) = (w.next(), w.next()) {
            if k != "out" && k != "in" {
                if let Some(old) = fields.insert(k.to_string(), unhex(v)) {
                    unsafe { g_bytes_unref(old) };
                }
            }
        }
    }
    for f in [
        "premaster",
        "client_random",
        "server_random",
        "master",
        "keyblock",
        "handshake",
        "finished",
    ] {
        if !fields.contains_key(f) {
            result(false, &name, Some("vector file lacks a field"));
            for (_, b) in fields {
                unsafe { g_bytes_unref(b) };
            }
            return;
        }
    }

    let mut c: Vfs495Crypto = unsafe { std::mem::zeroed() };
    let mut master = [0u8; 48];
    let mut keyblock = [0u8; 136];
    let mut fin = [0u8; 36];
    let (mut n_out, mut n_in, mut bad_out, mut bad_in) = (0u32, 0u32, 0u32, 0u32);
    unsafe {
        vfs495_crypto_derive(
            &mut c,
            bytes_data(fields["premaster"]),
            bytes_data(fields["client_random"]),
            bytes_data(fields["server_random"]),
            master.as_mut_ptr(),
            keyblock.as_mut_ptr(),
        );
    }
    let derive_ok = unsafe {
        bytes_equal(fields["master"], master.as_ptr(), 48)
            && bytes_equal(fields["keyblock"], keyblock.as_ptr(), 136)
    };
    let b = fields["handshake"];
    unsafe {
        vfs495_crypto_finished(
            master.as_ptr(),
            bytes_data(b),
            g_bytes_get_size(b),
            fin.as_mut_ptr(),
        )
    };
    let fin_ok = unsafe { bytes_equal(fields["finished"], fin.as_ptr(), 36) };

    // every client record re-encrypted must equal what HP sent; every
    // server transfer must decrypt with valid MACs, in order (CBC state
    // and sequence numbers carry over)
    let mut first_in = true;
    for line in &lines {
        let w: Vec<&str> = line.splitn(4, ' ').collect();
        if w.len() == 4 && w[0] == "out" {
            let plain = unhex(w[2]);
            let wire = unhex(w[3]);
            let sealed = unsafe {
                vfs495_crypto_seal(
                    &mut c,
                    u8::from_str_radix(w[1], 16).unwrap_or(0),
                    bytes_data(plain),
                    g_bytes_get_size(plain),
                )
            };
            n_out += 1;
            if !unsafe { bytes_equal(wire, (*sealed).data, (*sealed).len as usize) } {
                bad_out += 1;
            }
            unsafe {
                g_bytes_unref(plain);
                g_bytes_unref(wire);
                g_byte_array_unref(sealed);
            }
        } else if w.len() >= 2 && w[0] == "in" {
            let data = unhex(w[1]);
            let mut local: *mut GError = std::ptr::null_mut();
            let mut dlen: usize = 0;
            let p = unsafe { g_bytes_get_data(data, &mut dlen) } as *const u8;
            n_in += 1;
            if first_in {
                if unsafe { vfs495_crypto_finish(&mut c, p, dlen, &mut local) } == FALSE {
                    bad_in += 1;
                }
                first_in = false;
            } else {
                let opened = unsafe { vfs495_crypto_open(&mut c, p, dlen, &mut local) };
                if opened.is_null() {
                    bad_in += 1;
                } else {
                    unsafe { g_byte_array_unref(opened) };
                }
            }
            unsafe {
                g_error_free(local);
                g_bytes_unref(data);
            }
        }
    }
    unsafe { vfs495_crypto_clear(&mut c) };
    let detail = format!(
        "keys {}, Finished {}, {}/{} client records identical, {}/{} server transfers verified",
        if derive_ok { "ok" } else { "WRONG" },
        if fin_ok { "ok" } else { "WRONG" },
        n_out - bad_out,
        n_out,
        n_in - bad_in,
        n_in
    );
    result(
        derive_ok && fin_ok && n_out > 0 && n_in > 0 && bad_out == 0 && bad_in == 0,
        &name,
        Some(&detail),
    );
    for (_, b) in fields {
        unsafe { g_bytes_unref(b) };
    }
}

// ---- command file built from HP's package ------------------------------------

/// Does built command b, as the driver sends it to the sensor with this
/// flash, equal recorded command r (per-session values aside)?
unsafe fn command_as_recorded(
    b: *const Vfs495Command,
    r: *const Vfs495Command,
    flash: *const u8,
    flash_len: usize,
) -> bool {
    let mut blen: usize = 0;
    let mut rlen: usize = 0;
    let mut slen: usize = 0;
    let bp = unsafe { g_bytes_get_data((*b).payload, &mut blen) } as *const u8;
    let rp = unsafe { g_bytes_get_data((*r).payload, &mut rlen) } as *const u8;
    let want = unsafe { g_memdup2(rp as *const c_void, rlen) } as *mut u8;
    let sent = if unsafe { (*b).flags } & vfs495_core::VFS495_FLAG_FLASH_SIGNATURE != 0 {
        unsafe {
            vfs495_patch_for_sensor(bp, blen, flash, flash_len, &mut slen, std::ptr::null_mut())
        }
    } else {
        slen = blen;
        (unsafe { g_memdup2(bp as *const c_void, blen) }) as *mut u8
    };
    let mut equal = false;
    if !sent.is_null()
        && slen == rlen
        && unsafe { (*b).phase == (*r).phase }
        && unsafe { (*b).data_len == (*r).data_len }
        && unsafe { (*b).key_offset == (*r).key_offset }
    {
        // per-session values: the ClientHello random, the arming key field
        if unsafe { (*r).phase } == VFS495_PHASE_HELLO && rlen >= 46 {
            unsafe {
                std::ptr::write_bytes(want.add(14), 0, 32);
                std::ptr::write_bytes(sent.add(14), 0, 32);
            }
        }
        if unsafe { (*r).key_offset } != VFS495_NO_KEY
            && unsafe { (*r).key_offset } as usize + VFS495_KEY_FIELD_LEN as usize <= rlen
        {
            unsafe {
                std::ptr::write_bytes(
                    want.add((*r).key_offset as usize),
                    0,
                    VFS495_KEY_FIELD_LEN as usize,
                );
                std::ptr::write_bytes(
                    sent.add((*r).key_offset as usize),
                    0,
                    VFS495_KEY_FIELD_LEN as usize,
                );
            }
        }
        equal = unsafe {
            std::slice::from_raw_parts(sent, rlen) == std::slice::from_raw_parts(want, rlen)
        };
    }
    unsafe {
        g_free(sent as *mut c_void);
        g_free(want as *mut c_void);
    }
    equal
}

fn test_recipe(captures: &str, recorded: *mut Vfs495Commands) {
    let built_path = format!("{captures}/recipe/built.bin");
    let flash_path = format!("{captures}/test-vectors/nocal.flash");
    let mut error: *mut GError = std::ptr::null_mut();
    let flash = unsafe { file_get_contents(&flash_path, &mut error) };
    if recorded.is_null() || flash.is_none() {
        skip("recipe", "no recorded command file or flash block");
        unsafe { g_error_free(error) };
        if let Some((data, _)) = flash {
            unsafe { g_free(data as *mut c_void) };
        }
        return;
    }
    let (flash_data, flash_len) = flash.unwrap();
    let built = unsafe { vfs495_commands_load(cstring(&built_path).as_ptr(), &mut error) };
    if built.is_null() {
        skip("recipe", &unsafe { error_message(error) });
        unsafe {
            g_error_free(error);
            g_free(flash_data as *mut c_void);
        }
        return;
    }
    // the built commands must be the recorded ones in order; the recipe
    // may leave some of HP's commands out ("omit")
    let (mut same, mut patches, mut fallback_ok, mut j) = (0u32, 0u32, 0u32, 0u32);
    unsafe {
        for i in 0..(*(*built).commands).len {
            let b = *(*(*built).commands).pdata.add(i as usize) as *const Vfs495Command;
            if (*b).flags & vfs495_core::VFS495_FLAG_FLASH_SIGNATURE != 0 {
                let mut blen: usize = 0;
                let mut rsa_len: usize = 0;
                let bp = g_bytes_get_data((*b).payload, &mut blen) as *const u8;
                // without a cached signature: HP's RSA-signed patch,
                // unchanged
                let rsa = vfs495_patch_for_sensor(
                    bp,
                    blen,
                    std::ptr::null(),
                    0,
                    &mut rsa_len,
                    std::ptr::null_mut(),
                );
                patches += 1;
                if !rsa.is_null()
                    && rsa_len == blen - 8
                    && std::slice::from_raw_parts(rsa, rsa_len)
                        == std::slice::from_raw_parts(bp.add(8), rsa_len)
                {
                    fallback_ok += 1;
                }
                g_free(rsa as *mut c_void);
            }
            while j < (*(*recorded).commands).len
                && !command_as_recorded(
                    b,
                    *(*(*recorded).commands).pdata.add(j as usize) as *const Vfs495Command,
                    flash_data as *const u8,
                    flash_len,
                )
            {
                j += 1;
            }
            if j < (*(*recorded).commands).len {
                same += 1;
                j += 1;
            }
        }
        let detail = format!(
            "{}/{} commands as recorded, in order ({} of HP's left out), {}/{} signed patches fall back to RSA",
            same,
            (*(*built).commands).len,
            (*(*recorded).commands).len - same,
            fallback_ok,
            patches
        );
        result(
            same == (*(*built).commands).len && same > 0 && patches > 0 && fallback_ok == patches,
            "recipe",
            Some(&detail),
        );
        vfs495_commands_free(built);
        g_free(flash_data as *mut c_void);
    }
}

// ---- golden results ------------------------------------------------------------

/// decode: "decode NAME FRAMES GAPS SHA"
fn run_decode(
    captures: &str,
    vname: &str,
    cmds: *mut Vfs495Commands,
    error: *mut *mut GError,
) -> Option<String> {
    if cmds.is_null() {
        unsafe {
            // g_set_error_literal(error, G_FILE_ERROR, G_FILE_ERROR_NOENT, ...)
            extern "C" {
                fn g_set_error_literal(
                    error: *mut *mut GError,
                    domain: u32,
                    code: c_int,
                    message: *const c_char,
                );
            }
            g_set_error_literal(
                error,
                g_file_error_quark(),
                G_FILE_ERROR_NOENT,
                c"no command file".as_ptr(),
            );
        }
        return None;
    }
    let spath = format!("{captures}/test-vectors/{vname}.stream");
    let kpath = format!("{captures}/test-vectors/{vname}.key");
    let (stream, slen) = unsafe { file_get_contents(&spath, error) }?;
    let (key, _klen) = match unsafe { file_get_contents(&kpath, error) } {
        Some(k) => k,
        None => {
            unsafe { g_free(stream as *mut c_void) };
            return None;
        }
    };
    let mut info: Vfs495DecodeInfo = unsafe { std::mem::zeroed() };
    let mut n: c_int = 0;
    let lines = unsafe {
        vfs495_decode_stream(
            stream as *const u8,
            slen,
            key as *const u8,
            (key as *const u8).add(32),
            (*cmds).descramble.as_ptr(),
            &mut n,
            &mut info,
            error,
        )
    };
    if lines.is_null() {
        unsafe {
            g_free(stream as *mut c_void);
            g_free(key as *mut c_void);
        }
        return None;
    }
    let hash = sha16(lines, n as usize * VFS495_LINE_WIDTH as usize);
    unsafe {
        g_free(lines as *mut c_void);
        g_free(stream as *mut c_void);
        g_free(key as *mut c_void);
    }
    Some(format!("{} {} {}", info.frames, info.gaps, hash))
}

/// swipe: "swipe PATH VERDICT ROWS SHA" (verdict with spaces as dashes)
fn run_swipe(captures: &str, rel: &str, error: *mut *mut GError) -> Option<String> {
    let path = format!("{captures}/{rel}");
    let (data, len) = unsafe { file_get_contents(&path, error) }?;
    let lines = unsafe { g_byte_array_new() };
    let mut pos = 0usize;
    while pos + 2 <= len {
        let n = unsafe { *data.add(pos) as u8 as usize | (*data.add(pos + 1) as u8 as usize) << 8 };
        pos += 2;
        if n != VFS495_LINE_WIDTH as usize || pos + n > len {
            break;
        }
        unsafe {
            g_byte_array_append(lines, data.add(pos) as *const u8, n as c_uint);
        }
        pos += n;
    }
    let mut local: *mut GError = std::ptr::null_mut();
    let mut info: Vfs495AssembleInfo = unsafe { std::mem::zeroed() };
    let img = unsafe {
        vfs495_assemble(
            (*lines).data,
            ((*lines).len / VFS495_LINE_WIDTH as c_uint) as c_int,
            &mut info,
            &mut local,
        )
    };
    let verdict = unsafe {
        CStr::from_ptr(vfs495_swipe_verdict_name(vfs495_swipe_verdict(img, &info)))
            .to_string_lossy()
            .replace(' ', "-")
    };
    let hash = if img.is_null() {
        "-".to_string()
    } else {
        sha16(img, info.rows as usize * VFS495_MAIN_WIDTH as usize)
    };
    let out = format!(
        "{} {} {}",
        verdict,
        if img.is_null() { 0 } else { info.rows },
        hash
    );
    unsafe {
        g_error_free(local);
        g_free(img as *mut c_void);
        g_byte_array_unref(lines);
        g_free(data as *mut c_void);
    }
    Some(out)
}

fn run_golden(golden: &str, captures: &str, cmds: *mut Vfs495Commands, update: bool) -> c_int {
    let mut error: *mut GError = std::ptr::null_mut();
    let Some((data, len)) = (unsafe { file_get_contents(golden, &mut error) }) else {
        result(false, "golden", Some(&unsafe { error_message(error) }));
        unsafe { g_error_free(error) };
        return 1;
    };
    let text = unsafe {
        String::from_utf8_lossy(std::slice::from_raw_parts(data as *const u8, len)).into_owned()
    };
    unsafe { g_free(data as *mut c_void) };
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        let w: Vec<&str> = line.splitn(3, ' ').collect();
        if w.len() < 2 || line.starts_with('#') || (w[0] != "decode" && w[0] != "swipe") {
            if !line.is_empty() || idx + 1 < lines.len() {
                out.push_str(line);
                out.push('\n');
            }
            continue;
        }
        let name = format!("{} {}", w[0], w[1]);
        let mut local: *mut GError = std::ptr::null_mut();
        let got = if w[0] == "decode" {
            run_decode(captures, w[1], cmds, &mut local)
        } else {
            run_swipe(captures, w[1], &mut local)
        };
        let Some(got) = got else {
            skip(&name, &unsafe { error_message(local) });
            unsafe { g_error_free(local) };
            out.push_str(line);
            out.push('\n');
            continue;
        };
        let expected = w.get(2).copied();
        if update {
            if expected != Some(got.as_str()) {
                print_text(format!(
                    "updated {}: {} -> {}\n",
                    name,
                    expected.unwrap_or("(new)"),
                    got
                ));
            }
            out.push_str(&format!("{} {} {}\n", w[0], w[1], got));
        } else {
            let detail = if expected == Some(got.as_str()) {
                got.clone()
            } else {
                format!("expected {}, got {}", expected.unwrap_or("?"), got)
            };
            result(expected == Some(got.as_str()), &name, Some(&detail));
        }
    }
    if update {
        let ok = unsafe {
            g_file_set_contents(
                cstring(golden).as_ptr(),
                out.as_ptr() as *const c_char,
                out.len() as isize,
                &mut error,
            )
        };
        if ok == FALSE {
            unsafe {
                g_printerr(c"%s\n".as_ptr(), (*error).message);
                g_error_free(error);
            }
            return 1;
        }
    }
    0
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let update = argv.len() > 1 && argv[1] == "--update";
    if argv.len() != if update { 4 } else { 3 } {
        unsafe {
            g_printerr(c"usage: vfs495-test [--update] GOLDEN CAPTURES\n".as_ptr());
        }
        std::process::exit(2);
    }
    let golden = &argv[if update { 2 } else { 1 }];
    let captures = &argv[if update { 3 } else { 2 }];
    if !std::path::Path::new(captures).is_dir() {
        print_text(format!("no test data in {captures}: skipped\n"));
        std::process::exit(77);
    }

    let cmds = test_commands(captures);
    if !update {
        test_recipe(captures, cmds);
        let vpath = format!("{captures}/test-vectors");
        match std::fs::read_dir(&vpath) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.ends_with(".vec") {
                        test_crypto(&format!("{vpath}/{name}"));
                    }
                }
            }
            Err(_) => skip("crypto", "no test vectors (driver/tests/make-vectors.py)"),
        }
    }
    if run_golden(golden, captures, cmds, update) != 0 {
        FAILED.fetch_add(1, Ordering::Relaxed);
    }
    unsafe { vfs495_commands_free(cmds) };

    let passed = PASSED.load(Ordering::Relaxed);
    let failed = FAILED.load(Ordering::Relaxed);
    let skipped = SKIPPED.load(Ordering::Relaxed);
    print_text(format!(
        "\n{passed} passed, {failed} failed, {skipped} skipped\n"
    ));
    std::process::exit(if failed != 0 {
        1
    } else if passed != 0 {
        0
    } else {
        77
    });
}
