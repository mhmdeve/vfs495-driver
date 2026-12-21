//! Port of `vfs495-proto.c`: the VFS495 sensor protocol session -- command
//! data file, plaintext setup, the Validity SSLv3 session, encrypted
//! commands, finger detection and capture. Blocking; the swipe wait
//! iterates the default main context to deliver its pending data reads.
//! A test bed for the libfprint driver, which runs the same sequence
//! asynchronously. Mirrors research/session/vfs495.py and capture.py.
//!
//! The reader keeps `VFS495_READ_QUEUE` no-timeout reads pending on the
//! data endpoint from arming until after the abort (see `VFS495_READ_LEN`
//! in vfs495-protocol.h), collects until the endpoint stays quiet
//! (300 ms before `VFS495_SWIPE_START_BYTES`, 80 ms after), bounded by
//! the 4 s swipe limit, then aborts. Cancellation aborts cleanly and
//! reports `G_IO_ERROR_CANCELLED` when no stream arrived.

use std::ffi::{c_char, c_int, c_void, CStr};

use crate::commands::{
    Vfs495Command, Vfs495Commands, VFS495_PHASE_ARM, VFS495_PHASE_CLOSE, VFS495_PHASE_HELLO,
    VFS495_PHASE_PRE, VFS495_PHASE_REARM, VFS495_PHASE_SETUP,
};
use crate::protocol::{
    vfs495_check_status, vfs495_crypto_clear, vfs495_crypto_finish, vfs495_crypto_hello,
    vfs495_crypto_key_exchange, vfs495_crypto_open, vfs495_crypto_seal, vfs495_hex_prefix,
    vfs495_patch_for_sensor, vfs495_random, Vfs495Crypto,
};
use crate::{
    bzero, g_byte_array_append, g_byte_array_new, g_byte_array_ref, g_byte_array_set_size,
    g_byte_array_sized_new, g_byte_array_unref, g_bytes_get_data, g_cancellable_cancel,
    g_cancellable_is_cancelled, g_cancellable_new, g_error_free, g_error_matches, g_free,
    g_get_monotonic_time, g_getenv, g_io_error_quark, g_log, g_malloc0, g_memdup2, g_object_ref,
    g_object_unref, g_print, g_set_error, g_strdup, g_usleep, gboolean, gsize, guint, guint8,
    set_error_literal, GByteArray, GCancellable, GError, GPtrArray, GQueue, GString, FALSE,
    G_IO_ERROR_CANCELLED, G_IO_ERROR_FAILED, G_IO_ERROR_INVALID_DATA, G_LOG_LEVEL_DEBUG, TRUE,
    VFS495_CMD_ABORT, VFS495_CMD_FINGER_STATE, VFS495_CMD_FLASH_READ, VFS495_DATA_CHUNK,
    VFS495_EP_CMD_IN, VFS495_EP_DATA_IN, VFS495_EP_OUT, VFS495_FLAG_FLASH_SIGNATURE,
    VFS495_FLASH_BLOCK_LEN, VFS495_FLASH_KEY_OFFSET, VFS495_FLASH_SETTLE_MS, VFS495_KEY_FIELD_LEN,
    VFS495_NO_KEY, VFS495_POLL_INTERVAL_MS, VFS495_READ_LEN, VFS495_READ_QUEUE,
    VFS495_STREAM_MAX_BYTES, VFS495_SWIPE_LIMIT_MS, VFS495_SWIPE_QUIET_MS,
    VFS495_SWIPE_QUIET_START_MS, VFS495_SWIPE_START_BYTES,
};

const CMD_TIMEOUT_MS: guint = 3000;

// ---- GUsb FFI (gusb.h) -----------------------------------------------------

#[repr(C)]
pub struct GUsbDevice {
    _private: [u8; 0],
}

#[repr(C)]
pub struct GAsyncResult {
    _private: [u8; 0],
}

pub type GAsyncReadyCallback =
    Option<unsafe extern "C" fn(*mut c_void, *mut GAsyncResult, *mut c_void)>;

// GUsbDeviceError (gusb-device.h)
pub const G_USB_DEVICE_ERROR_NO_DEVICE: c_int = 4;
pub const G_USB_DEVICE_ERROR_CANCELLED: c_int = 7;
// GUsbDeviceClaimInterfaceFlags
pub const G_USB_DEVICE_CLAIM_INTERFACE_NONE: c_int = 0;

extern "C" {
    pub fn g_usb_device_error_quark() -> u32;
    pub fn g_usb_device_bulk_transfer(
        device: *mut GUsbDevice,
        endpoint: guint8,
        buffer: *mut guint8,
        length: gsize,
        actual_length: *mut gsize,
        timeout: guint,
        cancellable: *mut GCancellable,
        error: *mut *mut GError,
    ) -> gboolean;
    fn g_usb_device_bulk_transfer_async(
        device: *mut GUsbDevice,
        endpoint: guint8,
        buffer: *mut guint8,
        length: gsize,
        timeout: guint,
        cancellable: *mut GCancellable,
        callback: GAsyncReadyCallback,
        user_data: *mut c_void,
    );
    fn g_usb_device_bulk_transfer_finish(
        device: *mut GUsbDevice,
        result: *mut GAsyncResult,
        error: *mut *mut GError,
    ) -> isize;

    fn g_queue_init(queue: *mut GQueue);
    fn g_queue_push_tail(queue: *mut GQueue, data: *mut c_void);
    fn g_queue_pop_head(queue: *mut GQueue) -> *mut c_void;
    fn g_queue_peek_head(queue: *const GQueue) -> *mut c_void;
    fn g_queue_is_empty(queue: *const GQueue) -> gboolean;

    fn g_string_new(init: *const c_char) -> *mut GString;
    fn g_string_append_printf(string: *mut GString, format: *const c_char, ...);
    fn g_string_free(string: *mut GString, free_segment: gboolean) -> *mut c_char;

    fn g_main_context_iteration(context: *mut c_void, may_block: gboolean) -> gboolean;
    fn g_strsplit(
        string: *const c_char,
        delimiter: *const c_char,
        max_tokens: c_int,
    ) -> *mut *mut c_char;
    fn g_strv_contains(strv: *const *const c_char, str: *const c_char) -> gboolean;
    fn g_strfreev(str_array: *mut *mut c_char);
    fn g_strdup_printf(format: *const c_char, ...) -> *mut c_char;
}

unsafe fn debug_log(message: String) {
    if let Ok(c) = std::ffi::CString::new(message) {
        unsafe {
            g_log(
                std::ptr::null(),
                G_LOG_LEVEL_DEBUG,
                c"%s".as_ptr(),
                c.as_ptr(),
            )
        };
    }
}

unsafe fn print_log(message: String) {
    if let Ok(c) = std::ffi::CString::new(message) {
        unsafe { g_print(c"%s".as_ptr(), c.as_ptr()) };
    }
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

// ---- session ---------------------------------------------------------------

#[repr(C)]
pub struct Vfs495Session {
    usb: *mut GUsbDevice,
    cmds: *const Vfs495Commands,
    crypto: Vfs495Crypto,
    open: gboolean,
    captured: gboolean, // a capture ran since setup: re-arm before arming
    image_key: [guint8; 32],
    image_iv: [guint8; 16],
    flash: *mut GByteArray, // pre-session flash block: RSA key, patch signatures
}

/// usb must be open with interface 0 claimed; the session does not take
/// ownership (it refs the device, as the C code did).
#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_session_new(
    usb: *mut GUsbDevice,
    cmds: *const Vfs495Commands,
) -> *mut Vfs495Session {
    let s = unsafe { g_malloc0(std::mem::size_of::<Vfs495Session>()) } as *mut Vfs495Session;
    unsafe {
        (*s).usb = g_object_ref(usb as *mut c_void) as *mut GUsbDevice;
        (*s).cmds = cmds;
    }
    s
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_session_free(s: *mut Vfs495Session) {
    if s.is_null() {
        return;
    }
    unsafe {
        g_object_unref((*s).usb as *mut c_void);
        if !(*s).flash.is_null() {
            g_byte_array_unref((*s).flash);
            (*s).flash = std::ptr::null_mut();
        }
        vfs495_crypto_clear(&mut (*s).crypto);
        bzero(s as *mut c_void, std::mem::size_of::<Vfs495Session>());
        g_free(s as *mut c_void);
    }
}

unsafe fn usb_write(
    s: *mut Vfs495Session,
    data: *const guint8,
    len: gsize,
    error: *mut *mut GError,
) -> gboolean {
    let mut actual: gsize = 0;
    if unsafe {
        g_usb_device_bulk_transfer(
            (*s).usb,
            VFS495_EP_OUT as guint8,
            data as *mut guint8,
            len,
            &mut actual,
            CMD_TIMEOUT_MS,
            std::ptr::null_mut(),
            error,
        )
    } == FALSE
    {
        return FALSE;
    }
    if actual != len {
        unsafe {
            g_set_error(
                error,
                g_io_error_quark(),
                G_IO_ERROR_FAILED,
                c"short write (%zu of %zu)".as_ptr(),
                actual,
                len,
            )
        };
        return FALSE;
    }
    TRUE
}

unsafe fn usb_read_cmd(
    s: *mut Vfs495Session,
    timeout: guint,
    error: *mut *mut GError,
) -> *mut GByteArray {
    let buf = unsafe { g_byte_array_sized_new(VFS495_DATA_CHUNK as guint) };
    let mut actual: gsize = 0;
    unsafe { g_byte_array_set_size(buf, VFS495_DATA_CHUNK as guint) };
    if unsafe {
        g_usb_device_bulk_transfer(
            (*s).usb,
            VFS495_EP_CMD_IN as guint8,
            (*buf).data,
            VFS495_DATA_CHUNK as gsize,
            &mut actual,
            timeout,
            std::ptr::null_mut(),
            error,
        )
    } == FALSE
    {
        unsafe { g_byte_array_unref(buf) };
        return std::ptr::null_mut();
    }
    unsafe { g_byte_array_set_size(buf, actual as guint) };
    buf
}

// ---- data endpoint reader --------------------------------------------------

#[repr(C)]
struct Reader {
    usb: *mut GUsbDevice,
    cancel: *mut GCancellable,
    inflight: GQueue, // Read, in submission order
    out: *mut GByteArray,
    short_reads: guint, // the sensor ends a read short whenever it pauses, also mid-stream
    last_data: i64,     // monotonic time of the last data
    started: i64,       // when the reads were queued (just after arming)
    first_data: i64,    // when the first data arrived, 0 before
    gaps: *mut GString, // diagnostics: pauses over 25 ms, as offset:ms
    max_gap_ms: guint,
    error: *mut GError,
}

#[repr(C)]
struct Read {
    reader: *mut Reader,
    buf: [guint8; VFS495_READ_LEN as usize],
    done: gboolean,
    len: isize, // -1 if the read failed or was cancelled
}

unsafe fn reader_submit(r: *mut Reader) {
    let rd = unsafe { g_malloc0(std::mem::size_of::<Read>()) } as *mut Read;
    unsafe {
        (*rd).reader = r;
        g_queue_push_tail(&mut (*r).inflight, rd as *mut c_void);
        g_usb_device_bulk_transfer_async(
            (*r).usb,
            VFS495_EP_DATA_IN as guint8,
            (*rd).buf.as_mut_ptr(),
            VFS495_READ_LEN as gsize,
            0,
            (*r).cancel,
            Some(read_cb),
            rd as *mut c_void,
        );
    }
}

unsafe extern "C" fn read_cb(source: *mut c_void, res: *mut GAsyncResult, user_data: *mut c_void) {
    let rd = user_data as *mut Read;
    let r = unsafe { (*rd).reader };
    let mut error: *mut GError = std::ptr::null_mut();
    unsafe {
        (*rd).len = g_usb_device_bulk_transfer_finish(source as *mut GUsbDevice, res, &mut error);
        (*rd).done = TRUE;
        if (*rd).len < 0
            && g_error_matches(
                error,
                g_usb_device_error_quark(),
                G_USB_DEVICE_ERROR_CANCELLED,
            ) == FALSE
            && g_error_matches(error, g_io_error_quark(), G_IO_ERROR_CANCELLED) == FALSE
            && (*r).error.is_null()
        {
            debug_log(format!("data read failed: {}", error_message(error)));
            (*r).error = error;
            error = std::ptr::null_mut();
        }
        if !error.is_null() {
            g_error_free(error);
        }

        // completions arrive in order on one endpoint; the queue only
        // guards the append order
        while g_queue_is_empty(&(*r).inflight) == FALSE
            && (*(g_queue_peek_head(&(*r).inflight) as *mut Read)).done != FALSE
        {
            let head = g_queue_pop_head(&mut (*r).inflight) as *mut Read;
            if (*head).len > 0 {
                let now = g_get_monotonic_time();
                let gap_ms = ((now - (*r).last_data) / 1000) as guint;
                if (*(*r).out).len > 0 && gap_ms > 25 {
                    g_string_append_printf(
                        (*r).gaps,
                        c" %u:%u".as_ptr(),
                        (*(*r).out).len / 272,
                        gap_ms,
                    );
                }
                if (*(*r).out).len > 0 {
                    (*r).max_gap_ms = (*r).max_gap_ms.max(gap_ms);
                }
                if (*r).first_data == 0 {
                    (*r).first_data = now;
                }
                if (*(*r).out).len as gsize + (*head).len as gsize > VFS495_STREAM_MAX_BYTES {
                    if (*r).error.is_null() {
                        set_error_literal(
                            &mut (*r).error,
                            G_IO_ERROR_INVALID_DATA,
                            b"swipe stream too long\0",
                        );
                    }
                    g_cancellable_cancel((*r).cancel);
                } else {
                    g_byte_array_append((*r).out, (*head).buf.as_ptr(), (*head).len as guint);
                }
                (*r).last_data = now;
            }
            if (*head).len >= 0 && (*head).len < VFS495_READ_LEN as isize {
                (*r).short_reads += 1;
            }
            if (*head).len >= 0 && g_cancellable_is_cancelled((*r).cancel) == FALSE {
                reader_submit(r);
            }
            g_free(head as *mut c_void);
        }
    }
}

unsafe fn reader_start(usb: *mut GUsbDevice) -> *mut Reader {
    let r = unsafe { g_malloc0(std::mem::size_of::<Reader>()) } as *mut Reader;
    unsafe {
        (*r).usb = usb;
        (*r).cancel = g_cancellable_new();
        (*r).out = g_byte_array_new();
        (*r).last_data = g_get_monotonic_time();
        (*r).started = (*r).last_data;
        (*r).gaps = g_string_new(std::ptr::null());
        g_queue_init(&mut (*r).inflight);
        for _ in 0..VFS495_READ_QUEUE {
            reader_submit(r);
        }
    }
    r
}

/// Run the main context for `ms` milliseconds, delivering read completions.
unsafe fn pump(ms: guint) {
    let end = unsafe { g_get_monotonic_time() } + ms as i64 * 1000;
    while unsafe { g_get_monotonic_time() } < end {
        while unsafe { g_main_context_iteration(std::ptr::null_mut(), FALSE) } != FALSE {}
        unsafe { g_usleep(500) };
    }
}

/// Cancel the pending reads (only ever while the sensor is not sending)
/// and wait for them.
unsafe fn reader_stop(r: *mut Reader, error: *mut *mut GError) -> *mut GByteArray {
    unsafe {
        g_cancellable_cancel((*r).cancel);
        while g_queue_is_empty(&(*r).inflight) == FALSE {
            g_main_context_iteration(std::ptr::null_mut(), TRUE);
        }
        let mut out = (*r).out;
        if !(*r).error.is_null() {
            if !error.is_null() {
                *error = (*r).error;
            } else {
                g_error_free((*r).error);
            }
            g_byte_array_unref(out);
            out = std::ptr::null_mut();
        }
        g_object_unref((*r).cancel as *mut c_void);
        g_string_free((*r).gaps, TRUE);
        g_free(r as *mut c_void);
        out
    }
}

/// Read exactly `len` bytes of setup data. The sensor sends these blocks
/// in whole 64-byte packets without a terminating short packet, so every
/// request must be exact: a larger request only ends by timing out, and
/// GUsb drops the byte count of a timed-out transfer.
unsafe fn read_setup_data(
    s: *mut Vfs495Session,
    len: gsize,
    out: *mut GByteArray,
    error: *mut *mut GError,
) -> gboolean {
    let start = unsafe { (*out).len } as gsize;
    unsafe { g_byte_array_set_size(out, (start + len) as guint) };
    let mut done: gsize = 0;
    while done < len {
        let want = (len - done).min(VFS495_DATA_CHUNK as gsize);
        let mut actual: gsize = 0;
        if unsafe {
            g_usb_device_bulk_transfer(
                (*s).usb,
                VFS495_EP_DATA_IN as guint8,
                (*out).data.add(start + done),
                want,
                &mut actual,
                CMD_TIMEOUT_MS,
                std::ptr::null_mut(),
                error,
            )
        } == FALSE
        {
            return FALSE;
        }
        if actual != want {
            unsafe {
                g_set_error(
                    error,
                    g_io_error_quark(),
                    G_IO_ERROR_FAILED,
                    c"short data read (%zu of %zu)".as_ptr(),
                    done + actual,
                    len,
                )
            };
            return FALSE;
        }
        done += actual;
    }
    TRUE
}

/// See VFS495_FLASH_SETTLE_MS.
unsafe fn settle_after(cmd: guint8) {
    if cmd == VFS495_CMD_FLASH_READ {
        unsafe { g_usleep((VFS495_FLASH_SETTLE_MS * 1000) as std::ffi::c_ulong) };
    }
}

/// Encrypted command; returns the decrypted reply (status u16 LE + data).
unsafe fn session_cmd(
    s: *mut Vfs495Session,
    payload: *const guint8,
    len: gsize,
    timeout: guint,
    error: *mut *mut GError,
) -> *mut GByteArray {
    let rec = unsafe { vfs495_crypto_seal(&mut (*s).crypto, 0x17, payload, len) };
    if rec.is_null() {
        unsafe { set_error_literal(error, G_IO_ERROR_FAILED, b"cannot seal command\0") };
        return std::ptr::null_mut();
    }
    let ok = unsafe { usb_write(s, (*rec).data, (*rec).len as gsize, error) };
    unsafe { g_byte_array_unref(rec) };
    if ok == FALSE {
        return std::ptr::null_mut();
    }
    let resp = unsafe { usb_read_cmd(s, timeout, error) };
    if resp.is_null() {
        return std::ptr::null_mut();
    }
    let out =
        unsafe { vfs495_crypto_open(&mut (*s).crypto, (*resp).data, (*resp).len as gsize, error) };
    unsafe { g_byte_array_unref(resp) };
    out
}

unsafe fn check_status(reply: *const GByteArray, cmd: guint8, error: *mut *mut GError) -> gboolean {
    unsafe { vfs495_check_status((*reply).data, (*reply).len as gsize, cmd, error) }
}

unsafe fn handshake(
    s: *mut Vfs495Session,
    modulus: *const guint8,
    hello_tpl: *mut crate::GBytes,
    error: *mut *mut GError,
) -> gboolean {
    let hello = unsafe { vfs495_crypto_hello(&mut (*s).crypto, hello_tpl, error) };
    if hello.is_null() {
        return FALSE;
    }
    let mut result = FALSE;
    let mut sh: *mut GByteArray = std::ptr::null_mut();
    let mut flight: *mut GByteArray = std::ptr::null_mut();
    let mut resp: *mut GByteArray = std::ptr::null_mut();
    unsafe {
        if usb_write(s, (*hello).data, (*hello).len as gsize, error) != FALSE {
            sh = usb_read_cmd(s, CMD_TIMEOUT_MS, error);
        }
        if !sh.is_null() {
            flight = vfs495_crypto_key_exchange(
                &mut (*s).crypto,
                (*sh).data,
                (*sh).len as gsize,
                modulus,
                error,
            );
        }
        if !flight.is_null() && usb_write(s, (*flight).data, (*flight).len as gsize, error) != FALSE
        {
            resp = usb_read_cmd(s, CMD_TIMEOUT_MS, error);
        }
        if !resp.is_null() {
            result =
                vfs495_crypto_finish(&mut (*s).crypto, (*resp).data, (*resp).len as gsize, error);
        }
        for buf in [hello, sh, flight, resp] {
            if !buf.is_null() {
                g_byte_array_unref(buf);
            }
        }
    }
    result
}

/// A command's bytes as sent; for a signed patch, the form this sensor takes.
unsafe fn command_bytes(
    s: *mut Vfs495Session,
    c: *const Vfs495Command,
    len: *mut gsize,
    error: *mut *mut GError,
) -> *mut guint8 {
    let p = unsafe { g_bytes_get_data((*c).payload, len) } as *const guint8;
    if unsafe { (*c).flags } & VFS495_FLAG_FLASH_SIGNATURE == 0 {
        return unsafe { g_memdup2(p as *const c_void, *len) } as *mut guint8;
    }
    let (flash, flash_len) = if unsafe { (*s).flash }.is_null() {
        (std::ptr::null(), 0)
    } else {
        unsafe {
            (
                (*(*s).flash).data as *const guint8,
                (*(*s).flash).len as gsize,
            )
        }
    };
    unsafe { vfs495_patch_for_sensor(p, *len, flash, flash_len, len, error) }
}

unsafe fn command_at(s: *mut Vfs495Session, i: guint) -> *const Vfs495Command {
    let commands: *mut GPtrArray = unsafe { (*(*s).cmds).commands };
    unsafe { *(*commands).pdata.add(i as usize) as *const Vfs495Command }
}

unsafe fn commands_len(s: *mut Vfs495Session) -> guint {
    unsafe { (*(*(*s).cmds).commands).len }
}

/// Plaintext setup, handshake (key read from the sensor's flash) and
/// configuration.
#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_session_open(
    s: *mut Vfs495Session,
    error: *mut *mut GError,
) -> gboolean {
    // experiments: VFS495_SKIP="9,15" leaves out commands by file index;
    // VFS495_TIMING prints how long each command takes
    let skip_env = unsafe { g_getenv(c"VFS495_SKIP".as_ptr()) };
    let skip = unsafe {
        g_strsplit(
            if skip_env.is_null() {
                c"".as_ptr()
            } else {
                skip_env
            },
            c",".as_ptr(),
            -1,
        )
    };
    let timing = !unsafe { g_getenv(c"VFS495_TIMING".as_ptr()) }.is_null();

    unsafe {
        (*s).open = FALSE;
        (*s).captured = FALSE;
    }
    let mut result = TRUE;
    for i in 0..unsafe { commands_len(s) } {
        let c = unsafe { command_at(s, i) };
        let index = unsafe { g_strdup_printf(c"%u".as_ptr(), i) };
        let t0 = unsafe { g_get_monotonic_time() };
        let mut len: gsize = 0;
        let mut p: *mut guint8 = std::ptr::null_mut();

        let skipped = unsafe { g_strv_contains(skip as *const *const c_char, index) } != FALSE;
        unsafe { g_free(index as *mut c_void) };
        if skipped {
            if timing {
                unsafe { print_log(format!("   #{i:<2} skipped\n")) };
            }
            continue;
        }
        let phase = unsafe { (*c).phase };
        if (phase == VFS495_PHASE_PRE || phase == VFS495_PHASE_SETUP) && {
            p = unsafe { command_bytes(s, c, &mut len, error) };
            p.is_null()
        } {
            result = FALSE;
            break;
        }
        if phase == VFS495_PHASE_PRE {
            let data = unsafe { g_byte_array_new() };
            let mut reply: *mut GByteArray = std::ptr::null_mut();
            let mut ok = unsafe { usb_write(s, p, len, error) } != FALSE;
            if ok {
                reply = unsafe { usb_read_cmd(s, CMD_TIMEOUT_MS, error) };
                ok = !reply.is_null();
            }
            if ok {
                ok = unsafe { read_setup_data(s, (*c).data_len as gsize, data, error) } != FALSE;
            }
            if ok {
                unsafe {
                    settle_after(*p);
                    let hex = vfs495_hex_prefix((*reply).data, (*reply).len as gsize, 40);
                    debug_log(format!(
                        "pre-session {:02x} ({} bytes): reply {}, data {} bytes",
                        *p,
                        len,
                        if hex.is_null() {
                            String::new()
                        } else {
                            CStr::from_ptr(hex).to_string_lossy().into_owned()
                        },
                        (*data).len
                    ));
                    g_free(hex as *mut c_void);
                    if (*data).len as c_int == VFS495_FLASH_BLOCK_LEN {
                        if !(*s).flash.is_null() {
                            g_byte_array_unref((*s).flash);
                        }
                        (*s).flash = g_byte_array_ref(data);
                    }
                }
            }
            unsafe {
                if !reply.is_null() {
                    g_byte_array_unref(reply);
                }
                g_byte_array_unref(data);
            }
            if !ok {
                unsafe { g_free(p as *mut c_void) };
                result = FALSE;
                break;
            }
        } else if phase == VFS495_PHASE_HELLO {
            if unsafe { (*s).flash }.is_null() {
                unsafe {
                    set_error_literal(error, G_IO_ERROR_FAILED, b"sensor key not found in flash\0")
                };
                result = FALSE;
                break;
            }
            let modulus = unsafe { (*(*s).flash).data.add(VFS495_FLASH_KEY_OFFSET as usize) };
            if unsafe { handshake(s, modulus, (*c).payload, error) } == FALSE {
                result = FALSE;
                break;
            }
        } else if phase == VFS495_PHASE_SETUP {
            let reply = unsafe { session_cmd(s, p, len, CMD_TIMEOUT_MS, error) };
            let data = unsafe { g_byte_array_new() };
            let mut ok = !reply.is_null() && unsafe { check_status(reply, *p, error) } != FALSE;
            if ok {
                ok = unsafe { read_setup_data(s, (*c).data_len as gsize, data, error) } != FALSE;
            }
            if ok {
                unsafe { settle_after(*p) };
            }
            unsafe {
                if !reply.is_null() {
                    g_byte_array_unref(reply);
                }
                g_byte_array_unref(data);
            }
            if !ok {
                unsafe { g_free(p as *mut c_void) };
                result = FALSE;
                break;
            }
        }
        if timing && phase <= VFS495_PHASE_SETUP {
            let (name, byte, plen) = match phase {
                VFS495_PHASE_PRE => ("pre", unsafe { *p }, len),
                VFS495_PHASE_HELLO => ("hello", 0x11, 0),
                _ => ("setup", unsafe { *p }, len),
            };
            unsafe {
                print_log(format!(
                    "   #{i:<2} {name:<5} {byte:02x} {plen:6} B + {:6} B data: {:6.1} ms\n",
                    (*c).data_len,
                    (g_get_monotonic_time() - t0) as f64 / 1000.0
                ))
            };
        }
        unsafe { g_free(p as *mut c_void) };
    }
    unsafe { g_strfreev(skip) };
    if result != FALSE {
        unsafe { (*s).open = TRUE };
    }
    result
}

/// Arm finger detection with a fresh image key; re-arms first if a capture
/// ran before.
#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_session_arm(
    s: *mut Vfs495Session,
    error: *mut *mut GError,
) -> gboolean {
    for i in 0..unsafe { commands_len(s) } {
        let c = unsafe { command_at(s, i) };
        let phase = unsafe { (*c).phase };
        if !(phase == VFS495_PHASE_ARM
            || (phase == VFS495_PHASE_REARM && unsafe { (*s).captured } != FALSE))
        {
            continue;
        }
        let mut len: gsize = 0;
        let payload = unsafe { command_bytes(s, c, &mut len, error) };
        if payload.is_null() {
            return FALSE;
        }
        if phase == VFS495_PHASE_ARM {
            let key_offset = unsafe { (*c).key_offset };
            let bad = key_offset == VFS495_NO_KEY
                || key_offset as gsize + VFS495_KEY_FIELD_LEN as gsize > len
                || unsafe { vfs495_random((*s).image_key.as_mut_ptr(), 32) } == FALSE
                || unsafe { vfs495_random((*s).image_iv.as_mut_ptr(), 16) } == FALSE
                || unsafe {
                    vfs495_random(
                        payload.add(key_offset as usize + 48),
                        (VFS495_KEY_FIELD_LEN - 48) as gsize,
                    )
                } == FALSE;
            if bad {
                unsafe {
                    set_error_literal(error, G_IO_ERROR_FAILED, b"cannot set the image key\0");
                    g_free(payload as *mut c_void);
                }
                return FALSE;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (*s).image_key.as_ptr(),
                    payload.add(key_offset as usize),
                    32,
                );
                std::ptr::copy_nonoverlapping(
                    (*s).image_iv.as_ptr(),
                    payload.add(key_offset as usize + 32),
                    16,
                );
            }
        }
        let cmd = unsafe { *payload };
        let reply = unsafe { session_cmd(s, payload, len, CMD_TIMEOUT_MS, error) };
        unsafe { bzero(payload as *mut c_void, len) };
        let data = unsafe { g_byte_array_new() };
        let mut ok = !reply.is_null() && unsafe { check_status(reply, cmd, error) } != FALSE;
        if ok {
            ok = unsafe { read_setup_data(s, (*c).data_len as gsize, data, error) } != FALSE;
        }
        unsafe {
            if !reply.is_null() {
                g_byte_array_unref(reply);
            }
            g_byte_array_unref(data);
            g_free(payload as *mut c_void);
        }
        if !ok {
            return FALSE;
        }
    }
    unsafe { (*s).captured = TRUE };
    TRUE
}

/// Key and IV of the current arming, for decrypting the stream.
#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_session_image_key(
    s: *mut Vfs495Session,
    key: *mut guint8,
    iv: *mut guint8,
) {
    unsafe {
        std::ptr::copy_nonoverlapping((*s).image_key.as_ptr(), key, 32);
        std::ptr::copy_nonoverlapping((*s).image_iv.as_ptr(), iv, 16);
    }
}

/// Abort a capture. Without a finger the sensor pushes one frame before
/// it replies; the reader's pending reads take it.
unsafe fn abort_capture(s: *mut Vfs495Session, error: *mut *mut GError) -> gboolean {
    let cmd = VFS495_CMD_ABORT;
    let reply = unsafe { session_cmd(s, &cmd, 1, CMD_TIMEOUT_MS, error) };
    if !reply.is_null() {
        unsafe {
            debug_log(format!(
                "abort: status {:02x}{:02x}",
                if (*reply).len > 1 {
                    *(*reply).data.add(1)
                } else {
                    0xff
                },
                if (*reply).len > 0 {
                    *(*reply).data
                } else {
                    0xff
                }
            ));
            g_byte_array_unref(reply);
        }
        TRUE
    } else {
        FALSE
    }
}

/// Poll until the sensor streams a swipe, collect the stream until it
/// stays quiet for 300 ms, then abort. Returns TRUE with *stream set
/// (empty if the sensor saw no finger) and decrypts nothing. On
/// cancellation returns FALSE with G_IO_ERROR_CANCELLED after aborting
/// cleanly.
#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_session_wait_swipe(
    s: *mut Vfs495Session,
    cancellable: *mut GCancellable,
    stream: *mut *mut GByteArray,
    error: *mut *mut GError,
) -> gboolean {
    let poll_cmd = VFS495_CMD_FINGER_STATE;
    let r = unsafe { reader_start((*s).usb) };
    let mut local: *mut GError = std::ptr::null_mut();
    // VFS495_QUIET_MS overrides both windows, to measure pauses
    let quiet_env = unsafe { g_getenv(c"VFS495_QUIET_MS".as_ptr()) };
    let mut ok = TRUE;

    unsafe { *stream = std::ptr::null_mut() };
    // Poll finger state until the sensor starts a capture (byte 0 after
    // the status becomes 02) or data arrives. Never send a command while
    // the sensor may be streaming: it resets.
    // The armed sensor streams a swipe by itself; finger-state polls
    // (HP's method) only risk a command arriving as a stream starts.
    // VFS495_POLL=1 polls like HP, for experiments.
    while unsafe { g_getenv(c"VFS495_POLL".as_ptr()) }.is_null()
        && unsafe { g_cancellable_is_cancelled(cancellable) } == FALSE
        && unsafe { (*(*r).out).len } == 0
        && unsafe { (*r).error }.is_null()
    {
        unsafe { pump(VFS495_POLL_INTERVAL_MS as guint) };
    }
    while !unsafe { g_getenv(c"VFS495_POLL".as_ptr()) }.is_null()
        && unsafe { g_cancellable_is_cancelled(cancellable) } == FALSE
    {
        let state = unsafe { session_cmd(s, &poll_cmd, 1, CMD_TIMEOUT_MS, &mut local) };
        if state.is_null() || unsafe { check_status(state, poll_cmd, &mut local) } == FALSE {
            if !state.is_null() {
                unsafe { g_byte_array_unref(state) };
            }
            ok = FALSE;
            break;
        }
        unsafe { pump(0) };
        let state_len = unsafe { (*state).len };
        let byte = |i: usize| unsafe { *(*state).data.add(i) };
        if state_len > 2 && (byte(2) | byte(3) | byte(4) | byte(5) | byte(6)) != 0 {
            unsafe {
                debug_log(format!(
                    "finger state {:02x} {:02x} {:02x} {:02x} {:02x}",
                    byte(2),
                    byte(3),
                    byte(4),
                    byte(5),
                    byte(6)
                ))
            };
        }
        let done = unsafe { (*(*r).out).len } > 0
            || !unsafe { (*r).error }.is_null()
            || (state_len > 2 && byte(2) != 0);
        unsafe { g_byte_array_unref(state) };
        if done {
            break;
        }
        unsafe { pump(VFS495_POLL_INTERVAL_MS as guint) };
        if unsafe { (*(*r).out).len } > 0 || !unsafe { (*r).error }.is_null() {
            break;
        }
    }

    unsafe {
        debug_log(format!(
            "polling stopped: {} bytes so far{}",
            (*(*r).out).len,
            if local.is_null() { "" } else { ", poll failed" }
        ))
    };
    // Collect until the endpoint stays quiet. A short read is not an end
    // marker: the sensor flushes a short packet whenever it pauses,
    // including early in a swipe.
    if ok != FALSE && unsafe { g_cancellable_is_cancelled(cancellable) } == FALSE {
        unsafe { (*r).last_data = g_get_monotonic_time() };
        let end = unsafe { (*r).last_data } + VFS495_SWIPE_LIMIT_MS as i64 * 1000;
        loop {
            let quiet_ms: i64 = if !quiet_env.is_null() {
                // atoi() of the environment value, as in C
                {
                    // atoi(): optional sign and leading digits
                    let text = unsafe { CStr::from_ptr(quiet_env) }.to_string_lossy();
                    let text = text.trim_start();
                    let (sign, digits) = match text.strip_prefix('-') {
                        Some(rest) => (-1i64, rest),
                        None => (1, text.strip_prefix('+').unwrap_or(text)),
                    };
                    let digits: String =
                        digits.chars().take_while(|c| c.is_ascii_digit()).collect();
                    sign * digits.parse::<i64>().unwrap_or(0)
                }
            } else if (unsafe { (*(*r).out).len } as c_int) < VFS495_SWIPE_START_BYTES {
                VFS495_SWIPE_QUIET_START_MS as i64
            } else {
                VFS495_SWIPE_QUIET_MS as i64
            };
            if !unsafe { (*r).error }.is_null()
                || unsafe { g_get_monotonic_time() } >= end
                || unsafe { g_get_monotonic_time() - (*r).last_data } >= 1000 * quiet_ms
            {
                break;
            }
            unsafe { pump(5) };
        }
    }
    let stream_len = unsafe { (*(*r).out).len };
    let short_reads = unsafe { (*r).short_reads };
    let max_gap_ms = unsafe { (*r).max_gap_ms };
    let first_ms: i64 = if unsafe { (*r).first_data } != 0 {
        unsafe { ((*r).first_data - (*r).started) / 1000 }
    } else {
        -1
    };
    let gaps = unsafe { g_strdup((*(*r).gaps).str_) };

    if unsafe {
        abort_capture(
            s,
            if ok != FALSE {
                &mut local
            } else {
                std::ptr::null_mut()
            },
        )
    } == FALSE
    {
        ok = FALSE;
    }
    unsafe { pump(0) };
    let out = unsafe {
        reader_stop(
            r,
            if ok != FALSE {
                &mut local
            } else {
                std::ptr::null_mut()
            },
        )
    };
    if out.is_null() {
        ok = FALSE;
    }
    if ok == FALSE {
        unsafe {
            if !error.is_null() {
                *error = local;
            } else if !local.is_null() {
                g_error_free(local);
            }
            g_free(gaps as *mut c_void);
        }
        return FALSE;
    }
    unsafe {
        debug_log(format!(
            "stream {} bytes in {} short reads, {} more after the abort",
            stream_len,
            short_reads,
            (*out).len - stream_len
        ));
        if stream_len > 0 {
            let gaps_text = if gaps.is_null() || *gaps == 0 {
                " none".to_string()
            } else {
                CStr::from_ptr(gaps).to_string_lossy().into_owned()
            };
            print_log(format!(
                "   first data {} ms after arming; pauses: longest {} ms; over 25 ms at frame:ms{}\n",
                first_ms, max_gap_ms, gaps_text
            ));
        }
        g_free(gaps as *mut c_void);
        g_byte_array_set_size(out, stream_len);
        if (*out).len == 0 && g_cancellable_is_cancelled(cancellable) != FALSE {
            set_error_literal(error, G_IO_ERROR_CANCELLED, b"cancelled\0");
            g_byte_array_unref(out);
            return FALSE;
        }
        *stream = out;
    }
    TRUE
}

/// Restore the sensor's pre-session state and end the session
/// (close_notify); errors are ignored.
#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_session_close(s: *mut Vfs495Session) {
    if unsafe { (*s).open } == FALSE {
        return;
    }
    for i in 0..unsafe { commands_len(s) } {
        let c = unsafe { command_at(s, i) };
        if unsafe { (*c).phase } != VFS495_PHASE_CLOSE {
            continue;
        }
        let mut error: *mut GError = std::ptr::null_mut();
        let mut len: gsize = 0;
        let p = unsafe { command_bytes(s, c, &mut len, &mut error) };
        if p.is_null() {
            unsafe {
                debug_log(format!("closing command: {}", error_message(error)));
                g_error_free(error);
            }
            continue;
        }
        let reply = unsafe { session_cmd(s, p, len, CMD_TIMEOUT_MS, &mut error) };
        if reply.is_null() || unsafe { check_status(reply, *p, &mut error) } == FALSE {
            unsafe {
                debug_log(format!(
                    "closing command {:02x}: {}",
                    *p,
                    error_message(error)
                ));
                g_error_free(error);
            }
        }
        unsafe {
            if !reply.is_null() {
                g_byte_array_unref(reply);
            }
            g_free(p as *mut c_void);
        }
    }
    let notify: [guint8; 2] = [0x01, 0x00];
    let rec = unsafe { vfs495_crypto_seal(&mut (*s).crypto, 0x15, notify.as_ptr(), 2) };
    if !rec.is_null()
        && unsafe { usb_write(s, (*rec).data, (*rec).len as gsize, std::ptr::null_mut()) } != FALSE
    {
        let resp = unsafe { usb_read_cmd(s, 1000, std::ptr::null_mut()) };
        if !resp.is_null() {
            unsafe { g_byte_array_unref(resp) };
        }
    }
    if !rec.is_null() {
        unsafe { g_byte_array_unref(rec) };
    }
    unsafe { (*s).open = FALSE };
}
