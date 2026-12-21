//! vfs495-tool: exercise the driver's building blocks outside libfprint.
//! Rust port of `vfs495-tool.c`; same commands, output and exit codes.
//!
//! ```text
//! vfs495-tool assemble LINES.raw OUT.pgm
//!     stitch descrambled scan lines (upstream format: repeated [u16 len][264 bytes])
//! vfs495-tool capture COMMANDS.bin OUT_PREFIX [COUNT [TIMEOUT_S]]
//!     run the sensor session, capture COUNT swipes (waiting up to TIMEOUT_S each), write
//!     OUT_PREFIX.N.pgm and .lines.raw
//! ```

#![allow(clippy::missing_safety_doc)]

use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::sync::atomic::{AtomicI32, Ordering};

use vfs495_core::assemble::{
    vfs495_assemble, vfs495_swipe_verdict, vfs495_swipe_verdict_name, Vfs495AssembleInfo,
};
use vfs495_core::commands::{vfs495_commands_free, vfs495_commands_load, Vfs495Commands};
use vfs495_core::image::vfs495_decode_stream;
use vfs495_core::proto::{
    vfs495_session_arm, vfs495_session_close, vfs495_session_free, vfs495_session_image_key,
    vfs495_session_new, vfs495_session_open, vfs495_session_wait_swipe,
    G_USB_DEVICE_CLAIM_INTERFACE_NONE,
};
use vfs495_core::{
    gboolean, gsize, guint, guint8, GByteArray, GCancellable, GError, FALSE, VFS495_LINE_WIDTH,
    VFS495_MAIN_WIDTH,
};

static SWIPE_TIMEOUT_S: AtomicI32 = AtomicI32::new(30);

// ---- GLib/GIO/GUsb FFI -----------------------------------------------------

#[repr(C)]
struct GUsbContext {
    _private: [u8; 0],
}
#[repr(C)]
struct GUsbDevice {
    _private: [u8; 0],
}
#[repr(C)]
struct GThread {
    _private: [u8; 0],
}

extern "C" {
    fn g_print(format: *const c_char, ...);
    fn g_printerr(format: *const c_char, ...);
    fn g_get_monotonic_time() -> i64;
    fn g_getenv(variable: *const c_char) -> *const c_char;
    fn g_free(mem: *mut c_void);
    fn g_error_free(error: *mut GError);
    fn g_error_matches(error: *const GError, domain: u32, code: c_int) -> gboolean;
    fn g_io_error_quark() -> u32;
    fn g_file_get_contents(
        filename: *const c_char,
        contents: *mut *mut c_char,
        length: *mut gsize,
        error: *mut *mut GError,
    ) -> gboolean;
    fn g_file_set_contents(
        filename: *const c_char,
        contents: *const c_char,
        length: isize,
        error: *mut *mut GError,
    ) -> gboolean;
    fn g_byte_array_new() -> *mut GByteArray;
    fn g_byte_array_append(
        array: *mut GByteArray,
        data: *const guint8,
        len: guint,
    ) -> *mut GByteArray;
    fn g_byte_array_unref(array: *mut GByteArray) -> gboolean;
    fn g_byte_array_free(array: *mut GByteArray, free_segment: gboolean) -> *mut guint8;
    fn g_cancellable_new() -> *mut GCancellable;
    fn g_cancellable_cancel(cancellable: *mut GCancellable);
    fn g_cancellable_is_cancelled(cancellable: *mut GCancellable) -> gboolean;
    fn g_object_unref(object: *mut c_void);
    fn g_usleep(microseconds: std::ffi::c_ulong);
    fn g_thread_new(
        name: *const c_char,
        func: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        data: *mut c_void,
    ) -> *mut GThread;
    fn g_thread_join(thread: *mut GThread) -> *mut c_void;

    fn g_usb_context_new(error: *mut *mut GError) -> *mut GUsbContext;
    fn g_usb_context_find_by_vid_pid(
        context: *mut GUsbContext,
        vid: u16,
        pid: u16,
        error: *mut *mut GError,
    ) -> *mut GUsbDevice;
    fn g_usb_device_open(device: *mut GUsbDevice, error: *mut *mut GError) -> gboolean;
    fn g_usb_device_close(device: *mut GUsbDevice, error: *mut *mut GError) -> gboolean;
    fn g_usb_device_reset(device: *mut GUsbDevice, error: *mut *mut GError) -> gboolean;
    fn g_usb_device_claim_interface(
        device: *mut GUsbDevice,
        interface: c_int,
        flags: c_int,
        error: *mut *mut GError,
    ) -> gboolean;
}

const G_IO_ERROR_CANCELLED: c_int = 19;

unsafe fn print_text(text: String) {
    if let Ok(c) = CString::new(text) {
        unsafe { g_print(c"%s".as_ptr(), c.as_ptr()) };
    }
}

unsafe fn printerr_text(text: String) {
    if let Ok(c) = CString::new(text) {
        unsafe { g_printerr(c"%s".as_ptr(), c.as_ptr()) };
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

fn cstring(s: &str) -> CString {
    CString::new(s).unwrap_or_else(|_| CString::new("").unwrap())
}

/// atoi(): optional sign and leading digits, 0 when there are none.
fn atoi(s: &str) -> c_int {
    let text = s.trim_start();
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => (-1i64, rest),
        None => (1, text.strip_prefix('+').unwrap_or(text)),
    };
    let digits: String = digits.chars().take_while(|c| c.is_ascii_digit()).collect();
    (sign * digits.parse::<i64>().unwrap_or(0)) as c_int
}

unsafe fn write_pgm(
    path: &str,
    img: *const guint8,
    w: c_int,
    h: c_int,
    error: *mut *mut GError,
) -> gboolean {
    let header = format!("P5\n{w} {h}\n255\n");
    let out = unsafe { g_byte_array_new() };
    unsafe {
        g_byte_array_append(out, header.as_ptr(), header.len() as guint);
        g_byte_array_append(out, img, (w * h) as guint);
        let result = g_file_set_contents(
            cstring(path).as_ptr(),
            (*out).data as *const c_char,
            (*out).len as isize,
            error,
        );
        g_byte_array_unref(out);
        result
    }
}

unsafe fn read_lines_raw(path: &str, n_lines: *mut c_int, error: *mut *mut GError) -> *mut guint8 {
    let mut data: *mut c_char = std::ptr::null_mut();
    let mut len: gsize = 0;
    let lines = unsafe { g_byte_array_new() };
    if unsafe { g_file_get_contents(cstring(path).as_ptr(), &mut data, &mut len, error) } == FALSE {
        unsafe { g_byte_array_unref(lines) };
        return std::ptr::null_mut();
    }
    let mut pos: gsize = 0;
    while pos + 2 <= len {
        let n = unsafe {
            (*data.add(pos) as guint8) as guint | ((*data.add(pos + 1) as guint8) as guint) << 8
        };
        pos += 2;
        if n != VFS495_LINE_WIDTH as guint || pos + n as gsize > len {
            break;
        }
        unsafe { g_byte_array_append(lines, data.add(pos) as *const guint8, n) };
        pos += n as gsize;
    }
    unsafe {
        *n_lines = ((*lines).len / VFS495_LINE_WIDTH as guint) as c_int;
        g_free(data as *mut c_void);
        g_byte_array_free(lines, FALSE)
    }
}

fn verdict_name(img: *const guint8, info: &Vfs495AssembleInfo) -> String {
    let verdict = unsafe { vfs495_swipe_verdict(img, info) };
    let name = unsafe { vfs495_swipe_verdict_name(verdict) };
    if name.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned()
    }
}

fn cmd_assemble(argv: &[String]) -> c_int {
    let mut error: *mut GError = std::ptr::null_mut();
    if argv.len() != 4 {
        unsafe { printerr_text("usage: vfs495-tool assemble LINES.raw OUT.pgm\n".into()) };
        return 2;
    }
    let mut n: c_int = 0;
    let lines = unsafe { read_lines_raw(&argv[2], &mut n, &mut error) };
    if lines.is_null() {
        unsafe {
            printerr_text(format!("{}\n", error_message(error)));
            g_error_free(error);
        }
        return 1;
    }
    let t0 = unsafe { g_get_monotonic_time() };
    let mut info: Vfs495AssembleInfo = unsafe { std::mem::zeroed() };
    let img = unsafe { vfs495_assemble(lines, n, &mut info, &mut error) };
    unsafe {
        print_text(format!(
            "{}: region {} lines, trusted {}, confident {:.0}%, fast {:.0}%, median lag {:.0}, still {:.0}%, coverage {:.0}% -> {}\n",
            argv[2],
            info.region_lines,
            info.trusted,
            100.0 * info.confident,
            100.0 * info.fast,
            info.median_lag,
            100.0 * info.still_fraction,
            100.0 * info.coverage,
            verdict_name(img, &info)
        ))
    };
    if img.is_null() {
        unsafe {
            printerr_text(format!("{}: {}\n", argv[2], error_message(error)));
            g_error_free(error);
            g_free(lines as *mut c_void);
        }
        return 1;
    }
    if unsafe { write_pgm(&argv[3], img, VFS495_MAIN_WIDTH, info.rows, &mut error) } == FALSE {
        unsafe {
            printerr_text(format!("{}\n", error_message(error)));
            g_error_free(error);
            g_free(lines as *mut c_void);
            g_free(img as *mut c_void);
        }
        return 1;
    }
    unsafe {
        print_text(format!(
            "{}: {} lines, print lines {}-{}, {} rows, {} bad columns, still {:.0}%, {:.2} s\n",
            argv[2],
            n,
            info.first_line,
            info.last_line,
            info.rows,
            info.bad_columns,
            100.0 * info.still_fraction,
            (g_get_monotonic_time() - t0) as f64 / 1e6
        ));
        g_free(lines as *mut c_void);
        g_free(img as *mut c_void);
    }
    0
}

unsafe extern "C" fn cancel_after(data: *mut c_void) -> *mut c_void {
    let c = data as *mut GCancellable;
    let timeout = SWIPE_TIMEOUT_S.load(Ordering::Relaxed);
    let mut i = 0;
    while i < timeout * 10 && unsafe { g_cancellable_is_cancelled(c) } == FALSE {
        unsafe { g_usleep(100000) };
        i += 1;
    }
    unsafe { g_cancellable_cancel(c) };
    std::ptr::null_mut()
}

unsafe fn write_lines_raw(
    path: &str,
    lines: *const guint8,
    n: c_int,
    error: *mut *mut GError,
) -> gboolean {
    let out = unsafe { g_byte_array_new() };
    let len: [guint8; 2] = [
        (VFS495_LINE_WIDTH & 0xff) as guint8,
        (VFS495_LINE_WIDTH >> 8) as guint8,
    ];
    for r in 0..n {
        unsafe {
            g_byte_array_append(out, len.as_ptr(), 2);
            g_byte_array_append(
                out,
                lines.add(r as usize * VFS495_LINE_WIDTH as usize),
                VFS495_LINE_WIDTH as guint,
            );
        }
    }
    unsafe {
        let result = g_file_set_contents(
            cstring(path).as_ptr(),
            (*out).data as *const c_char,
            (*out).len as isize,
            error,
        );
        g_byte_array_unref(out);
        result
    }
}

fn cmd_capture(argv: &[String]) -> c_int {
    let mut error: *mut GError = std::ptr::null_mut();
    let mut ctx: *mut GUsbContext = std::ptr::null_mut();
    let mut usb: *mut GUsbDevice = std::ptr::null_mut();
    let mut cmds: *mut Vfs495Commands = std::ptr::null_mut();
    let mut s: *mut vfs495_core::proto::Vfs495Session = std::ptr::null_mut();
    let count: c_int = if argv.len() > 4 { atoi(&argv[4]) } else { 1 };
    if argv.len() > 5 {
        SWIPE_TIMEOUT_S.store(atoi(&argv[5]), Ordering::Relaxed);
    }
    let mut rc: c_int = 1;

    if argv.len() < 4 {
        unsafe {
            printerr_text(
                "usage: vfs495-tool capture COMMANDS.bin OUT_PREFIX [COUNT [TIMEOUT_S]]\n".into(),
            )
        };
        return 2;
    }

    // The C code's goto-out flow, as a closure returning early on failure.
    let run = |error: &mut *mut GError,
               ctx: &mut *mut GUsbContext,
               usb: &mut *mut GUsbDevice,
               cmds: &mut *mut Vfs495Commands,
               s: &mut *mut vfs495_core::proto::Vfs495Session|
     -> bool {
        unsafe {
            *cmds = vfs495_commands_load(cstring(&argv[2]).as_ptr(), error);
            if (*cmds).is_null() {
                return false;
            }
            *ctx = g_usb_context_new(error);
            if (*ctx).is_null() {
                return false;
            }
            *usb = g_usb_context_find_by_vid_pid(*ctx, 0x138a, 0x003f, error);
            // the sensor keeps patches from an earlier session unless it
            // was suspended; a port reset returns it to its power-on
            // state (the driver does the same on open)
            let t0 = g_get_monotonic_time();
            if (*usb).is_null()
                || g_usb_device_open(*usb, error) == FALSE
                || (g_getenv(c"VFS495_NO_RESET".as_ptr()).is_null()
                    && g_usb_device_reset(*usb, error) == FALSE)
                || g_usb_device_claim_interface(*usb, 0, G_USB_DEVICE_CLAIM_INTERFACE_NONE, error)
                    == FALSE
            {
                return false;
            }
            if !g_getenv(c"VFS495_TIMING".as_ptr()).is_null() {
                print_text(format!(
                    "   open{}: {:.1} ms\n",
                    if g_getenv(c"VFS495_NO_RESET".as_ptr()).is_null() {
                        " and port reset"
                    } else {
                        ""
                    },
                    (g_get_monotonic_time() - t0) as f64 / 1000.0
                ));
            }

            *s = vfs495_session_new(*usb as *mut vfs495_core::proto::GUsbDevice, *cmds);
            let t0 = g_get_monotonic_time();
            if vfs495_session_open(*s, error) == FALSE {
                return false;
            }
            print_text(format!(
                "session ready in {:.2} s\n",
                (g_get_monotonic_time() - t0) as f64 / 1e6
            ));

            for k in 1..=count {
                let cancel = g_cancellable_new();
                let mut stream: *mut GByteArray = std::ptr::null_mut();
                let pgm = format!("{}.{}.pgm", argv[3], k);
                let raw = format!("{}.{}.lines.raw", argv[3], k);
                let mut info: Vfs495AssembleInfo = std::mem::zeroed();
                let mut key = [0u8; 32];
                let mut iv = [0u8; 16];
                let mut n: c_int = 0;

                let t0 = g_get_monotonic_time();
                if vfs495_session_arm(*s, error) == FALSE {
                    g_object_unref(cancel as *mut c_void);
                    return false;
                }
                print_text(format!(
                    "[{}/{}] armed in {:.2} s: swipe now\n",
                    k,
                    count,
                    (g_get_monotonic_time() - t0) as f64 / 1e6
                ));
                let timer = g_thread_new(c"timeout".as_ptr(), cancel_after, cancel as *mut c_void);
                if vfs495_session_wait_swipe(*s, cancel, &mut stream, error) == FALSE {
                    g_cancellable_cancel(cancel);
                    g_thread_join(timer);
                    if g_error_matches(*error, g_io_error_quark(), G_IO_ERROR_CANCELLED) != FALSE {
                        print_text(format!(
                            "   no swipe within {} s\n",
                            SWIPE_TIMEOUT_S.load(Ordering::Relaxed)
                        ));
                        g_error_free(*error);
                        *error = std::ptr::null_mut();
                        g_object_unref(cancel as *mut c_void);
                        continue;
                    }
                    g_object_unref(cancel as *mut c_void);
                    return false;
                }
                g_cancellable_cancel(cancel);
                g_thread_join(timer);
                g_object_unref(cancel as *mut c_void);

                let t0 = g_get_monotonic_time();
                vfs495_session_image_key(*s, key.as_mut_ptr(), iv.as_mut_ptr());
                let lines = vfs495_decode_stream(
                    (*stream).data,
                    (*stream).len as gsize,
                    key.as_ptr(),
                    iv.as_ptr(),
                    (**cmds).descramble.as_ptr(),
                    &mut n,
                    std::ptr::null_mut(),
                    error,
                );
                if lines.is_null() {
                    g_byte_array_unref(stream);
                    return false;
                }
                write_lines_raw(&raw, lines, n, std::ptr::null_mut());
                let img = vfs495_assemble(lines, n, &mut info, error);
                print_text(format!(
                    "   region {} lines, trusted {}, confident {:.0}%, fast {:.0}%, median lag {:.0}, still {:.0}%, coverage {:.0}% -> {}\n",
                    info.region_lines,
                    info.trusted,
                    100.0 * info.confident,
                    100.0 * info.fast,
                    info.median_lag,
                    100.0 * info.still_fraction,
                    100.0 * info.coverage,
                    verdict_name(img, &info)
                ));
                if img.is_null() {
                    print_text(format!(
                        "   {} bytes, {} lines: {}\n",
                        (*stream).len,
                        n,
                        error_message(*error)
                    ));
                    g_error_free(*error);
                    *error = std::ptr::null_mut();
                    g_free(lines as *mut c_void);
                    g_byte_array_unref(stream);
                    continue;
                }
                write_pgm(
                    &pgm,
                    img,
                    VFS495_MAIN_WIDTH,
                    info.rows,
                    std::ptr::null_mut(),
                );
                print_text(format!(
                    "   {} bytes, {} lines -> {} rows (print lines {}-{}) in {:.2} s: {}\n",
                    (*stream).len,
                    n,
                    info.rows,
                    info.first_line,
                    info.last_line,
                    (g_get_monotonic_time() - t0) as f64 / 1e6,
                    pgm
                ));
                g_free(lines as *mut c_void);
                g_free(img as *mut c_void);
                g_byte_array_unref(stream);
            }
            true
        }
    };

    if run(&mut error, &mut ctx, &mut usb, &mut cmds, &mut s) {
        rc = 0;
    }

    unsafe {
        if !error.is_null() {
            printerr_text(format!("error: {}\n", error_message(error)));
            g_error_free(error);
        }
        if !s.is_null() {
            vfs495_session_close(s);
            vfs495_session_free(s);
        }
        if !usb.is_null() {
            g_usb_device_close(usb, std::ptr::null_mut());
            g_object_unref(usb as *mut c_void);
        }
        if !ctx.is_null() {
            g_object_unref(ctx as *mut c_void);
        }
        vfs495_commands_free(cmds);
    }
    rc
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let rc = if argv.len() >= 2 && argv[1] == "assemble" {
        cmd_assemble(&argv)
    } else if argv.len() >= 2 && argv[1] == "capture" {
        cmd_capture(&argv)
    } else {
        unsafe {
            printerr_text(
                "usage: vfs495-tool assemble LINES.raw OUT.pgm\n       vfs495-tool capture COMMANDS.bin OUT_PREFIX [COUNT [TIMEOUT_S]]\n"
                    .into(),
            )
        };
        2
    };
    std::process::exit(rc);
}

// c_uint is part of the guint alias used above.
#[allow(dead_code)]
type _Unused = c_uint;
