//! One capture through libfprint, the image written as PGM (record.sh and replay.sh).
//!
//! Usage: capture.py OUT.pgm
//!
//! Rust port of `driver/tests/umockdev/capture.py`; same output and exit
//! codes, including the order of operations: the output path is only looked
//! at after the capture, and a failed capture does not close the device.
//! Uncaught Python errors (tracebacks) become their final line on stderr,
//! exit 1; that includes GLib errors, formatted as PyGObject formats them.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr, OsStr};
use std::io::Write;

#[repr(C)]
struct GError {
    domain: u32,
    code: c_int,
    message: *mut c_char,
}

#[repr(C)]
struct GPtrArray {
    pdata: *mut *mut c_void,
    len: c_uint,
}

extern "C" {
    fn g_error_free(error: *mut GError);
    fn g_quark_to_string(quark: u32) -> *const c_char;
    fn g_object_unref(object: *mut c_void);
    fn strerror(errnum: c_int) -> *mut c_char;

    fn fp_context_new() -> *mut c_void;
    fn fp_context_get_devices(context: *mut c_void) -> *mut GPtrArray;
    fn fp_device_get_driver(device: *mut c_void) -> *const c_char;
    fn fp_device_open_sync(
        device: *mut c_void,
        cancellable: *mut c_void,
        error: *mut *mut GError,
    ) -> c_int;
    fn fp_device_close_sync(
        device: *mut c_void,
        cancellable: *mut c_void,
        error: *mut *mut GError,
    ) -> c_int;
    fn fp_device_capture_sync(
        device: *mut c_void,
        wait_for_finger: c_int,
        cancellable: *mut c_void,
        error: *mut *mut GError,
    ) -> *mut c_void;
    fn fp_image_get_width(image: *mut c_void) -> c_uint;
    fn fp_image_get_height(image: *mut c_void) -> c_uint;
    fn fp_image_get_data(image: *mut c_void, len: *mut usize) -> *const u8;
}

/// Print an uncaught error's final line to stderr and exit 1, as a Python
/// traceback ends. Takes ownership of the error.
unsafe fn fail_glib(error: *mut GError) -> ! {
    if error.is_null() {
        std::process::exit(1);
    }
    let domain = g_quark_to_string((*error).domain);
    let domain = if domain.is_null() {
        String::new()
    } else {
        CStr::from_ptr(domain).to_string_lossy().into_owned()
    };
    let message = if (*error).message.is_null() {
        String::new()
    } else {
        CStr::from_ptr((*error).message)
            .to_string_lossy()
            .into_owned()
    };
    eprintln!("{domain}: {message} ({})", (*error).code);
    g_error_free(error);
    std::process::exit(1);
}

/// An OSError as Python prints it, then exit 1.
fn fail_io(e: &std::io::Error, path: &OsStr) -> ! {
    match e.raw_os_error() {
        Some(errno) => {
            let class = match errno {
                2 => "FileNotFoundError",
                13 => "PermissionError",
                17 => "FileExistsError",
                20 => "NotADirectoryError",
                21 => "IsADirectoryError",
                _ => "OSError",
            };
            // SAFETY: strerror returns a static string for any errno.
            let text = unsafe {
                let s = strerror(errno);
                if s.is_null() {
                    e.to_string()
                } else {
                    CStr::from_ptr(s).to_string_lossy().into_owned()
                }
            };
            eprintln!(
                "{class}: [Errno {errno}] {text}: '{}'",
                path.to_string_lossy()
            );
        }
        None => eprintln!("OSError: {e}"),
    }
    std::process::exit(1);
}

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    // SAFETY: libfprint's public C API, in capture.py's order. The context
    // is deliberately never freed (a module global in the Python original);
    // get_devices enumerates on first use, as it does there.
    unsafe {
        let ctx = fp_context_new();
        let arr = fp_context_get_devices(ctx);
        let mut dev: *mut c_void = std::ptr::null_mut();
        for i in 0..(*arr).len as usize {
            let candidate = *(*arr).pdata.add(i);
            let driver = fp_device_get_driver(candidate);
            if !driver.is_null() && CStr::from_ptr(driver).to_bytes() == b"vfs495" {
                dev = candidate;
                break;
            }
        }
        if dev.is_null() {
            // sys.exit("no VFS495 reader found")
            eprintln!("no VFS495 reader found");
            std::process::exit(1);
        }
        let mut error: *mut GError = std::ptr::null_mut();
        if fp_device_open_sync(dev, std::ptr::null_mut(), &mut error) == 0 {
            fail_glib(error);
        }
        eprintln!("swipe your finger");
        let _ = std::io::stderr().flush();
        let mut error: *mut GError = std::ptr::null_mut();
        let image = fp_device_capture_sync(dev, 1, std::ptr::null_mut(), &mut error);
        if image.is_null() {
            // No close on this path, as in capture.py.
            fail_glib(error);
        }
        let mut error: *mut GError = std::ptr::null_mut();
        if fp_device_close_sync(dev, std::ptr::null_mut(), &mut error) == 0 {
            fail_glib(error);
        }
        let (w, h) = (fp_image_get_width(image), fp_image_get_height(image));
        let mut len: usize = 0;
        let data = fp_image_get_data(image, &mut len);
        let data = if data.is_null() {
            &[][..]
        } else {
            std::slice::from_raw_parts(data, len)
        };
        let mut pgm = format!("P5\n{w} {h}\n255\n").into_bytes();
        pgm.extend_from_slice(data);
        g_object_unref(image);
        // sys.argv[1], only reached now: a missing argument is an
        // IndexError after the capture, as in capture.py.
        let Some(out) = args.first() else {
            eprintln!("IndexError: list index out of range");
            std::process::exit(1);
        };
        if let Err(e) = std::fs::write(out, &pgm) {
            fail_io(&e, out);
        }
        eprintln!("captured {w}x{h}");
    }
}
