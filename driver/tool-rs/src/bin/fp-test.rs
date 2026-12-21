//! Exercise the VFS495 libfprint driver through libfprint itself, without installing it.
//!
//! Loads the TOD module from the build directory (FP_TOD_DRIVERS_DIR) and the command file from
//! captures/ (VFS495_COMMANDS), unless those are already set.
//!
//! Usage:
//!   fp-test.py list                     show the devices libfprint sees
//!   fp-test.py open                     open and close the sensor (setup, handshake, close)
//!   fp-test.py capture N OUT_PREFIX [T] capture N swipes, writing OUT_PREFIX.K.pgm; cancel a
//!                                       swipe after T seconds (as fprintd does on timeout)
//!   fp-test.py enroll PRINT.bin         enroll a finger (several swipes), save the print
//!   fp-test.py verify PRINT.bin [N]     verify N times against a saved print
//!
//! Rust port of `driver/tools/fp-test.py`; same commands, output and exit
//! codes. The repo root (for the two env defaults above) is found by walking
//! up from the executable, then from the working directory, looking for the
//! driver tree, where the Python original used its own script path.
//! Uncaught Python errors (tracebacks) become their final line on stderr,
//! exit 1; that includes GLib errors, formatted as PyGObject formats them.

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void, CStr, OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::time::Instant;

/// The Python module docstring, printed (to stderr, exit 1) on bad arguments.
const USAGE: &str = "\
Exercise the VFS495 libfprint driver through libfprint itself, without installing it.

Loads the TOD module from the build directory (FP_TOD_DRIVERS_DIR) and the command file from
captures/ (VFS495_COMMANDS), unless those are already set.

Usage:
  fp-test.py list                     show the devices libfprint sees
  fp-test.py open                     open and close the sensor (setup, handshake, close)
  fp-test.py capture N OUT_PREFIX [T] capture N swipes, writing OUT_PREFIX.K.pgm; cancel a
                                      swipe after T seconds (as fprintd does on timeout)
  fp-test.py enroll PRINT.bin         enroll a finger (several swipes), save the print
  fp-test.py verify PRINT.bin [N]     verify N times against a saved print
";

/// An error the Python original let propagate (or passed to sys.exit): its
/// message goes to stderr and the exit code is 1.
struct PyError(String);

type PyResult<T> = Result<T, PyError>;

fn err<T>(msg: impl Into<String>) -> PyResult<T> {
    Err(PyError(msg.into()))
}

// ---- GLib/GIO/libfprint FFI -------------------------------------------------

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

#[repr(C)]
struct GEnumValue {
    value: c_int,
    value_name: *const c_char,
    value_nick: *const c_char,
}

type FpEnrollProgress = Option<
    unsafe extern "C" fn(
        device: *mut c_void,
        completed_stages: c_int,
        print: *mut c_void,
        user_data: *mut c_void,
        error: *mut GError,
    ),
>;

extern "C" {
    fn g_error_free(error: *mut GError);
    fn g_quark_to_string(quark: u32) -> *const c_char;
    fn g_free(mem: *mut c_void);
    fn g_object_ref(object: *mut c_void) -> *mut c_void;
    fn g_object_unref(object: *mut c_void);
    fn g_type_class_ref(type_: c_ulong) -> *mut c_void;
    fn g_type_class_unref(class: *mut c_void);
    fn g_enum_get_value(class: *mut c_void, value: c_int) -> *const GEnumValue;
    fn g_cancellable_new() -> *mut c_void;
    fn g_cancellable_cancel(cancellable: *mut c_void);
    fn g_date_time_new_now_local() -> *mut c_void;
    fn g_date_time_format(datetime: *mut c_void, format: *const c_char) -> *mut c_char;
    fn g_date_time_unref(datetime: *mut c_void);
    fn strerror(errnum: c_int) -> *mut c_char;

    fn fp_context_new() -> *mut c_void;
    fn fp_context_enumerate(context: *mut c_void);
    fn fp_context_get_devices(context: *mut c_void) -> *mut GPtrArray;
    fn fp_device_get_driver(device: *mut c_void) -> *const c_char;
    fn fp_device_get_device_id(device: *mut c_void) -> *const c_char;
    fn fp_device_get_name(device: *mut c_void) -> *const c_char;
    fn fp_device_get_scan_type(device: *mut c_void) -> c_int;
    fn fp_device_get_nr_enroll_stages(device: *mut c_void) -> c_int;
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
    fn fp_device_enroll_sync(
        device: *mut c_void,
        template_print: *mut c_void,
        cancellable: *mut c_void,
        progress_cb: FpEnrollProgress,
        progress_data: *mut c_void,
        error: *mut *mut GError,
    ) -> *mut c_void;
    fn fp_device_verify_sync(
        device: *mut c_void,
        enrolled_print: *mut c_void,
        cancellable: *mut c_void,
        match_cb: *mut c_void,
        match_data: *mut c_void,
        match_: *mut c_int,
        print: *mut *mut c_void,
        error: *mut *mut GError,
    ) -> c_int;
    fn fp_device_retry_quark() -> u32;
    fn fp_scan_type_get_type() -> c_ulong;
    fn fp_device_retry_get_type() -> c_ulong;
    fn fp_image_get_width(image: *mut c_void) -> c_uint;
    fn fp_image_get_height(image: *mut c_void) -> c_uint;
    fn fp_image_get_data(image: *mut c_void, len: *mut usize) -> *const u8;
    fn fp_image_get_minutiae(image: *mut c_void) -> *mut GPtrArray;
    fn fp_print_new(device: *mut c_void) -> *mut c_void;
    fn fp_print_set_finger(print: *mut c_void, finger: c_int);
    fn fp_print_serialize(
        print: *mut c_void,
        data: *mut *mut u8,
        length: *mut usize,
        error: *mut *mut GError,
    ) -> c_int;
    fn fp_print_deserialize(data: *const u8, length: usize, error: *mut *mut GError)
        -> *mut c_void;
}

const FP_FINGER_RIGHT_INDEX: c_int = 7;

/// Take ownership of a `GError**` out-parameter, as a PyGObject exception
/// string: `domain: message (code)`. Frees the error.
unsafe fn take_glib_error(error: *mut GError) -> Option<String> {
    if error.is_null() {
        return None;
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
    let code = (*error).code;
    g_error_free(error);
    Some(format!("{domain}: {message} ({code})"))
}

/// The `value_nick` of an enum value, as PyGObject exposes it; an unknown
/// value is the ValueError PyGObject raises.
unsafe fn enum_nick(get_type: unsafe extern "C" fn() -> c_ulong, value: c_int) -> PyResult<String> {
    let class = g_type_class_ref(get_type());
    let enum_value = g_enum_get_value(class, value);
    let nick = if enum_value.is_null() || (*enum_value).value_nick.is_null() {
        None
    } else {
        Some(
            CStr::from_ptr((*enum_value).value_nick)
                .to_string_lossy()
                .into_owned(),
        )
    };
    g_type_class_unref(class);
    match nick {
        Some(nick) => Ok(nick),
        None => err(format!("ValueError: invalid enum value: {value}")),
    }
}

unsafe fn cstr_or_none(ptr: *const c_char) -> String {
    if ptr.is_null() {
        "None".to_string()
    } else {
        CStr::from_ptr(ptr).to_string_lossy().into_owned()
    }
}

/// retry_text() from fp-test.py: a retry error becomes `retry: <nick>`,
/// anything else its GLib error string. Takes ownership of the error.
///
/// Note: the Python check compares error.domain against
/// "fp - device - retry-quark", but libfprint's quark string is
/// "fp - device - retry - quark", so that branch never fires there and the
/// full error string is printed instead. This port compares the quark
/// itself, i.e. it does what the Python code plainly intends.
unsafe fn retry_text(error: *mut GError) -> PyResult<String> {
    let text = retry_text_borrowed(error);
    if !error.is_null() {
        g_error_free(error);
    }
    text
}

/// retry_text() for a transfer-none error (the enroll progress callback):
/// same text, but the error stays the caller's.
unsafe fn retry_text_borrowed(error: *const GError) -> PyResult<String> {
    if error.is_null() {
        return Ok(String::new());
    }
    if (*error).domain == fp_device_retry_quark() {
        Ok(format!(
            "retry: {}",
            enum_nick(fp_device_retry_get_type, (*error).code)?
        ))
    } else {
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
        Ok(format!("{domain}: {message} ({})", (*error).code))
    }
}

fn say(msg: &str) {
    // SAFETY: GLib date/time calls with a valid format string.
    let stamp = unsafe {
        let now = g_date_time_new_now_local();
        if now.is_null() {
            String::new()
        } else {
            let text = g_date_time_format(now, c"%H:%M:%S".as_ptr());
            let stamp = if text.is_null() {
                String::new()
            } else {
                let stamp = CStr::from_ptr(text).to_string_lossy().into_owned();
                g_free(text.cast());
                stamp
            };
            g_date_time_unref(now);
            stamp
        }
    };
    println!("{stamp} {msg}");
}

/// An OSError as Python prints it: `FileNotFoundError: [Errno 2] No such
/// file or directory: 'path'`.
fn py_io_error(e: &std::io::Error, path: &OsStr) -> PyError {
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
            PyError(format!(
                "{class}: [Errno {errno}] {text}: '{}'",
                path.to_string_lossy()
            ))
        }
        None => PyError(format!("OSError: {e}")),
    }
}

fn write_file(path: &OsStr, data: &[u8]) -> PyResult<()> {
    std::fs::write(path, data).map_err(|e| py_io_error(&e, path))
}

// ---- device access ----------------------------------------------------------

/// One context for the whole run, as fprintd keeps it: it owns the USB
/// context the devices use. Deliberately leaked, like the Python global.
fn device() -> PyResult<*mut c_void> {
    // SAFETY: libfprint's public C API; the returned device is owned by the
    // leaked context, so it stays valid for the rest of the run.
    unsafe {
        let ctx = fp_context_new();
        fp_context_enumerate(ctx);
        let arr = fp_context_get_devices(ctx);
        for i in 0..(*arr).len as usize {
            let dev = *(*arr).pdata.add(i);
            let driver = fp_device_get_driver(dev);
            if !driver.is_null() && CStr::from_ptr(driver).to_bytes() == b"vfs495" {
                return Ok(dev);
            }
        }
    }
    err("no vfs495 device (is the module built, and the sensor free?)")
}

fn open_sync(dev: *mut c_void) -> PyResult<()> {
    let mut error: *mut GError = std::ptr::null_mut();
    // SAFETY: dev comes from device(); error is a valid out-parameter.
    let ok = unsafe { fp_device_open_sync(dev, std::ptr::null_mut(), &mut error) };
    if ok != 0 {
        Ok(())
    } else {
        // SAFETY: error was set by the call above.
        err(unsafe { take_glib_error(error) }.unwrap_or_default())
    }
}

fn close_sync(dev: *mut c_void) -> PyResult<()> {
    let mut error: *mut GError = std::ptr::null_mut();
    // SAFETY: dev comes from device(); error is a valid out-parameter.
    let ok = unsafe { fp_device_close_sync(dev, std::ptr::null_mut(), &mut error) };
    if ok != 0 {
        Ok(())
    } else {
        // SAFETY: error was set by the call above.
        err(unsafe { take_glib_error(error) }.unwrap_or_default())
    }
}

/// Run `body` with the device open, closing it afterwards even on error
/// (the Python try/finally). A close error replaces the body's result,
/// as an exception in a finally block does.
fn with_open_device<T>(dev: *mut c_void, body: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    open_sync(dev)?;
    let result = body();
    close_sync(dev)?;
    result
}

fn cmd_list() -> PyResult<()> {
    // SAFETY: libfprint's public C API; strings are owned by the devices,
    // which are owned by ctx, unreffed only after printing.
    unsafe {
        let ctx = fp_context_new();
        fp_context_enumerate(ctx);
        let arr = fp_context_get_devices(ctx);
        let mut result = Ok(());
        for i in 0..(*arr).len as usize {
            let dev = *(*arr).pdata.add(i);
            match enum_nick(fp_scan_type_get_type, fp_device_get_scan_type(dev)) {
                Ok(nick) => println!(
                    "{} {} {} {}",
                    cstr_or_none(fp_device_get_driver(dev)),
                    cstr_or_none(fp_device_get_device_id(dev)),
                    cstr_or_none(fp_device_get_name(dev)),
                    nick
                ),
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        g_object_unref(ctx);
        result
    }
}

fn cmd_open() -> PyResult<()> {
    let dev = device()?;
    let t = Instant::now();
    open_sync(dev)?;
    say(&format!("opened in {:.2} s", t.elapsed().as_secs_f64()));
    close_sync(dev)?;
    say("closed");
    Ok(())
}

/// A cancellable that fires after `seconds` (None: never).
fn cancel_after(seconds: Option<f64>) -> *mut c_void {
    // SAFETY: g_cancellable_new returns a new object we own one reference to.
    let cancellable = unsafe { g_cancellable_new() };
    if let Some(seconds) = seconds {
        // Python: `if seconds:` — zero never fires; a negative timer fires
        // at once. Infinity/NaN timers never fire in practice either.
        if seconds != 0.0 && seconds.is_finite() {
            let addr = cancellable as usize;
            // The timer thread holds its own reference, as the Python
            // Timer's bound-method closure keeps the cancellable alive.
            // SAFETY: cancellable is a live GObject.
            unsafe { g_object_ref(cancellable) };
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs_f64(seconds.max(0.0)));
                // SAFETY: addr is the cancellable, kept alive by the
                // reference taken above and released here.
                unsafe {
                    g_cancellable_cancel(addr as *mut c_void);
                    g_object_unref(addr as *mut c_void);
                }
            });
        }
    }
    cancellable
}

fn cmd_capture(n: i64, prefix: &OsStr, timeout: Option<f64>) -> PyResult<()> {
    let dev = device()?;
    with_open_device(dev, || {
        for k in 1..=n {
            say(&format!("[{k}/{n}] swipe now"));
            let cancellable = cancel_after(timeout);
            let mut error: *mut GError = std::ptr::null_mut();
            // SAFETY: dev is open; cancellable and error are valid.
            let image = unsafe { fp_device_capture_sync(dev, 1, cancellable, &mut error) };
            // SAFETY: our reference from cancel_after; the timer, if any,
            // holds its own.
            unsafe { g_object_unref(cancellable) };
            if image.is_null() {
                // SAFETY: error was set by the call above.
                say(&format!("   {}", unsafe { retry_text(error) }?));
                continue;
            }
            // SAFETY: image is a live FpImage we own; its data is valid
            // until it is unreffed below.
            let result = unsafe {
                let (w, h) = (fp_image_get_width(image), fp_image_get_height(image));
                let mut len: usize = 0;
                let data = fp_image_get_data(image, &mut len);
                let data = if data.is_null() {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(data, len)
                };
                let mut path = prefix.as_bytes().to_vec();
                path.extend_from_slice(format!(".{k}.pgm").as_bytes());
                let path = OsString::from_vec(path);
                let mut pgm = format!("P5\n{w} {h}\n255\n").into_bytes();
                pgm.extend_from_slice(data);
                let written = write_file(&path, &pgm);
                let minutiae = fp_image_get_minutiae(image);
                let result = written.and_then(|()| {
                    if minutiae.is_null() {
                        // len(None) in the Python original.
                        err("TypeError: object of type 'NoneType' has no len()")
                    } else {
                        say(&format!(
                            "   {w}x{h}, {} minutiae -> {}",
                            (*minutiae).len,
                            path.to_string_lossy()
                        ));
                        Ok(())
                    }
                });
                g_object_unref(image);
                result
            };
            result?;
        }
        Ok(())
    })
}

unsafe extern "C" fn enroll_progress(
    _device: *mut c_void,
    stage: c_int,
    _print: *mut c_void,
    user_data: *mut c_void,
    error: *mut GError,
) {
    // SAFETY: user_data points at the stages count in cmd_enroll, alive for
    // the whole enroll_sync call; error is transfer-none here, hence the
    // borrowed variant that does not free it.
    let stages = unsafe { *(user_data as *const c_int) };
    if !error.is_null() {
        let text = match unsafe { retry_text_borrowed(error) } {
            Ok(text) => text,
            Err(e) => e.0,
        };
        say(&format!("   {text}; swipe again"));
    } else {
        say(&format!(
            "   stage {stage}/{stages} done{}",
            if stage < stages { "; swipe again" } else { "" }
        ));
    }
}

fn cmd_enroll(path: &OsStr) -> PyResult<()> {
    let dev = device()?;
    let mut template: *mut c_void = std::ptr::null_mut();
    let mut enrolled: *mut c_void = std::ptr::null_mut();
    let result = with_open_device(dev, || {
        // SAFETY: dev is open; template/enrolled are owned by us and
        // unreffed after the device is closed, below.
        unsafe {
            template = fp_print_new(dev);
            fp_print_set_finger(template, FP_FINGER_RIGHT_INDEX);
            let stages = fp_device_get_nr_enroll_stages(dev);
            say(&format!(
                "enrolling: {stages} good swipes needed; swipe now"
            ));
            let mut error: *mut GError = std::ptr::null_mut();
            enrolled = fp_device_enroll_sync(
                dev,
                template,
                std::ptr::null_mut(),
                Some(enroll_progress),
                &stages as *const c_int as *mut c_void,
                &mut error,
            );
            if enrolled.is_null() {
                return err(take_glib_error(error).unwrap_or_default());
            }
            let mut data: *mut u8 = std::ptr::null_mut();
            let mut length: usize = 0;
            let mut error: *mut GError = std::ptr::null_mut();
            if fp_print_serialize(enrolled, &mut data, &mut length, &mut error) == 0 {
                return err(take_glib_error(error).unwrap_or_default());
            }
            let bytes = if data.is_null() {
                Vec::new()
            } else {
                let bytes = std::slice::from_raw_parts(data, length).to_vec();
                g_free(data.cast());
                bytes
            };
            write_file(path, &bytes)?;
            say(&format!("enrolled -> {}", path.to_string_lossy()));
            Ok(())
        }
    });
    // SAFETY: both are ours (or null); unreffing after close, as the Python
    // locals drop after the finally block.
    unsafe {
        if !enrolled.is_null() {
            g_object_unref(enrolled);
        }
        if !template.is_null() {
            g_object_unref(template);
        }
    }
    result
}

fn cmd_verify(path: &OsStr, n: i64) -> PyResult<()> {
    let dev = device()?;
    let mut enrolled: *mut c_void = std::ptr::null_mut();
    let result = with_open_device(dev, || {
        let bytes = std::fs::read(path).map_err(|e| py_io_error(&e, path))?;
        // SAFETY: dev is open; enrolled is owned by us and unreffed after
        // the device is closed, below.
        unsafe {
            let mut error: *mut GError = std::ptr::null_mut();
            enrolled = fp_print_deserialize(bytes.as_ptr(), bytes.len(), &mut error);
            if enrolled.is_null() {
                return err(take_glib_error(error).unwrap_or_default());
            }
            let mut results: Vec<bool> = Vec::new();
            for k in 1..=n {
                say(&format!("[{k}/{n}] swipe now"));
                let mut matched: c_int = 0;
                let mut print: *mut c_void = std::ptr::null_mut();
                let mut error: *mut GError = std::ptr::null_mut();
                let ok = fp_device_verify_sync(
                    dev,
                    enrolled,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut matched,
                    &mut print,
                    &mut error,
                );
                if !print.is_null() {
                    g_object_unref(print);
                }
                if ok == 0 {
                    say(&format!("   {}", retry_text(error)?));
                } else {
                    results.push(matched != 0);
                    say(if matched != 0 {
                        "   MATCH"
                    } else {
                        "   no match"
                    });
                }
            }
            say(&format!(
                "{} of {} swipes matched",
                results.iter().filter(|m| **m).count(),
                results.len()
            ));
            Ok(())
        }
    });
    // SAFETY: enrolled is ours (or null).
    unsafe {
        if !enrolled.is_null() {
            g_object_unref(enrolled);
        }
    }
    result
}

// ---- Python argument parsing ------------------------------------------------

/// int(s) with base 10, including Python's whitespace, sign and digit
/// underscores. Absurdly large values saturate instead of growing a bignum.
fn py_int(s: &OsStr) -> PyResult<i64> {
    let text = s.to_string_lossy();
    let invalid = || {
        PyError(format!(
            "ValueError: invalid literal for int() with base 10: '{text}'"
        ))
    };
    let t = text.trim();
    let (negative, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let bytes = digits.as_bytes();
    if bytes.is_empty()
        || !bytes[0].is_ascii_digit()
        || !bytes[bytes.len() - 1].is_ascii_digit()
        || !bytes.iter().all(|b| b.is_ascii_digit() || *b == b'_')
        || digits.contains("__")
    {
        return Err(invalid());
    }
    let mut value: i64 = 0;
    for b in bytes.iter().filter(|b| b.is_ascii_digit()) {
        value = value.saturating_mul(10).saturating_add(i64::from(b - b'0'));
    }
    Ok(if negative { -value } else { value })
}

/// float(s), including Python's inf/infinity/nan spellings and underscores.
fn py_float(s: &OsStr) -> PyResult<f64> {
    let text = s.to_string_lossy();
    let invalid = || {
        PyError(format!(
            "ValueError: could not convert string to float: '{text}'"
        ))
    };
    let t = text.trim();
    let (negative, rest) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let lower = rest.to_ascii_lowercase();
    let magnitude = match lower.as_str() {
        "inf" | "infinity" => f64::INFINITY,
        "nan" => f64::NAN,
        _ => {
            if rest.is_empty()
                || rest.starts_with('_')
                || rest.ends_with('_')
                || rest.contains("__")
            {
                return Err(invalid());
            }
            rest.replace('_', "")
                .parse::<f64>()
                .map_err(|_| invalid())?
        }
    };
    Ok(if negative { -magnitude } else { magnitude })
}

// ---- env defaults -----------------------------------------------------------

/// The repo root: the first ancestor of the executable, then of the working
/// directory, that holds the driver tree.
fn repo_root() -> PathBuf {
    let mut starts: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        starts.push(std::fs::canonicalize(&exe).unwrap_or(exe));
    }
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    for start in &starts {
        for dir in start.ancestors() {
            if dir.join("driver/tool-rs/Cargo.toml").is_file()
                || dir.join("driver/tools/fp-test.py").is_file()
            {
                return dir.to_path_buf();
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn set_env_defaults() {
    // os.environ.setdefault: a variable that is set, even empty, is kept.
    let need_drivers = std::env::var_os("FP_TOD_DRIVERS_DIR").is_none();
    let need_commands = std::env::var_os("VFS495_COMMANDS").is_none();
    if need_drivers || need_commands {
        let root = repo_root();
        if need_drivers {
            std::env::set_var("FP_TOD_DRIVERS_DIR", root.join("build/driver"));
        }
        if need_commands {
            std::env::set_var("VFS495_COMMANDS", root.join("captures/vfs495-commands.bin"));
        }
    }
}

fn run(args: &[OsString]) -> PyResult<()> {
    let first = args.first().map(|a| a.as_os_str());
    if first == Some(OsStr::new("list")) {
        cmd_list()
    } else if first == Some(OsStr::new("open")) {
        cmd_open()
    } else if first == Some(OsStr::new("capture")) && (args.len() == 3 || args.len() == 4) {
        let n = py_int(&args[1])?;
        let timeout = if args.len() == 4 {
            Some(py_float(&args[3])?)
        } else {
            None
        };
        cmd_capture(n, &args[2], timeout)
    } else if first == Some(OsStr::new("enroll")) && args.len() == 2 {
        cmd_enroll(&args[1])
    } else if first == Some(OsStr::new("verify")) && (args.len() == 2 || args.len() == 3) {
        let n = if args.len() == 3 {
            py_int(&args[2])?
        } else {
            5
        };
        cmd_verify(&args[1], n)
    } else {
        // sys.exit(__doc__): the docstring plus a newline, to stderr.
        eprintln!("{USAGE}");
        std::process::exit(1);
    }
}

fn main() {
    set_env_defaults();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("{}", e.0);
        std::process::exit(1);
    }
}
