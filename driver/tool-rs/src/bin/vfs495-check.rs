//! vfs495-check: can fprintd use the VFS495 reader?
//!
//! Checks that the reader is on USB, that the driver module is installed, and that libfprint
//! loads the module and finds the reader, the way fprintd does. Needs no root and does not
//! open the reader. The package runs it after every libfprint upgrade.
//!
//! ```text
//!   vfs495-check            report, exit 0 if usable, 1 if not
//!   vfs495-check --quiet    only report problems
//! ```
//!
//! Rust port of `driver/tools/check.py`; same output and exit codes. The source
//! directory in the fix hint comes from `VFS495_SOURCE_DIR` when that is set
//! (the Python original had `@SOURCE_DIR@` substituted by the packaging), and
//! is the literal `@SOURCE_DIR@` otherwise.

use std::ffi::{c_char, c_uint, c_void, CStr, OsStr};
use std::io::{self, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const VID: &str = "138a";
const PID: &str = "003f";
const MODULE_NAME: &str = "libfprint-tod-vfs495.so";

fn fix_hint() -> String {
    let dir = std::env::var("VFS495_SOURCE_DIR")
        .unwrap_or_else(|_| option_env!("VFS495_SOURCE_DIR").unwrap_or("@SOURCE_DIR@").to_string());
    format!("rebuild and reinstall the driver: cd {dir} && sudo driver/tools/install-driver.sh")
}

fn reader_on_usb() -> bool {
    let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") else {
        return false;
    };
    for entry in entries.flatten() {
        let d = entry.path();
        let vendor = std::fs::read_to_string(d.join("idVendor"));
        let product = std::fs::read_to_string(d.join("idProduct"));
        if let (Ok(vendor), Ok(product)) = (vendor, product) {
            if vendor.trim() == VID && product.trim() == PID {
                return true;
            }
        }
    }
    false
}

fn module_path() -> Option<String> {
    let dirs: Vec<String> = match std::env::var("FP_TOD_DRIVERS_DIR") {
        Ok(dir) if !dir.is_empty() => vec![dir],
        _ => ["/usr/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib"]
            .iter()
            .map(|libdir| format!("{libdir}/libfprint-2/tod-1"))
            .collect(),
    };
    for d in dirs {
        let p = format!("{d}/{MODULE_NAME}");
        if Path::new(&p).exists() {
            return Some(p);
        }
    }
    None
}

// ---- libfprint FFI (only what the --enumerate child needs) ------------------

#[repr(C)]
struct GPtrArray {
    pdata: *mut *mut c_void,
    len: c_uint,
}

extern "C" {
    fn fp_context_new() -> *mut c_void;
    fn fp_context_enumerate(context: *mut c_void);
    fn fp_context_get_devices(context: *mut c_void) -> *mut GPtrArray;
    fn fp_device_get_driver(device: *mut c_void) -> *const c_char;
}

/// Runs in a child process: libfprint's drivers as fprintd sees them, one per line.
fn enumerate_child() -> ! {
    // SAFETY: libfprint's public C API, called as in check.py's ctypes version.
    // The context and devices are deliberately never freed: this is a
    // throwaway process that exits right after printing.
    unsafe {
        let ctx = fp_context_new();
        fp_context_enumerate(ctx);
        let arr = fp_context_get_devices(ctx);
        let mut out = io::stdout().lock();
        for i in 0..(*arr).len as usize {
            let driver = fp_device_get_driver(*(*arr).pdata.add(i));
            if driver.is_null() {
                // check.py: None.decode() raised AttributeError, exit 1.
                eprintln!("AttributeError: 'NoneType' object has no attribute 'decode'");
                std::process::exit(1);
            }
            match CStr::from_ptr(driver).to_str() {
                Ok(name) => {
                    let _ = writeln!(out, "{name}");
                    let _ = out.flush();
                }
                Err(_) => {
                    // check.py: bytes.decode() raised UnicodeDecodeError, exit 1.
                    eprintln!("UnicodeDecodeError: driver name is not valid UTF-8");
                    std::process::exit(1);
                }
            }
        }
    }
    std::process::exit(0); // skip teardown: nothing to clean up in a throwaway process
}

fn read_pipe<R: Read + Send + 'static>(mut pipe: R) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe.read_to_end(&mut buf);
        buf
    })
}

/// Wait for `child`, killing it after `timeout` (as subprocess.run(timeout=) does).
/// Returns (exit code in Python's convention, stdout, stderr), or None on timeout.
fn wait_timeout(child: &mut Child, timeout: Duration) -> Option<(i32, Vec<u8>, Vec<u8>)> {
    let out_thread = child.stdout.take().map(read_pipe);
    let err_thread = child.stderr.take().map(read_pipe);
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(t) = out_thread {
                        let _ = t.join();
                    }
                    if let Some(t) = err_thread {
                        let _ = t.join();
                    }
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                // Cannot happen for a child we spawned and have not waited on.
                let _ = child.kill();
                break child.wait().ok()?;
            }
        }
    };
    let stdout = out_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    let stderr = err_thread.and_then(|t| t.join().ok()).unwrap_or_default();
    // Python reports a signal death as -signal.
    let code = status
        .code()
        .unwrap_or_else(|| -status.signal().unwrap_or(0));
    Some((code, stdout, stderr))
}

fn libfprint_drivers() -> io::Result<(Vec<String>, String)> {
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--enumerate")
        .env("G_MESSAGES_DEBUG", "libfprint-tod")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let Some((returncode, stdout, stderr)) = wait_timeout(&mut child, Duration::from_secs(30))
    else {
        return Ok((
            Vec::new(),
            "libfprint did not finish enumerating within 30 s".to_string(),
        ));
    };
    let stderr = String::from_utf8_lossy(&stderr);
    let mut notes: Vec<&str> = stderr
        .lines()
        .filter(|l| {
            l.contains("Impossible to load")
                || l.contains("symbol")
                || l.contains("doesn't expose")
                || l.contains("CRITICAL")
        })
        // l.split(": ", 2)[-1]: at most two splits, keep the last piece.
        .map(|l| l.splitn(3, ": ").last().unwrap_or(l))
        .collect();
    if returncode != 0 && notes.is_empty() {
        notes = stderr
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .into_iter()
            .collect();
        if notes.is_empty() {
            return Ok((
                String::from_utf8_lossy(&stdout)
                    .split_whitespace()
                    .map(str::to_string)
                    .collect(),
                format!("exit status {returncode}"),
            ));
        }
    }
    Ok((
        String::from_utf8_lossy(&stdout)
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        notes.join("; "),
    ))
}

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if args.iter().any(|a| a == OsStr::new("--enumerate")) {
        enumerate_child();
    }
    let quiet = args.iter().any(|a| a == OsStr::new("--quiet"));
    let mut problems: Vec<String> = Vec::new();
    if !reader_on_usb() {
        problems.push("the VFS495 reader (138a:003f) is not on USB".to_string());
    }
    let module = module_path();
    if module.is_none() {
        problems.push(format!("{MODULE_NAME} is not installed"));
    } else if reader_on_usb() {
        match libfprint_drivers() {
            Ok((drivers, notes)) => {
                if !drivers.iter().any(|d| d == "vfs495") {
                    problems.push(
                        "libfprint does not load the driver".to_string()
                            + &if notes.is_empty() {
                                String::new()
                            } else {
                                format!(" ({notes})")
                            },
                    );
                }
            }
            Err(e) => {
                // check.py let the OSError from subprocess.run propagate.
                eprintln!("OSError: {e}");
                std::process::exit(1);
            }
        }
    }
    if !problems.is_empty() {
        eprintln!("vfs495-check: fingerprint login is not available:");
        for p in &problems {
            eprintln!("  - {p}");
        }
        if module.is_some() || !reader_on_usb() {
            eprintln!("  To fix: {}", fix_hint());
        }
        std::process::exit(1);
    }
    if !quiet {
        // module is Some here: its absence is a problem, handled above.
        println!(
            "vfs495-check: ok (reader on USB, {} loaded by libfprint)",
            module.as_deref().unwrap_or_default()
        );
    }
}
