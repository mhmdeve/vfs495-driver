//! Port of `vfs495-diag.c`: beta diagnostics, an opt-in record of every
//! swipe and session event. Off unless the diagnostics folder exists and
//! its "until" file names a time in the future (`vfs495-diag
//! on|off|status|bundle`, driver/tools/diag.sh).
//!
//! ```text
//! DIR/events.log      one line per session event: wall clock, ms since open, text
//! DIR/SWIPE/          per swipe, named by its time:
//!   swipe.json        verdict, the stitcher's measurements, timings, sensor status
//!   stream.dec        the decrypted swipe stream (272-byte frames)
//!   image.pgm         the stitched image, also for rejected swipes
//! ```
//!
//! The data is a fingerprint: DIR is root-only (0700, files 0600), the
//! oldest swipes are deleted beyond `VFS495_DIAG_MAX_SWIPES`, and recording
//! stops by itself at the "until" time. Every path that is read, written
//! or deleted is checked with `lstat`/`O_NOFOLLOW` exactly as the C code
//! did, so a symlink planted in (or as) the folder is never followed:
//! the folder must be a real directory, "until"/"events.log"/swipe files
//! are opened `O_NOFOLLOW`, and pruning only deletes regular files inside
//! real directories whose names match the swipe pattern.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;

use crate::assemble::Vfs495AssembleInfo;
use crate::image::Vfs495DecodeInfo;
use crate::{
    g_free, g_get_monotonic_time, g_get_real_time, g_getenv, g_log, g_strerror, gboolean, gsize,
    guint, guint16, guint8, FALSE, VFS495_MAIN_WIDTH, VFS495_VERSION,
};

// G_LOG_LEVEL_WARNING; g_warning() is g_log(NULL, WARNING, ...) when
// G_LOG_USE_STRUCTURED is not defined, as in this project's builds.
const G_LOG_LEVEL_WARNING: c_int = 1 << 4;

/// or `$VFS495_DIAG_DIR`
pub const VFS495_DIAG_DIR: &str = "/var/lib/vfs495-driver/diag";
/// about 0.5 MB each
pub const VFS495_DIAG_MAX_SWIPES: usize = 500;
/// then events.log -> .1
pub const VFS495_DIAG_MAX_EVENTS: u64 = 8 * 1024 * 1024;

// Linux open(2) flags (the driver is Linux-only: libfprint TOD + fprintd).
const O_CLOEXEC: i32 = 0o2000000;
const O_NOFOLLOW: i32 = 0o400000;

#[repr(C)]
pub struct Vfs495Diag {
    ref_count: AtomicI32,
    dir: PathBuf,
    opened: i64,     // monotonic, for the event times
    lock: Mutex<()>, // events and pruning
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Vfs495DiagSwipe {
    pub action: *const c_char, // enroll, verify, identify, capture
    pub verdict: *const c_char,
    pub error: *const c_char, // the stitcher's message, or NULL
    pub lines: c_int,
    pub decoded: Vfs495DecodeInfo,
    pub info: Vfs495AssembleInfo,
    // milliseconds
    pub setup_ms: f64, // sensor setup before this arming, 0 if none
    pub wait_ms: f64,  // arming to first data
    pub swipe_ms: f64, // first data to the end of the stream
    pub decode_ms: f64,
    pub assemble_ms: f64,
    pub stream_bytes: guint,
    pub after_abort: guint, // bytes the sensor pushed after the abort
    pub abort_status: guint16,
    pub port_reset: gboolean, // the setup reset the USB port
    pub recovering: gboolean, // the capture followed an error
    pub early: gboolean,      // processed when the finger left, before the stream ended
    pub off_line: c_int,      // where the finger left (early only)
}

impl Default for Vfs495DiagSwipe {
    fn default() -> Self {
        // SAFETY: all fields are plain data / nullable pointers; the C
        // code zero-initialises this struct the same way.
        unsafe { std::mem::zeroed() }
    }
}

// ---- GLib date/time FFI (exact formats of the C code) ----------------------

#[repr(C)]
struct GDateTime {
    _private: [u8; 0],
}

extern "C" {
    fn g_date_time_new_now_local() -> *mut GDateTime;
    fn g_date_time_format(datetime: *mut GDateTime, format: *const c_char) -> *mut c_char;
    fn g_date_time_format_iso8601(datetime: *mut GDateTime) -> *mut c_char;
    fn g_date_time_get_microsecond(datetime: *mut GDateTime) -> c_int;
    fn g_date_time_unref(datetime: *mut GDateTime);
    fn g_ascii_strtoll(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> i64;
    fn g_strdup_vprintf(format: *const c_char, args: *mut c_void) -> *mut c_char;
}

/// Take ownership of a g_malloc'd string as a Rust String (lossy: the
/// formats used here are ASCII).
unsafe fn take_g_string(p: *mut c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    unsafe { g_free(p as *mut c_void) };
    s
}

fn wall_clock() -> String {
    unsafe {
        let now = g_date_time_new_now_local();
        let text = take_g_string(g_date_time_format(now, c"%Y-%m-%d %H:%M:%S.%f%z".as_ptr()));
        g_date_time_unref(now);
        text
    }
}

fn warning(message: String) {
    if let Ok(c) = std::ffi::CString::new(message) {
        unsafe {
            g_log(
                std::ptr::null(),
                G_LOG_LEVEL_WARNING,
                c"%s".as_ptr(),
                c.as_ptr(),
            )
        };
    }
}

/// `g_strerror(errno)` for an OS error, as the C warnings printed it.
fn strerror(e: &std::io::Error) -> String {
    let errno = e.raw_os_error().unwrap_or(0);
    unsafe {
        let p = g_strerror(errno);
        if p.is_null() {
            String::new()
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

/// NULL when diagnostics are off.
#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_diag_open() -> *mut Vfs495Diag {
    let dir_env = unsafe { g_getenv(c"VFS495_DIAG_DIR".as_ptr()) };
    let dir: PathBuf = if dir_env.is_null() {
        PathBuf::from(VFS495_DIAG_DIR)
    } else {
        PathBuf::from(std::ffi::OsStr::from_bytes(
            unsafe { CStr::from_ptr(dir_env) }.to_bytes(),
        ))
    };
    // The folder holds fingerprint scans and pruning deletes inside it: it
    // must be a real directory, not a symlink to somewhere else (the path
    // can come from the environment). symlink_metadata is lstat: a symlink
    // to a directory reports file_type().is_symlink(), not is_dir().
    match std::fs::symlink_metadata(&dir) {
        Ok(st) if st.file_type().is_dir() => {}
        _ => return std::ptr::null_mut(),
    }
    let until_path = dir.join("until");
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_CLOEXEC | O_NOFOLLOW)
        .open(&until_path)
    {
        Ok(f) => f,
        Err(_) => return std::ptr::null_mut(),
    };
    let mut buf = [0u8; 32];
    let n = match file.read(&mut buf[..31]) {
        Ok(n) if n > 0 => n,
        _ => return std::ptr::null_mut(),
    };
    buf[n] = 0;
    let end = unsafe {
        let mut endptr: *mut c_char = std::ptr::null_mut();
        let end = g_ascii_strtoll(buf.as_ptr() as *const c_char, &mut endptr, 10);
        if endptr == buf.as_ptr() as *mut c_char || (*endptr != 0 && *endptr != b'\n' as c_char) {
            return std::ptr::null_mut();
        }
        end
    };
    if end <= unsafe { g_get_real_time() } / 1_000_000 {
        return std::ptr::null_mut();
    }
    Box::into_raw(Box::new(Vfs495Diag {
        ref_count: AtomicI32::new(1),
        dir,
        opened: unsafe { g_get_monotonic_time() },
        lock: Mutex::new(()),
    }))
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_diag_ref(diag: *mut Vfs495Diag) -> *mut Vfs495Diag {
    if !diag.is_null() {
        unsafe { &*diag }.ref_count.fetch_add(1, Ordering::Relaxed);
    }
    diag
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_diag_unref(diag: *mut Vfs495Diag) {
    if diag.is_null() {
        return;
    }
    if unsafe { &*diag }.ref_count.fetch_sub(1, Ordering::AcqRel) == 1 {
        drop(unsafe { Box::from_raw(diag) });
    }
}

/// The event write itself, shared by the C variadic entry point and the
/// Rust callers in the driver.
pub unsafe fn diag_event_text(diag: *mut Vfs495Diag, text: &str) {
    if diag.is_null() {
        return;
    }
    let diag = unsafe { &*diag };
    let when = wall_clock();
    let path = diag.dir.join("events.log");

    let _guard = diag.lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(st) = std::fs::metadata(&path) {
        if st.len() > VFS495_DIAG_MAX_EVENTS {
            let mut old = path.clone().into_os_string();
            old.push(".1");
            let _ = std::fs::rename(&path, PathBuf::from(old));
        }
    }
    let opened = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(O_CLOEXEC | O_NOFOLLOW)
        .open(&path);
    if let Ok(mut f) = opened {
        // an existing log keeps no wider permissions than a new one
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        let ms = (unsafe { g_get_monotonic_time() } - diag.opened) as f64 / 1000.0;
        let _ = writeln!(f, "{when} {ms:+9.1} ms  {text}");
    }
}

/// The C header's variadic entry point. Defining a C-variadic function
/// needs Rust 1.99, so it is part of the opt-in `c-abi` feature; the
/// driver itself logs through diag_event_text.
#[cfg(feature = "c-abi")]
#[no_mangle]
pub unsafe extern "C" fn vfs495_diag_event(
    diag: *mut Vfs495Diag,
    format: *const c_char,
    mut args: ...
) {
    if diag.is_null() {
        return;
    }
    // g_strdup_vprintf takes a va_list; VaList is layout-compatible.
    let text = unsafe {
        let p = g_strdup_vprintf(format, &mut args as *mut _ as *mut c_void);
        take_g_string(p)
    };
    unsafe { diag_event_text(diag, &text) };
}

fn json_string(s: &mut Vec<u8>, key: &str, value: Option<&[u8]>) {
    s.extend_from_slice(format!("  \"{key}\": ").as_bytes());
    let Some(value) = value else {
        s.extend_from_slice(b"null,\n");
        return;
    };
    s.push(b'"');
    for &b in value {
        match b {
            b'"' | b'\\' => {
                s.push(b'\\');
                s.push(b);
            }
            0x00..=0x1f => s.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
            _ => s.push(b),
        }
    }
    s.extend_from_slice(b"\",\n");
}

unsafe fn c_bytes<'a>(p: *const c_char) -> Option<&'a [u8]> {
    if p.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(p) }.to_bytes())
    }
}

unsafe fn c_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(p) }.to_str().unwrap_or(""))
    }
}

fn write_file(dir: &Path, name: &str, data: &[u8]) {
    let path = dir.join(name);
    let opened = OpenOptions::new()
        .write(true)
        .create_new(true) // O_CREAT | O_EXCL, as the C g_open
        .mode(0o600)
        .custom_flags(O_CLOEXEC | O_NOFOLLOW)
        .open(&path);
    let mut f = match opened {
        Ok(f) => f,
        Err(e) => {
            warning(format!("diagnostics: {}: {}", path.display(), strerror(&e)));
            return;
        }
    };
    // write_all loops on EINTR itself, as the C loop did, and a
    // short/failed write warns once.
    if let Err(e) = f.write_all(data) {
        warning(format!("diagnostics: {}: {}", path.display(), strerror(&e)));
    }
}

/// A swipe folder of ours: YYYYMMDD-HHMMSS.mmm-action, optionally .N for a
/// same-millisecond second swipe. Pruning deletes, so it must recognise
/// only these -- never any digit-named directory that happens to sit in
/// the folder, and never through a symlink.
fn is_swipe_name(name: &[u8]) -> bool {
    const ACTIONS: [&[u8]; 6] = [
        b"enroll",
        b"verify",
        b"identify",
        b"capture",
        b"other",
        b"unknown",
    ];
    if name.len() < 8 + 1 + 6 + 1 + 3 + 1 + 5 {
        return false;
    }
    if !name[..8].iter().all(|b| b.is_ascii_digit()) || name[8] != b'-' {
        return false;
    }
    if !name[9..15].iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if name[15] != b'.'
        || !name[16].is_ascii_digit()
        || !name[17].is_ascii_digit()
        || !name[18].is_ascii_digit()
        || name[19] != b'-'
    {
        return false;
    }
    for action in ACTIONS {
        let rest = &name[20..];
        if rest.len() >= action.len() && &rest[..action.len()] == action {
            let tail = &rest[action.len()..];
            if tail.is_empty() || (tail.len() >= 2 && tail[0] == b'.' && tail[1].is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

/// Swipe folders are named by time, so sorted names are oldest first.
fn prune(diag: &Vfs495Diag) {
    let Ok(entries) = std::fs::read_dir(&diag.dir) else {
        return;
    };
    let mut swipes: Vec<Vec<u8>> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if is_swipe_name(name.as_bytes()) {
            swipes.push(name.as_bytes().to_vec());
        }
    }
    if swipes.len() <= VFS495_DIAG_MAX_SWIPES {
        return;
    }
    swipes.sort();
    for name in &swipes[..swipes.len() - VFS495_DIAG_MAX_SWIPES] {
        let path = diag.dir.join(std::ffi::OsStr::from_bytes(name));
        // a symlink or a plain file with a swipe-like name is not ours
        match std::fs::symlink_metadata(&path) {
            Ok(st) if st.file_type().is_dir() => {}
            _ => continue,
        }
        for file in ["swipe.json", "stream.dec", "image.pgm"] {
            let fp = path.join(file);
            if let Ok(st) = std::fs::symlink_metadata(&fp) {
                if st.file_type().is_file() {
                    let _ = std::fs::remove_file(&fp);
                }
            }
        }
        let _ = std::fs::remove_dir(&path);
    }
}

/// Thread-safe; plain and image may be NULL.
#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_diag_swipe(
    diag: *mut Vfs495Diag,
    w: *const Vfs495DiagSwipe,
    plain: *const guint8,
    plain_len: gsize,
    image: *const guint8,
    rows: c_int,
) {
    if diag.is_null() {
        return;
    }
    let diag_ref = unsafe { &*diag };
    let w = unsafe { &*w };
    let i = &w.info;

    let (stamp, micro, when) = unsafe {
        let now = g_date_time_new_now_local();
        let stamp = take_g_string(g_date_time_format(now, c"%Y%m%d-%H%M%S".as_ptr()));
        let micro = g_date_time_get_microsecond(now);
        let when = take_g_string(g_date_time_format_iso8601(now));
        g_date_time_unref(now);
        (stamp, micro, when)
    };
    let action = unsafe { c_str(w.action) }.unwrap_or("unknown");
    let name = format!("{stamp}.{:03}-{action}", micro / 1000);
    let mut dir = diag_ref.dir.join(&name);
    let mut k = 2;
    loop {
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => break,
            Err(e) => {
                if e.raw_os_error() != Some(17 /* EEXIST */) || k > 99 {
                    warning(format!(
                        "diagnostics: cannot create {}: {}",
                        dir.display(),
                        strerror(&e)
                    ));
                    return;
                }
                dir = diag_ref.dir.join(format!("{name}.{k}"));
                k += 1;
            }
        }
    }

    let mut json: Vec<u8> = b"{\n".to_vec();
    json_string(&mut json, "time", Some(when.as_bytes()));
    json_string(&mut json, "driver", Some(VFS495_VERSION.as_bytes()));
    json_string(&mut json, "action", unsafe { c_bytes(w.action) });
    json_string(&mut json, "verdict", unsafe { c_bytes(w.verdict) });
    json_string(&mut json, "error", unsafe { c_bytes(w.error) });
    json.extend_from_slice(format!(
        "  \"lines\": {},\n  \"frames\": {},\n  \"sequence_gaps\": {},\n  \"stray_bytes\": {},\n  \"stream_bytes\": {},\n  \"after_abort\": {},\n  \"abort_status\": \"{:04x}\",\n  \"port_reset\": {},\n  \"recovering\": {},\n  \"early\": {},\n  \"off_line\": {},\n",
        w.lines,
        w.decoded.frames,
        w.decoded.gaps,
        w.decoded.stray,
        w.stream_bytes,
        w.after_abort,
        w.abort_status,
        if w.port_reset != FALSE { "true" } else { "false" },
        if w.recovering != FALSE { "true" } else { "false" },
        if w.early != FALSE { "true" } else { "false" },
        w.off_line,
    ).as_bytes());
    let finite = |v: f64| if v.is_finite() { v } else { 0.0 };
    json.extend_from_slice(format!(
        "  \"ms\": {{\"setup\": {:.1}, \"wait\": {:.1}, \"swipe\": {:.1}, \"decode\": {:.1}, \"assemble\": {:.1}}},\n",
        finite(w.setup_ms),
        finite(w.wait_ms),
        finite(w.swipe_ms),
        finite(w.decode_ms),
        finite(w.assemble_ms),
    ).as_bytes());
    json.extend_from_slice(format!(
        "  \"assembly\": {{\"first_line\": {}, \"last_line\": {}, \"rows\": {}, \"bad_columns\": {}, \"region_lines\": {}, \"trusted\": {}, \"confident\": {:.4}, \"fast\": {:.4}, \"still\": {:.4}, \"median_lag\": {:.1}, \"coverage\": {:.4}, \"detail_fraction\": {:.4}}}\n}}\n",
        i.first_line,
        i.last_line,
        i.rows,
        i.bad_columns,
        i.region_lines,
        i.trusted,
        finite(i.confident),
        finite(i.fast),
        finite(i.still_fraction),
        finite(i.median_lag),
        finite(i.coverage),
        finite(i.detail_fraction),
    ).as_bytes());
    write_file(&dir, "swipe.json", &json);
    if !plain.is_null() {
        write_file(&dir, "stream.dec", unsafe {
            std::slice::from_raw_parts(plain, plain_len)
        });
    }
    if !image.is_null() && rows > 0 {
        let hdr = format!("P5\n{} {}\n255\n", VFS495_MAIN_WIDTH, rows);
        let ilen = VFS495_MAIN_WIDTH as usize * rows as usize;
        let mut pgm = Vec::with_capacity(hdr.len() + ilen);
        pgm.extend_from_slice(hdr.as_bytes());
        pgm.extend_from_slice(unsafe { std::slice::from_raw_parts(image, ilen) });
        write_file(&dir, "image.pgm", &pgm);
    }

    let _guard = diag_ref.lock.lock().unwrap_or_else(|e| e.into_inner());
    prune(diag_ref);
}
