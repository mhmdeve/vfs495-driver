//! Core of the VFS495 driver: a Rust port of the former C driver sources
//! (`vfs495-assemble.c`, `vfs495-protocol.c`, `vfs495-commands.c`,
//! `vfs495-image.c`, `vfs495-diag.c`, `vfs495-proto.c`).
//!
//! Every function declared in the old headers is here with identical
//! signature and `#[repr(C)]` types. With the opt-in `c-abi` cargo
//! feature they are also exported `#[no_mangle]`, so the staticlib
//! carries the exact C ABI the C driver, tool and tests linked against;
//! the Rust TOD module and tool link the rlib without it (the module
//! must export only its two entry points, and the variadic
//! `vfs495_diag_event` needs Rust 1.99 to define).
//!
//! Behaviour is preserved deliberately, including error messages and codes,
//! the order of random draws (deterministic mode replays recorded sessions
//! byte for byte), when sequence numbers and IVs advance, and every parser
//! bound. GLib/GIO, GUsb and OpenSSL libcrypto are called through direct
//! FFI, as the C code called them: returned buffers come from `g_malloc`
//! (callers `g_free` them), `GByteArray`/`GBytes`/`GPtrArray` are the real
//! GLib objects, and `GError`s are set with
//! `g_set_error`/`g_set_error_literal`.
//!
//! The only intentional differences are where the C code would crash or
//! invoke undefined behaviour on inputs its callers never produce (a NULL
//! `info`, a descramble entry outside the line, a negative line count):
//! those return an error or are ignored instead. See each module.

#![allow(non_camel_case_types, dead_code)]
// The modules transcribe the C code loop for loop; index loops and the C
// signatures are intentional, and safety contracts are the C headers'.
#![allow(
    clippy::missing_safety_doc,
    clippy::needless_range_loop,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_range_contains,
    clippy::upper_case_acronyms
)]

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};

pub mod assemble;
pub mod commands;
pub mod diag;
pub mod image;
pub mod proto;
pub mod protocol;

// ---- GLib/GIO types (glib-2.0, gio-2.0) -----------------------------------

pub type gboolean = c_int;
pub type guint = c_uint;
pub type guint8 = u8;
pub type guint16 = u16;
pub type guint32 = u32;
pub type guint64 = u64;
pub type gsize = usize;
pub type GQuark = guint32;

pub const TRUE: gboolean = 1;
pub const FALSE: gboolean = 0;

/// `GError` (gerror.h): the three public fields.
#[repr(C)]
pub struct GError {
    pub domain: GQuark,
    pub code: c_int,
    pub message: *mut c_char,
}

/// Opaque `GObject`.
#[repr(C)]
pub struct GObject {
    _private: [u8; 0],
}

/// Opaque `GCancellable`.
#[repr(C)]
pub struct GCancellable {
    _private: [u8; 0],
}

/// `GString` (gstring.h): the three public fields.
#[repr(C)]
pub struct GString {
    pub str_: *mut c_char,
    pub len: gsize,
    pub allocated_len: gsize,
}

/// `GQueue` (gqueue.h): head/tail/length; the list nodes are only ever
/// touched through the g_queue_* functions.
#[repr(C)]
pub struct GQueue {
    pub head: *mut c_void,
    pub tail: *mut c_void,
    pub length: guint,
}

/// Opaque `GBytes`.
#[repr(C)]
pub struct GBytes {
    _private: [u8; 0],
}

/// `GByteArray` (garray.h): the two public fields.
#[repr(C)]
pub struct GByteArray {
    pub data: *mut guint8,
    pub len: guint,
}

/// `GPtrArray` (garray.h): the two public fields.
#[repr(C)]
pub struct GPtrArray {
    pub pdata: *mut *mut c_void,
    pub len: guint,
}

// GIOErrorEnum values used by the C code (gioenums.h).
pub const G_IO_ERROR_FAILED: c_int = 0;
pub const G_IO_ERROR_CANCELLED: c_int = 19;
pub const G_IO_ERROR_INVALID_DATA: c_int = 35;

// G_LOG_LEVEL_DEBUG (gmessages.h); g_debug() is g_log(NULL, DEBUG, ...)
// when G_LOG_USE_STRUCTURED is not defined, as in this project's builds.
pub(crate) const G_LOG_LEVEL_DEBUG: c_int = 1 << 7;

extern "C" {
    fn g_io_error_quark() -> GQuark;
    fn g_set_error(
        error: *mut *mut GError,
        domain: GQuark,
        code: c_int,
        format: *const c_char,
        ...
    );
    fn g_set_error_literal(
        error: *mut *mut GError,
        domain: GQuark,
        code: c_int,
        message: *const c_char,
    );
    fn g_log(domain: *const c_char, level: c_int, format: *const c_char, ...);
    fn g_malloc(n_bytes: gsize) -> *mut c_void;
    fn g_malloc0(n_bytes: gsize) -> *mut c_void;
    fn g_free(mem: *mut c_void);
    fn g_memdup2(mem: *const c_void, byte_size: gsize) -> *mut c_void;
    fn g_get_num_processors() -> guint;

    fn g_byte_array_new() -> *mut GByteArray;
    fn g_byte_array_sized_new(reserved_size: guint) -> *mut GByteArray;
    fn g_byte_array_append(
        array: *mut GByteArray,
        data: *const guint8,
        len: guint,
    ) -> *mut GByteArray;
    fn g_byte_array_set_size(array: *mut GByteArray, length: guint) -> *mut GByteArray;
    fn g_byte_array_unref(array: *mut GByteArray) -> gboolean;
    fn g_byte_array_free(array: *mut GByteArray, free_segment: gboolean) -> *mut guint8;

    fn g_bytes_new(data: *const c_void, size: gsize) -> *mut GBytes;
    fn g_bytes_get_data(bytes: *mut GBytes, size: *mut gsize) -> *const c_void;
    fn g_bytes_unref(bytes: *mut GBytes);

    fn g_ptr_array_new_with_free_func(
        element_free_func: Option<extern "C" fn(*mut c_void)>,
    ) -> *mut GPtrArray;
    fn g_ptr_array_add(array: *mut GPtrArray, data: *mut c_void);
    fn g_ptr_array_unref(array: *mut GPtrArray) -> gboolean;

    fn g_file_get_contents(
        filename: *const c_char,
        contents: *mut *mut c_char,
        length: *mut gsize,
        error: *mut *mut GError,
    ) -> gboolean;

    fn g_object_ref(object: *mut c_void) -> *mut c_void;
    fn g_object_unref(object: *mut c_void);
    fn g_error_free(error: *mut GError);
    fn g_error_matches(error: *const GError, domain: GQuark, code: c_int) -> gboolean;
    fn g_get_monotonic_time() -> i64;
    fn g_get_real_time() -> i64;
    fn g_usleep(microseconds: c_ulong);
    fn g_getenv(variable: *const c_char) -> *const c_char;
    fn g_strdup(str_: *const c_char) -> *mut c_char;
    fn g_print(format: *const c_char, ...);
    fn g_printerr(format: *const c_char, ...);
    fn g_strerror(errnum: c_int) -> *const c_char;
    fn g_byte_array_ref(array: *mut GByteArray) -> *mut GByteArray;
    fn g_bytes_get_size(bytes: *mut GBytes) -> gsize;
    fn g_cancellable_new() -> *mut GCancellable;
    fn g_cancellable_cancel(cancellable: *mut GCancellable);
    fn g_cancellable_is_cancelled(cancellable: *mut GCancellable) -> gboolean;

    // libc
    fn explicit_bzero(s: *mut c_void, n: gsize);
}

/// `g_set_error_literal(error, G_IO_ERROR, code, message)`.
pub(crate) unsafe fn set_error_literal(error: *mut *mut GError, code: c_int, message: &[u8]) {
    debug_assert_eq!(message.last(), Some(&0));
    unsafe {
        g_set_error_literal(
            error,
            g_io_error_quark(),
            code,
            message.as_ptr() as *const c_char,
        )
    }
}

/// The `g_debug(...)` calls of the C code, with a literal format string.
pub(crate) unsafe fn g_debug_literal(message: &[u8]) {
    debug_assert_eq!(message.last(), Some(&0));
    unsafe {
        g_log(
            std::ptr::null(),
            G_LOG_LEVEL_DEBUG,
            message.as_ptr() as *const c_char,
        )
    }
}

pub(crate) unsafe fn bzero(ptr: *mut c_void, n: gsize) {
    if !ptr.is_null() && n > 0 {
        unsafe { explicit_bzero(ptr, n) }
    }
}

// ---- shared constants from the headers ------------------------------------

pub const VFS495_LINE_WIDTH: c_int = 264;
pub const VFS495_MAIN_WIDTH: c_int = 200;
pub const VFS495_REPLY_MAX: c_int = 16384;
pub const VFS495_RSA_LEN: c_int = 256;
pub const VFS495_STREAM_MAX_BYTES: gsize = 8 * 1024 * 1024;
pub const VFS495_KEY_FIELD_LEN: c_int = 96;
pub const VFS495_NO_KEY: guint16 = 0xFFFF;
pub const VFS495_FLAG_FLASH_SIGNATURE: guint8 = 0x01;
pub const VFS495_OFF_SMOOTH: c_int = 16;
pub const VFS495_OFF_MIN_TAIL: c_int = 300;
pub const VFS495_OFF_MAX_TAIL: c_int = 1000;
pub const VFS495_OFF_MIN_LINES: c_int = 400;

// vfs495-protocol.h endpoints, commands and timing
pub const VFS495_EP_OUT: c_int = 0x01;
pub const VFS495_EP_CMD_IN: c_int = 0x81;
pub const VFS495_EP_DATA_IN: c_int = 0x82;
pub const VFS495_DATA_CHUNK: c_int = 16384;
pub const VFS495_CMD_ABORT: guint8 = 0x04;
pub const VFS495_CMD_FINGER_STATE: guint8 = 0x17;
pub const VFS495_CMD_FLASH_READ: guint8 = 0x1f;
pub const VFS495_FLASH_BLOCK_LEN: c_int = 4096;
pub const VFS495_FLASH_KEY_OFFSET: c_int = 1718;
pub const VFS495_FLASH_SETTLE_MS: c_int = 20;
pub const VFS495_POLL_INTERVAL_MS: c_int = 50;
pub const VFS495_SWIPE_QUIET_START_MS: c_int = 300;
pub const VFS495_SWIPE_QUIET_MS: c_int = 80;
pub const VFS495_SWIPE_START_BYTES: c_int = 50 * 272;
pub const VFS495_SWIPE_LIMIT_MS: c_int = 4000;
pub const VFS495_READ_LEN: c_int = 1088;
pub const VFS495_READ_QUEUE: c_int = 4;

/// The driver version: meson passes it in (`VFS495_VERSION`, as it did to
/// the C compiler); a bare cargo build uses the crate version, which is
/// kept equal to the meson project version.
pub const VFS495_VERSION: &str = match option_env!("VFS495_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

// c_ulong is part of the BN_set_word signature in protocol.rs.
pub(crate) type BN_ULONG = c_ulong;

// Layout of the #[repr(C)] types must match the C headers exactly; these
// sizes/alignments were taken from the compiled C structs.
const _: () = {
    assert!(std::mem::size_of::<assemble::Vfs495AssembleInfo>() == 72);
    assert!(std::mem::align_of::<assemble::Vfs495AssembleInfo>() == 8);
    assert!(std::mem::size_of::<protocol::Vfs495Direction>() == 80);
    assert!(std::mem::size_of::<protocol::Vfs495Crypto>() == 248);
    assert!(std::mem::align_of::<protocol::Vfs495Crypto>() == 8);
    assert!(std::mem::size_of::<commands::Vfs495Command>() == 24);
    assert!(std::mem::size_of::<commands::Vfs495Commands>() == 536);
    assert!(std::mem::size_of::<image::Vfs495DecodeInfo>() == 12);
    assert!(std::mem::size_of::<image::Vfs495FingerOff>() == 168);
    assert!(std::mem::align_of::<image::Vfs495FingerOff>() == 8);
    assert!(std::mem::size_of::<GByteArray>() == 16);
    assert!(std::mem::size_of::<GPtrArray>() == 16);
    assert!(std::mem::size_of::<GError>() == 16);
    assert!(std::mem::size_of::<GString>() == 24);
    assert!(std::mem::size_of::<GQueue>() == 24);
    assert!(std::mem::size_of::<diag::Vfs495DiagSwipe>() == 184);
    assert!(std::mem::align_of::<diag::Vfs495DiagSwipe>() == 8);
};
