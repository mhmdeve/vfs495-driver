//! libfprint driver for the Validity VFS495 swipe sensor (138a:003f),
//! built as a TOD module. Rust port of `vfs495.c`, behaviour preserved:
//! the same state machines (command runner, setup, capture loop, close),
//! the same recovery, suspend/resume and early-finish logic, and the
//! same log/diag messages.
//!
//! The sensor needs its setup commands and firmware patches replayed from
//! a command data file (see driver/tools/make-commands.py), then a
//! Validity SSLv3 session keyed with the RSA key from its flash. Finger
//! detection: arm with a fresh image key, wait for the encrypted swipe
//! stream, collect it, abort. The stream is decoded while it arrives;
//! once the finger has left, the lines so far are stitched in a worker
//! thread while the sensor streams on (see VFS495_OFF_MIN_TAIL), and the
//! image is reported before the stream ends. Protocol details are in the
//! project README; the blocking equivalent is the session in
//! `vfs495_core::proto`.
//!
//! The GObject type is registered manually through FFI (the equivalent
//! of G_DEFINE_TYPE with FpImageDevice as parent): the class and
//! instance layouts below are the libfprint TOD headers' (drivers_api.h,
//! fpi-device.h, fpi-image-device.h, fpi-image.h, fpi-usb-transfer.h),
//! with offsets asserted. Only `fpi_tod_shared_driver_get_type` and
//! `g_module_check_init` are exported (exports.map).

#![allow(non_camel_case_types, dead_code)]
#![allow(
    clippy::missing_safety_doc,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::sync::atomic::{AtomicUsize, Ordering};

use vfs495_core::assemble::{
    vfs495_assemble, vfs495_swipe_verdict, vfs495_swipe_verdict_name, Vfs495AssembleInfo,
    VFS495_SWIPE_OFF_CENTRE, VFS495_SWIPE_OK, VFS495_SWIPE_RESTING, VFS495_SWIPE_TOO_FAST,
    VFS495_SWIPE_TOO_SHORT,
};
use vfs495_core::commands::{
    vfs495_commands_free, vfs495_commands_load, Vfs495Command, Vfs495Commands, Vfs495Phase,
    VFS495_PHASE_ARM, VFS495_PHASE_CLOSE, VFS495_PHASE_HELLO, VFS495_PHASE_PRE, VFS495_PHASE_REARM,
    VFS495_PHASE_SETUP,
};
use vfs495_core::diag::{
    diag_event_text, vfs495_diag_open, vfs495_diag_ref, vfs495_diag_swipe, vfs495_diag_unref,
    Vfs495Diag, Vfs495DiagSwipe,
};
use vfs495_core::image::{
    vfs495_decrypt_stream, vfs495_finger_off_init, vfs495_finger_off_push, vfs495_frames_to_lines,
    vfs495_stream_decoder_free, vfs495_stream_decoder_lines, vfs495_stream_decoder_new,
    vfs495_stream_decoder_plain, vfs495_stream_decoder_push, Vfs495DecodeInfo, Vfs495FingerOff,
    Vfs495StreamDecoder,
};
use vfs495_core::proto::{
    g_usb_device_error_quark, GUsbDevice, G_USB_DEVICE_CLAIM_INTERFACE_NONE,
    G_USB_DEVICE_ERROR_CANCELLED, G_USB_DEVICE_ERROR_NO_DEVICE,
};
use vfs495_core::protocol::{
    vfs495_check_status, vfs495_crypto_clear, vfs495_crypto_finish, vfs495_crypto_hello,
    vfs495_crypto_key_exchange, vfs495_crypto_open, vfs495_crypto_seal, vfs495_hex_prefix,
    vfs495_patch_for_sensor, vfs495_random, vfs495_random_set_deterministic, Vfs495Crypto,
};
use vfs495_core::{
    gboolean, gsize, guint, guint16, guint32, guint8, GByteArray, GCancellable, GError, GQueue,
    FALSE, TRUE, VFS495_CMD_ABORT, VFS495_CMD_FLASH_READ, VFS495_DATA_CHUNK, VFS495_EP_CMD_IN,
    VFS495_EP_DATA_IN, VFS495_EP_OUT, VFS495_FLAG_FLASH_SIGNATURE, VFS495_FLASH_BLOCK_LEN,
    VFS495_FLASH_KEY_OFFSET, VFS495_FLASH_SETTLE_MS, VFS495_KEY_FIELD_LEN, VFS495_LINE_WIDTH,
    VFS495_MAIN_WIDTH, VFS495_NO_KEY, VFS495_READ_LEN, VFS495_READ_QUEUE, VFS495_REPLY_MAX,
    VFS495_STREAM_MAX_BYTES, VFS495_SWIPE_LIMIT_MS, VFS495_SWIPE_QUIET_MS,
    VFS495_SWIPE_QUIET_START_MS, VFS495_SWIPE_START_BYTES, VFS495_VERSION,
};

/// HP-derived; installed by the local package
const COMMANDS_PATH: &str = "/usr/lib/vfs495-driver/commands.bin";
const CMD_TIMEOUT_MS: guint = 3000;
/// HP arms for at most 60 s; re-arm before that
const REARM_AFTER_MS: i64 = 50000;
const COLLECT_TICK_MS: c_int = 10;
/// how often an armed sensor is checked for data
const WAIT_TICK_MS: c_int = 20;
// Recovery (see "Hang recovery" in README):
/// cancelled data reads must have ended by then
const STOP_READER_MS: c_int = 2000;
/// logind sleeps anyway after 5 s (InhibitDelayMaxSec)
const SUSPEND_DEADLINE_MS: c_int = 3000;
/// the bus may still be reinitialising right after resume
const RESUME_SETTLE_MS: i64 = 1500;
/// silent reset-and-setup attempts, 0.25 s to 2 s apart
const RECOVER_TRIES: guint = 4;

// ---- libfprint / GLib types ------------------------------------------------

pub type GType = usize;

#[repr(C)]
pub struct FpDevice {
    _private: [u8; 0],
}
#[repr(C)]
pub struct FpImageDevice {
    _private: [u8; 0],
}
#[repr(C)]
pub struct FpiSsm {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GSource {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GTask {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GAsyncResult {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GModule {
    _private: [u8; 0],
}

/// FpImage (fpi-image.h): GObject parent, width/height, ppmm, flags, data.
#[repr(C)]
pub struct FpImage {
    parent: [u8; 24],
    width: guint,
    height: guint,
    ppmm: f64,
    flags: c_int,
    _pad: u32,
    data: *mut guint8,
    binarized: *mut guint8,
    minutiae: *mut c_void,
    detection_in_progress: gboolean,
}

/// FpiUsbTransfer (fpi-usb-transfer.h), public fields only; the private
/// tail is libfprint's.
#[repr(C)]
pub struct FpiUsbTransfer {
    device: *mut FpDevice,
    ssm: *mut FpiSsm,
    length: isize,
    actual_length: isize,
    buffer: *mut guint8,
}

/// FpIdEntry (TOD fpi-device.h): pid first, then vid, driver_data at 8,
/// and TOD expansion padding to 144 bytes. The padding is part of the
/// TOD ABI: the loader walks the table with this stride.
#[repr(C)]
struct FpIdEntry {
    pid: guint,
    vid: guint,
    driver_data: u64,
    _tod_padding: [u8; 128],
}

static ID_TABLE: [FpIdEntry; 2] = [
    FpIdEntry {
        pid: 0x003f,
        vid: 0x138a,
        driver_data: 0,
        _tod_padding: [0; 128],
    },
    FpIdEntry {
        pid: 0,
        vid: 0,
        driver_data: 0,
        _tod_padding: [0; 128],
    },
];

// FpDeviceType / FpScanType / FpDeviceError / FpDeviceRetry (fp-device.h)
const FP_DEVICE_TYPE_USB: c_int = 1;
const FP_SCAN_TYPE_SWIPE: c_int = 0;
const FP_DEVICE_ERROR_GENERAL: c_int = 0;
const FP_DEVICE_ERROR_PROTO: c_int = 5;
const FP_DEVICE_ERROR_REMOVED: c_int = 0x100;
const FP_DEVICE_RETRY_GENERAL: c_int = 0;
const FP_DEVICE_RETRY_TOO_SHORT: c_int = 1;
const FP_DEVICE_RETRY_CENTER_FINGER: c_int = 2;
const FP_DEVICE_RETRY_REMOVE_FINGER: c_int = 3;
// FP_DEVICE_RETRY_TOO_FAST arrived in libfprint 1.94.8 (Ubuntu 24.04 has
// 1.94.7); without it a swipe that was too fast is reported as too short.
// Meson sets have_retry_too_fast from the libfprint version it found.
#[cfg(have_retry_too_fast)]
const FP_DEVICE_RETRY_TOO_FAST: c_int = 4;
#[cfg(not(have_retry_too_fast))]
const FP_DEVICE_RETRY_TOO_FAST: c_int = FP_DEVICE_RETRY_TOO_SHORT;

// FpiDeviceAction (fpi-device.h)
const FPI_DEVICE_ACTION_ENROLL: c_int = 4;
const FPI_DEVICE_ACTION_VERIFY: c_int = 5;
const FPI_DEVICE_ACTION_IDENTIFY: c_int = 6;
const FPI_DEVICE_ACTION_CAPTURE: c_int = 7;

// FpiImageDeviceState (fpi-image-device.h)
const FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_ON: c_int = 1;

const G_IO_ERROR_CANCELLED: c_int = 19;
const G_LOG_LEVEL_WARNING: c_int = 1 << 4;
const G_LOG_LEVEL_DEBUG: c_int = 1 << 7;
/// FP_COMPONENT "vfs495" -> G_LOG_DOMAIN (fpi-log.h)
const LOG_DOMAIN: &CStr = c"libfprint-vfs495";

type SsmHandler = unsafe extern "C" fn(*mut FpiSsm, *mut FpDevice);
type SsmCompleted = unsafe extern "C" fn(*mut FpiSsm, *mut FpDevice, *mut GError);
type UsbTransferCallback =
    unsafe extern "C" fn(*mut FpiUsbTransfer, *mut FpDevice, *mut c_void, *mut GError);
type TimeoutFunc = unsafe extern "C" fn(*mut FpDevice, *mut c_void);

extern "C" {
    // GLib / GObject / GIO / GModule
    fn g_log(domain: *const c_char, level: c_int, format: *const c_char, ...);
    fn g_getenv(variable: *const c_char) -> *const c_char;
    fn g_strcmp0(str1: *const c_char, str2: *const c_char) -> c_int;
    fn g_get_monotonic_time() -> i64;
    fn g_free(mem: *mut c_void);
    fn g_malloc0(n_bytes: gsize) -> *mut c_void;
    fn g_memdup2(mem: *const c_void, byte_size: gsize) -> *mut c_void;
    fn g_error_free(error: *mut GError);
    fn g_error_matches(error: *const GError, domain: u32, code: c_int) -> gboolean;
    fn g_io_error_quark() -> u32;
    fn g_byte_array_new() -> *mut GByteArray;
    fn g_byte_array_sized_new(reserved_size: guint) -> *mut GByteArray;
    fn g_byte_array_append(
        array: *mut GByteArray,
        data: *const guint8,
        len: guint,
    ) -> *mut GByteArray;
    fn g_byte_array_set_size(array: *mut GByteArray, length: guint) -> *mut GByteArray;
    fn g_byte_array_ref(array: *mut GByteArray) -> *mut GByteArray;
    fn g_byte_array_unref(array: *mut GByteArray) -> gboolean;
    fn g_bytes_get_data(bytes: *mut c_void, size: *mut gsize) -> *const c_void;
    fn g_queue_init(queue: *mut GQueue);
    fn g_queue_push_tail(queue: *mut GQueue, data: *mut c_void);
    fn g_queue_pop_head(queue: *mut GQueue) -> *mut c_void;
    fn g_queue_peek_head(queue: *const GQueue) -> *mut c_void;
    fn g_queue_is_empty(queue: *const GQueue) -> gboolean;
    fn g_cancellable_new() -> *mut GCancellable;
    fn g_cancellable_cancel(cancellable: *mut GCancellable);
    fn g_cancellable_is_cancelled(cancellable: *mut GCancellable) -> gboolean;
    fn g_object_unref(object: *mut c_void);
    fn g_source_destroy(source: *mut GSource);
    fn g_type_register_static_simple(
        parent_type: GType,
        type_name: *const c_char,
        class_size: guint,
        class_init: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
        instance_size: guint,
        instance_init: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
        flags: c_int,
    ) -> GType;
    fn g_type_class_peek_parent(g_class: *mut c_void) -> *mut c_void;
    fn g_module_make_resident(module: *mut GModule);
    fn g_task_new(
        source_object: *mut c_void,
        cancellable: *mut GCancellable,
        callback: Option<unsafe extern "C" fn(*mut c_void, *mut GAsyncResult, *mut c_void)>,
        callback_data: *mut c_void,
    ) -> *mut GTask;
    fn g_task_set_task_data(
        task: *mut GTask,
        task_data: *mut c_void,
        task_data_destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    );
    fn g_task_get_task_data(task: *mut GTask) -> *mut c_void;
    fn g_task_run_in_thread(
        task: *mut GTask,
        task_func: unsafe extern "C" fn(*mut GTask, *mut c_void, *mut c_void, *mut GCancellable),
    );
    fn g_task_return_pointer(
        task: *mut GTask,
        result: *mut c_void,
        result_destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    );
    fn g_task_propagate_pointer(task: *mut GTask, error: *mut *mut GError) -> *mut c_void;

    // GUsb
    fn g_usb_device_claim_interface(
        device: *mut GUsbDevice,
        interface: c_int,
        flags: c_int,
        error: *mut *mut GError,
    ) -> gboolean;
    fn g_usb_device_release_interface(
        device: *mut GUsbDevice,
        interface: c_int,
        flags: c_int,
        error: *mut *mut GError,
    ) -> gboolean;
    fn g_usb_device_reset(device: *mut GUsbDevice, error: *mut *mut GError) -> gboolean;

    // libfprint public + TOD
    fn fp_image_device_get_type() -> GType;
    fn fp_image_new(width: c_int, height: c_int) -> *mut FpImage;
    fn fp_device_error_quark() -> u32;
    fn fpi_device_get_usb_device(device: *mut FpDevice) -> *mut GUsbDevice;
    fn fpi_device_get_current_action(device: *mut FpDevice) -> c_int;
    fn fpi_device_error_new_msg(error: c_int, msg: *const c_char, ...) -> *mut GError;
    fn fpi_device_add_timeout(
        device: *mut FpDevice,
        interval: c_int,
        func: TimeoutFunc,
        user_data: *mut c_void,
        destroy_notify: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> *mut GSource;
    fn fpi_device_suspend_complete(device: *mut FpDevice, error: *mut GError);
    fn fpi_device_resume_complete(device: *mut FpDevice, error: *mut GError);
    fn fpi_image_device_session_error(device: *mut FpImageDevice, error: *mut GError);
    fn fpi_image_device_open_complete(device: *mut FpImageDevice, error: *mut GError);
    fn fpi_image_device_close_complete(device: *mut FpImageDevice, error: *mut GError);
    fn fpi_image_device_activate_complete(device: *mut FpImageDevice, error: *mut GError);
    fn fpi_image_device_deactivate_complete(device: *mut FpImageDevice, error: *mut GError);
    fn fpi_image_device_report_finger_status(device: *mut FpImageDevice, present: gboolean);
    fn fpi_image_device_image_captured(device: *mut FpImageDevice, image: *mut FpImage);
    fn fpi_image_device_retry_scan(device: *mut FpImageDevice, retry: c_int);

    fn fpi_ssm_new_full(
        dev: *mut FpDevice,
        handler: SsmHandler,
        nr_states: c_int,
        start_cleanup: c_int,
        machine_name: *const c_char,
    ) -> *mut FpiSsm;
    fn fpi_ssm_start(ssm: *mut FpiSsm, callback: SsmCompleted);
    fn fpi_ssm_start_subsm(parent: *mut FpiSsm, child: *mut FpiSsm);
    fn fpi_ssm_next_state(machine: *mut FpiSsm);
    fn fpi_ssm_jump_to_state(machine: *mut FpiSsm, state: c_int);
    fn fpi_ssm_jump_to_state_delayed(machine: *mut FpiSsm, state: c_int, delay: c_int);
    fn fpi_ssm_mark_completed(machine: *mut FpiSsm);
    fn fpi_ssm_mark_completed_delayed(machine: *mut FpiSsm, delay: c_int);
    fn fpi_ssm_mark_failed(machine: *mut FpiSsm, error: *mut GError);
    fn fpi_ssm_get_cur_state(machine: *mut FpiSsm) -> c_int;
    fn fpi_ssm_silence_debug(machine: *mut FpiSsm);
    fn fpi_ssm_usb_transfer_cb(
        transfer: *mut FpiUsbTransfer,
        device: *mut FpDevice,
        unused_data: *mut c_void,
        error: *mut GError,
    );

    fn fpi_usb_transfer_new(device: *mut FpDevice) -> *mut FpiUsbTransfer;
    fn fpi_usb_transfer_unref(transfer: *mut FpiUsbTransfer);
    fn fpi_usb_transfer_fill_bulk(transfer: *mut FpiUsbTransfer, endpoint: guint8, length: gsize);
    fn fpi_usb_transfer_submit(
        transfer: *mut FpiUsbTransfer,
        timeout_ms: guint,
        cancellable: *mut GCancellable,
        callback: UsbTransferCallback,
        user_data: *mut c_void,
    );
    fn fpi_usb_transfer_submit_sync(
        transfer: *mut FpiUsbTransfer,
        timeout_ms: guint,
        error: *mut *mut GError,
    ) -> gboolean;

    fn explicit_bzero(s: *mut c_void, n: gsize);
}

// ---- device instance -------------------------------------------------------

/// struct _FpiDeviceVfs495: FpImageDevice parent (24 bytes: GObject) then
/// the driver's fields, in the C order.
#[repr(C)]
struct FpiDeviceVfs495 {
    parent: [u8; 24],

    cmds: *mut Vfs495Commands,
    crypto: Vfs495Crypto,
    claimed: gboolean,
    session_open: gboolean,
    captured: gboolean, // a capture ran since setup: send the re-arm block first
    open_retried: gboolean,
    force_reset: gboolean, // the sensor's state is unknown: reset the port on setup
    flash: *mut GByteArray, // pre-session flash block holding the RSA key
    cmd_index: guint,      // position while walking the command list

    // the command in flight (see run_cmd)
    cmd_out: *mut GByteArray,
    cmd_byte: guint8,
    cmd_decrypt: gboolean,
    cmd_data_len: guint32,
    reply: *mut GByteArray,
    data: *mut GByteArray,

    // beta diagnostics (NULL when off) and the timings they record
    diag: *mut Vfs495Diag,
    setup_start: i64,
    setup_ms: f64,        // setup before the coming arming, 0 if none
    port_reset: gboolean, // that setup reset the port
    first_data: i64,

    // capture loop
    capture_ssm: *mut FpiSsm,
    loop_running: gboolean,
    awaiting: gboolean, // libfprint wants a finger and none was reported yet
    finger_reported: gboolean,
    deactivating: gboolean,
    suspending: gboolean,
    rearm: gboolean,             // armed too long: abort and arm again
    recovering: gboolean,        // a silent reset and setup after an error
    recover_count: guint,        // attempts since the last good capture
    suspend_done: gboolean,      // fpi_device_suspend_complete was called
    stale: gboolean,             // the running loop started before a suspend
    stop_timer: *mut GSource,    // CAP_STOP_READER deadline
    suspend_timer: *mut GSource, // suspend deadline
    restart_timer: *mut GSource, // delayed start_capture (after resume, between recoveries)
    resume_time: i64,
    arm_time: i64,
    finger_time: i64,
    image_key: [guint8; 32],
    image_iv: [guint8; 16],

    // pending reads on the data endpoint (see VFS495_READ_LEN)
    read_cancel: *mut GCancellable,
    inflight: GQueue,
    pending: guint,
    reader_waiting: gboolean, // the capture machine waits for pending reads to end
    stream: *mut GByteArray,
    stream_len: guint,
    after_abort: guint,
    last_data: i64,
    read_error: *mut GError,

    // early finish: decode while the swipe streams in, and process once
    // the finger has left
    early_enabled: gboolean,           // off with VFS495_EARLY_FINISH=0
    decoder: *mut Vfs495StreamDecoder, // NULL when off, after the snapshot, or after an error
    off: Vfs495FingerOff,
    off_seen: gboolean,        // the finger has left: process now
    early_started: gboolean,   // processing started before the stream ended
    early_pending: gboolean,   // that processing has not finished
    early_delivered: gboolean, // its image or retry went to libfprint
    early_gen: guint,          // bumped when a loop ends before its early result
    off_time: i64,             // when processing started early
    process_waiting: gboolean, // the capture machine waits for that processing
}

// Class layout offsets, verified by compiling the TOD headers
// (libfprint-2-tod-1 1.94.7, the Ubuntu 24.04 ABI this driver targets;
// the TOD padding makes FpDeviceClass 520 bytes and FpImageDeviceClass
// 832, unlike the internal headers). GObjectClass.finalize at 48.
const CLASS_SIZE: usize = 832;
const OFF_FINALIZE: usize = 48;
const OFF_ID: usize = 136;
const OFF_FULL_NAME: usize = 144;
const OFF_TYPE: usize = 152;
const OFF_ID_TABLE: usize = 160;
const OFF_NR_ENROLL_STAGES: usize = 168;
const OFF_SCAN_TYPE: usize = 172;
const OFF_SUSPEND: usize = 288;
const OFF_RESUME: usize = 296;
const OFF_IMG_WIDTH: usize = 524;
const OFF_IMG_HEIGHT: usize = 528;
const OFF_IMG_OPEN: usize = 536;
const OFF_IMG_CLOSE: usize = 544;
const OFF_ACTIVATE: usize = 552;
const OFF_CHANGE_STATE: usize = 560;
const OFF_DEACTIVATE: usize = 568;

const _: () = {
    assert!(std::mem::offset_of!(FpImage, width) == 24);
    assert!(std::mem::offset_of!(FpImage, data) == 48);
    assert!(std::mem::offset_of!(FpiUsbTransfer, ssm) == 8);
    assert!(std::mem::offset_of!(FpiUsbTransfer, buffer) == 32);
    assert!(std::mem::size_of::<FpIdEntry>() == 144);
    assert!(std::mem::offset_of!(FpIdEntry, driver_data) == 8);
    assert!(std::mem::offset_of!(FpiDeviceVfs495, cmds) == 24);
};

// ---- small helpers ---------------------------------------------------------

unsafe fn self_of(dev: *mut FpDevice) -> *mut FpiDeviceVfs495 {
    dev as *mut FpiDeviceVfs495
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

unsafe fn log_line(level: c_int, text: &str) {
    if let Ok(c) = std::ffi::CString::new(text) {
        unsafe { g_log(LOG_DOMAIN.as_ptr(), level, c"%s".as_ptr(), c.as_ptr()) };
    }
}

/// A debug message that also goes to the beta diagnostics, when they are on.
unsafe fn note(self_: *mut FpiDeviceVfs495, text: String) {
    unsafe {
        log_line(G_LOG_LEVEL_DEBUG, &text);
        diag_event_text((*self_).diag, &text);
    }
}

unsafe fn note_warn(self_: *mut FpiDeviceVfs495, text: String) {
    unsafe {
        log_line(G_LOG_LEVEL_WARNING, &text);
        diag_event_text((*self_).diag, &format!("warning: {text}"));
    }
}

unsafe fn fp_dbg(text: String) {
    unsafe { log_line(G_LOG_LEVEL_DEBUG, &text) };
}

unsafe fn fp_warn(text: String) {
    unsafe { log_line(G_LOG_LEVEL_WARNING, &text) };
}

unsafe fn device_error(code: c_int, message: String) -> *mut GError {
    let c = std::ffi::CString::new(message).unwrap_or_else(|_| std::ffi::CString::new("").unwrap());
    unsafe { fpi_device_error_new_msg(code, c"%s".as_ptr(), c.as_ptr()) }
}

unsafe fn clear_byte_array(p: *mut *mut GByteArray) {
    unsafe {
        if !(*p).is_null() {
            let old = *p;
            *p = std::ptr::null_mut();
            g_byte_array_unref(old);
        }
    }
}

unsafe fn clear_object<T>(p: *mut *mut T) {
    unsafe {
        if !(*p).is_null() {
            let old = *p;
            *p = std::ptr::null_mut();
            g_object_unref(old as *mut c_void);
        }
    }
}

unsafe fn clear_error(p: *mut *mut GError) {
    unsafe {
        if !(*p).is_null() {
            let old = *p;
            *p = std::ptr::null_mut();
            g_error_free(old);
        }
    }
}

unsafe fn clear_source(p: *mut *mut GSource) {
    unsafe {
        if !(*p).is_null() {
            let old = *p;
            *p = std::ptr::null_mut();
            g_source_destroy(old);
        }
    }
}

unsafe fn clear_decoder(p: *mut *mut Vfs495StreamDecoder) {
    unsafe {
        if !(*p).is_null() {
            let old = *p;
            *p = std::ptr::null_mut();
            vfs495_stream_decoder_free(old);
        }
    }
}

unsafe fn clear_cmds(p: *mut *mut Vfs495Commands) {
    unsafe {
        if !(*p).is_null() {
            let old = *p;
            *p = std::ptr::null_mut();
            vfs495_commands_free(old);
        }
    }
}

unsafe fn clear_diag(p: *mut *mut Vfs495Diag) {
    unsafe {
        if !(*p).is_null() {
            let old = *p;
            *p = std::ptr::null_mut();
            vfs495_diag_unref(old);
        }
    }
}

/// fpi_ssm_new(dev, handler, NR_STATES): the macro passes the state count
/// twice and its name.
unsafe fn ssm_new(
    dev: *mut FpDevice,
    handler: SsmHandler,
    nr_states: c_int,
    name: &CStr,
) -> *mut FpiSsm {
    unsafe { fpi_ssm_new_full(dev, handler, nr_states, nr_states, name.as_ptr()) }
}

unsafe fn command(self_: *mut FpiDeviceVfs495, i: guint) -> *const Vfs495Command {
    let commands = unsafe { (*(*self_).cmds).commands };
    unsafe { *(*commands).pdata.add(i as usize) as *const Vfs495Command }
}

unsafe fn commands_len(self_: *mut FpiDeviceVfs495) -> guint {
    unsafe { (*(*(*self_).cmds).commands).len }
}

/// A command's bytes as sent: a copy, or for a signed patch
/// (VFS495_FLAG_FLASH_SIGNATURE) the form this sensor takes
/// (vfs495_patch_for_sensor); NULL with the ssm failed.
unsafe fn command_bytes(
    self_: *mut FpiDeviceVfs495,
    ssm: *mut FpiSsm,
    i: guint,
    len: *mut gsize,
) -> *mut guint8 {
    let c = unsafe { command(self_, i) };
    let p = unsafe { g_bytes_get_data((*c).payload as *mut c_void, len) } as *const guint8;
    if unsafe { (*c).flags } & VFS495_FLAG_FLASH_SIGNATURE == 0 {
        return unsafe { g_memdup2(p as *const c_void, *len) } as *mut guint8;
    }
    let mut error: *mut GError = std::ptr::null_mut();
    let (flash, flash_len) = if unsafe { (*self_).flash }.is_null() {
        (std::ptr::null(), 0)
    } else {
        unsafe {
            (
                (*(*self_).flash).data as *const guint8,
                (*(*self_).flash).len as gsize,
            )
        }
    };
    let out = unsafe { vfs495_patch_for_sensor(p, *len, flash, flash_len, len, &mut error) };
    if out.is_null() {
        unsafe { fpi_ssm_mark_failed(ssm, error) };
    }
    out
}

// ---- command runner --------------------------------------------------------
// One command: write it, read the reply (decrypted in session), read
// exactly the data the sensor sends after it, and wait after flash reads.
// Runs as a sub-machine; the reply and data are left in self.reply and
// self.data.

const CMD_SEND: c_int = 0;
const CMD_REPLY: c_int = 1;
const CMD_DATA: c_int = 2;
const CMD_SETTLE: c_int = 3;
const CMD_NUM_STATES: c_int = 4;

unsafe extern "C" fn cmd_reply_cb(
    transfer: *mut FpiUsbTransfer,
    dev: *mut FpDevice,
    _user_data: *mut c_void,
    error: *mut GError,
) {
    let self_ = unsafe { self_of(dev) };
    if !error.is_null() {
        unsafe { fpi_ssm_mark_failed((*transfer).ssm, error) };
        return;
    }
    unsafe {
        clear_byte_array(&mut (*self_).reply);
        if (*self_).cmd_decrypt != FALSE {
            let mut local: *mut GError = std::ptr::null_mut();
            (*self_).reply = vfs495_crypto_open(
                &mut (*self_).crypto,
                (*transfer).buffer,
                (*transfer).actual_length as gsize,
                &mut local,
            );
            if (*self_).reply.is_null() {
                fpi_ssm_mark_failed((*transfer).ssm, local);
                return;
            }
        } else {
            (*self_).reply = g_byte_array_new();
            g_byte_array_append(
                (*self_).reply,
                (*transfer).buffer,
                (*transfer).actual_length as guint,
            );
        }
        fpi_ssm_next_state((*transfer).ssm);
    }
}

unsafe extern "C" fn cmd_data_cb(
    transfer: *mut FpiUsbTransfer,
    dev: *mut FpDevice,
    _user_data: *mut c_void,
    error: *mut GError,
) {
    let self_ = unsafe { self_of(dev) };
    if !error.is_null() {
        unsafe { fpi_ssm_mark_failed((*transfer).ssm, error) };
        return;
    }
    unsafe {
        if (*transfer).actual_length != (*transfer).length {
            fpi_ssm_mark_failed(
                (*transfer).ssm,
                device_error(
                    FP_DEVICE_ERROR_PROTO,
                    format!("short data read after command {:02x}", (*self_).cmd_byte),
                ),
            );
            return;
        }
        g_byte_array_append(
            (*self_).data,
            (*transfer).buffer,
            (*transfer).actual_length as guint,
        );
        fpi_ssm_jump_to_state((*transfer).ssm, CMD_DATA);
    }
}

unsafe extern "C" fn cmd_handler(ssm: *mut FpiSsm, dev: *mut FpDevice) {
    let self_ = unsafe { self_of(dev) };
    unsafe {
        match fpi_ssm_get_cur_state(ssm) {
            CMD_SEND => {
                let transfer = fpi_usb_transfer_new(dev);
                fpi_usb_transfer_fill_bulk(
                    transfer,
                    VFS495_EP_OUT as guint8,
                    (*(*self_).cmd_out).len as gsize,
                );
                std::ptr::copy_nonoverlapping(
                    (*(*self_).cmd_out).data,
                    (*transfer).buffer,
                    (*(*self_).cmd_out).len as usize,
                );
                (*transfer).ssm = ssm;
                fpi_usb_transfer_submit(
                    transfer,
                    CMD_TIMEOUT_MS,
                    std::ptr::null_mut(),
                    fpi_ssm_usb_transfer_cb,
                    std::ptr::null_mut(),
                );
            }
            CMD_REPLY => {
                let transfer = fpi_usb_transfer_new(dev);
                fpi_usb_transfer_fill_bulk(
                    transfer,
                    VFS495_EP_CMD_IN as guint8,
                    VFS495_REPLY_MAX as gsize,
                );
                (*transfer).ssm = ssm;
                fpi_usb_transfer_submit(
                    transfer,
                    CMD_TIMEOUT_MS,
                    std::ptr::null_mut(),
                    cmd_reply_cb,
                    std::ptr::null_mut(),
                );
            }
            CMD_DATA => {
                // The sensor sends setup data in whole 64-byte packets
                // with no terminating short packet, so each request must
                // be exact: a larger one only ends by timing out, and
                // GUsb drops the length of a timed-out transfer.
                if (*(*self_).data).len < (*self_).cmd_data_len {
                    let want = ((*self_).cmd_data_len - (*(*self_).data).len)
                        .min(VFS495_DATA_CHUNK as guint32);
                    let transfer = fpi_usb_transfer_new(dev);
                    fpi_usb_transfer_fill_bulk(
                        transfer,
                        VFS495_EP_DATA_IN as guint8,
                        want as gsize,
                    );
                    (*transfer).ssm = ssm;
                    fpi_usb_transfer_submit(
                        transfer,
                        CMD_TIMEOUT_MS,
                        std::ptr::null_mut(),
                        cmd_data_cb,
                        std::ptr::null_mut(),
                    );
                } else {
                    fpi_ssm_next_state(ssm);
                }
            }
            CMD_SETTLE => {
                if (*self_).cmd_byte == VFS495_CMD_FLASH_READ {
                    fpi_ssm_mark_completed_delayed(ssm, VFS495_FLASH_SETTLE_MS);
                } else {
                    fpi_ssm_mark_completed(ssm);
                }
            }
            _ => {}
        }
    }
}

/// out: the bytes to write (taken); cmd: the command byte, for status and
/// settle handling.
unsafe fn run_cmd_full(
    parent: *mut FpiSsm,
    self_: *mut FpiDeviceVfs495,
    out: *mut GByteArray,
    cmd: guint8,
    decrypt: gboolean,
    data_len: guint32,
) {
    unsafe {
        clear_byte_array(&mut (*self_).cmd_out);
        clear_byte_array(&mut (*self_).reply);
        clear_byte_array(&mut (*self_).data);
        (*self_).cmd_out = out;
        (*self_).cmd_byte = cmd;
        (*self_).cmd_decrypt = decrypt;
        (*self_).cmd_data_len = data_len;
        (*self_).data = g_byte_array_new();

        let ssm = ssm_new(
            self_ as *mut FpDevice,
            cmd_handler,
            CMD_NUM_STATES,
            c"CMD_NUM_STATES",
        );
        fpi_ssm_silence_debug(ssm);
        fpi_ssm_start_subsm(parent, ssm);
    }
}

/// A plaintext command before the session.
unsafe fn run_plain(
    parent: *mut FpiSsm,
    self_: *mut FpiDeviceVfs495,
    payload: *const guint8,
    len: gsize,
    data_len: guint32,
) {
    let out = unsafe { g_byte_array_sized_new(len as guint) };
    unsafe {
        g_byte_array_append(out, payload, len as guint);
        run_cmd_full(parent, self_, out, *payload, FALSE, data_len);
    }
}

/// An encrypted command inside the session.
unsafe fn run_session(
    parent: *mut FpiSsm,
    self_: *mut FpiDeviceVfs495,
    payload: *const guint8,
    len: gsize,
    data_len: guint32,
) {
    let sealed = unsafe { vfs495_crypto_seal(&mut (*self_).crypto, 0x17, payload, len) };
    if sealed.is_null() {
        unsafe {
            fpi_ssm_mark_failed(
                parent,
                device_error(
                    FP_DEVICE_ERROR_GENERAL,
                    format!("cannot seal command {:02x}", *payload),
                ),
            )
        };
        return;
    }
    unsafe { run_cmd_full(parent, self_, sealed, *payload, TRUE, data_len) };
}

unsafe fn reply_ok(self_: *mut FpiDeviceVfs495, ssm: *mut FpiSsm) -> gboolean {
    let mut error: *mut GError = std::ptr::null_mut();
    unsafe {
        if vfs495_check_status(
            (*(*self_).reply).data,
            (*(*self_).reply).len as gsize,
            (*self_).cmd_byte,
            &mut error,
        ) != FALSE
        {
            return TRUE;
        }
        fpi_ssm_mark_failed(ssm, error);
    }
    FALSE
}

/// Next command of a phase from self.cmd_index on, or -1.
unsafe fn next_command(self_: *mut FpiDeviceVfs495, phase: Vfs495Phase) -> c_int {
    unsafe {
        let mut i = (*self_).cmd_index;
        while i < commands_len(self_) {
            if (*command(self_, i)).phase == phase {
                (*self_).cmd_index = i + 1;
                return i as c_int;
            }
            i += 1;
        }
        (*self_).cmd_index = commands_len(self_);
    }
    -1
}

// ---- session setup ---------------------------------------------------------
// Port reset if needed, pre-session commands (patches and the flash reads
// that carry the RSA key), handshake, configuration. The sensor keeps its
// patches from an earlier session until it is suspended, and a fresh
// setup fails on a patched sensor; a port reset (240 ms) clears them.
// Usually the sensor has idled and been suspended, so its status shows it
// in power-on state and the reset is skipped. After an error the state is
// unknown and the port is always reset: a status request that reached a
// streaming sensor would reset it.

/// The 01 status reply: bytes 17 and 37 are 00 in power-on state, byte 37
/// is 15 once patched.
unsafe fn sensor_is_fresh(self_: *mut FpiDeviceVfs495) -> gboolean {
    let dev = self_ as *mut FpDevice;
    let out = unsafe { fpi_usb_transfer_new(dev) };
    let in_ = unsafe { fpi_usb_transfer_new(dev) };
    let mut error: *mut GError = std::ptr::null_mut();
    let mut fresh = FALSE;
    unsafe {
        fpi_usb_transfer_fill_bulk(out, VFS495_EP_OUT as guint8, 1);
        *(*out).buffer = 0x01;
        fpi_usb_transfer_fill_bulk(in_, VFS495_EP_CMD_IN as guint8, 64);
        if fpi_usb_transfer_submit_sync(out, 500, &mut error) == FALSE
            || fpi_usb_transfer_submit_sync(in_, 500, &mut error) == FALSE
        {
            fp_dbg(format!(
                "status request failed ({}): resetting the port",
                error_message(error)
            ));
        } else if (*in_).actual_length >= 38 && *(*in_).buffer == 0 && *(*in_).buffer.add(1) == 0 {
            fp_dbg(format!(
                "sensor state {:02x}/{:02x}",
                *(*in_).buffer.add(17),
                *(*in_).buffer.add(37)
            ));
            fresh = if *(*in_).buffer.add(17) == 0 && *(*in_).buffer.add(37) == 0 {
                TRUE
            } else {
                FALSE
            };
        }
        if !error.is_null() {
            g_error_free(error);
        }
        fpi_usb_transfer_unref(out);
        fpi_usb_transfer_unref(in_);
    }
    fresh
}

const SETUP_RESET: c_int = 0;
const SETUP_PRE: c_int = 1;
const SETUP_PRE_DONE: c_int = 2;
const SETUP_HELLO: c_int = 3;
const SETUP_KEY_EXCHANGE: c_int = 4;
const SETUP_FINISH: c_int = 5;
const SETUP_CONFIG: c_int = 6;
const SETUP_CONFIG_DONE: c_int = 7;
const SETUP_NUM_STATES: c_int = 8;

unsafe extern "C" fn setup_handler(ssm: *mut FpiSsm, dev: *mut FpDevice) {
    let self_ = unsafe { self_of(dev) };
    let usb = unsafe { fpi_device_get_usb_device(dev) };
    let mut error: *mut GError = std::ptr::null_mut();
    let mut bytes: *mut guint8 = std::ptr::null_mut();
    let mut len: gsize = 0;

    unsafe {
        match fpi_ssm_get_cur_state(ssm) {
            SETUP_RESET => {
                (*self_).setup_start = g_get_monotonic_time();
                (*self_).port_reset = FALSE;
                (*self_).session_open = FALSE;
                (*self_).captured = FALSE;
                (*self_).cmd_index = 0;
                vfs495_crypto_clear(&mut (*self_).crypto);
                clear_byte_array(&mut (*self_).flash);
                if (*self_).claimed == FALSE {
                    if g_usb_device_claim_interface(
                        usb,
                        0,
                        G_USB_DEVICE_CLAIM_INTERFACE_NONE,
                        &mut error,
                    ) == FALSE
                    {
                        fpi_ssm_mark_failed(ssm, error);
                        return;
                    }
                    (*self_).claimed = TRUE;
                }
                if (*self_).force_reset != FALSE || sensor_is_fresh(self_) == FALSE {
                    note(
                        self_,
                        format!(
                            "resetting the port ({})",
                            if (*self_).force_reset != FALSE {
                                "after an error"
                            } else {
                                "sensor not in power-on state"
                            }
                        ),
                    );
                    (*self_).port_reset = TRUE;
                    g_usb_device_release_interface(usb, 0, 0, std::ptr::null_mut());
                    (*self_).claimed = FALSE;
                    if g_usb_device_reset(usb, &mut error) == FALSE
                        || g_usb_device_claim_interface(
                            usb,
                            0,
                            G_USB_DEVICE_CLAIM_INTERFACE_NONE,
                            &mut error,
                        ) == FALSE
                    {
                        // the sensor re-enumerated (or left the bus): this
                        // handle can never work again, only a fresh one
                        // from fprintd can (vfs495-driver-replug.service)
                        let gone = device_error(
                            FP_DEVICE_ERROR_REMOVED,
                            format!(
                                "port reset failed, sensor gone from the bus: {}",
                                error_message(error)
                            ),
                        );
                        g_error_free(error);
                        fpi_ssm_mark_failed(ssm, gone);
                        return;
                    }
                    (*self_).claimed = TRUE;
                }
                (*self_).force_reset = FALSE;
                fpi_ssm_next_state(ssm);
            }
            SETUP_PRE => {
                let i = next_command(self_, VFS495_PHASE_PRE);
                if i < 0 {
                    fpi_ssm_jump_to_state(ssm, SETUP_HELLO);
                    return;
                }
                bytes = command_bytes(self_, ssm, i as guint, &mut len);
                if !bytes.is_null() {
                    run_plain(
                        ssm,
                        self_,
                        bytes,
                        len,
                        (*command(self_, i as guint)).data_len,
                    );
                }
            }
            SETUP_PRE_DONE => {
                if (*self_).cmd_byte == 0x01 {
                    let hex = vfs495_hex_prefix(
                        (*(*self_).reply).data,
                        (*(*self_).reply).len as gsize,
                        40,
                    );
                    note(
                        self_,
                        format!(
                            "sensor state {}",
                            if hex.is_null() {
                                String::new()
                            } else {
                                CStr::from_ptr(hex).to_string_lossy().into_owned()
                            }
                        ),
                    );
                    g_free(hex as *mut c_void);
                }
                if (*(*self_).data).len as c_int == VFS495_FLASH_BLOCK_LEN {
                    // the C code refs data over any previous flash block
                    // without unreffing it; flash was cleared in
                    // SETUP_RESET and only set here, so clear first to
                    // keep the same ownership without the leak
                    clear_byte_array(&mut (*self_).flash);
                    (*self_).flash = g_byte_array_ref((*self_).data);
                }
                fpi_ssm_jump_to_state(ssm, SETUP_PRE);
            }
            SETUP_HELLO => {
                (*self_).cmd_index = 0;
                let i = next_command(self_, VFS495_PHASE_HELLO);
                if i < 0 || (*self_).flash.is_null() {
                    fpi_ssm_mark_failed(
                        ssm,
                        device_error(
                            FP_DEVICE_ERROR_GENERAL,
                            if i < 0 {
                                "command file has no ClientHello".to_string()
                            } else {
                                "sensor key not found in flash".to_string()
                            },
                        ),
                    );
                    return;
                }
                let hello = vfs495_crypto_hello(
                    &mut (*self_).crypto,
                    (*command(self_, i as guint)).payload,
                    &mut error,
                );
                if hello.is_null() {
                    fpi_ssm_mark_failed(ssm, error);
                    return;
                }
                note(
                    self_,
                    format!(
                        "pre-session commands done: {:.0} ms",
                        (g_get_monotonic_time() - (*self_).setup_start) as f64 / 1000.0
                    ),
                );
                run_cmd_full(ssm, self_, hello, 0x11, FALSE, 0);
            }
            SETUP_KEY_EXCHANGE => {
                let flight = vfs495_crypto_key_exchange(
                    &mut (*self_).crypto,
                    (*(*self_).reply).data,
                    (*(*self_).reply).len as gsize,
                    (*(*self_).flash).data.add(VFS495_FLASH_KEY_OFFSET as usize),
                    &mut error,
                );
                if flight.is_null() {
                    fpi_ssm_mark_failed(ssm, error);
                    return;
                }
                run_cmd_full(ssm, self_, flight, 0x11, FALSE, 0);
            }
            SETUP_FINISH => {
                if vfs495_crypto_finish(
                    &mut (*self_).crypto,
                    (*(*self_).reply).data,
                    (*(*self_).reply).len as gsize,
                    &mut error,
                ) == FALSE
                {
                    fpi_ssm_mark_failed(ssm, error);
                    return;
                }
                note(
                    self_,
                    format!(
                        "session up: {:.0} ms",
                        (g_get_monotonic_time() - (*self_).setup_start) as f64 / 1000.0
                    ),
                );
                (*self_).cmd_index = 0;
                fpi_ssm_next_state(ssm);
            }
            SETUP_CONFIG => {
                let i = next_command(self_, VFS495_PHASE_SETUP);
                if i < 0 {
                    (*self_).setup_ms =
                        (g_get_monotonic_time() - (*self_).setup_start) as f64 / 1000.0;
                    note(
                        self_,
                        format!(
                            "sensor set up: {:.0} ms{}",
                            (*self_).setup_ms,
                            if (*self_).port_reset != FALSE {
                                " with a port reset"
                            } else {
                                ""
                            }
                        ),
                    );
                    (*self_).session_open = TRUE;
                    fpi_ssm_mark_completed(ssm);
                    return;
                }
                bytes = command_bytes(self_, ssm, i as guint, &mut len);
                if !bytes.is_null() {
                    run_session(
                        ssm,
                        self_,
                        bytes,
                        len,
                        (*command(self_, i as guint)).data_len,
                    );
                }
            }
            SETUP_CONFIG_DONE if reply_ok(self_, ssm) != FALSE => {
                fpi_ssm_jump_to_state(ssm, SETUP_CONFIG);
            }
            _ => {}
        }
        if !bytes.is_null() {
            g_free(bytes as *mut c_void);
        }
    }
}

unsafe fn setup_ssm(self_: *mut FpiDeviceVfs495) -> *mut FpiSsm {
    unsafe {
        ssm_new(
            self_ as *mut FpDevice,
            setup_handler,
            SETUP_NUM_STATES,
            c"SETUP_NUM_STATES",
        )
    }
}

// ---- data endpoint reader --------------------------------------------------

#[repr(C)]
struct ReadSlot {
    done: gboolean,
    orphan: gboolean, // given up on by reader_abandon: its completion is ignored and frees it
    len: isize,       // -1 if the read failed or was cancelled
    buf: *mut guint8,
}

unsafe extern "C" fn read_cb(
    transfer: *mut FpiUsbTransfer,
    dev: *mut FpDevice,
    user_data: *mut c_void,
    error: *mut GError,
) {
    let self_ = unsafe { self_of(dev) };
    let slot = user_data as *mut ReadSlot;
    unsafe {
        if (*slot).orphan != FALSE {
            // a read of an earlier capture loop; it is no longer counted
            // or queued
            if !error.is_null() {
                g_error_free(error);
            }
            g_free(slot as *mut c_void);
            return;
        }
        (*slot).done = TRUE;
        if !error.is_null() {
            (*slot).len = -1;
            if g_error_matches(error, g_io_error_quark(), G_IO_ERROR_CANCELLED) == FALSE
                && g_error_matches(
                    error,
                    g_usb_device_error_quark(),
                    G_USB_DEVICE_ERROR_CANCELLED,
                ) == FALSE
                && (*self_).read_error.is_null()
            {
                note_warn(self_, format!("data read failed: {}", error_message(error)));
                (*self_).read_error = error;
            } else {
                g_error_free(error);
            }
        } else {
            (*slot).len = (*transfer).actual_length;
            (*slot).buf = g_memdup2(
                (*transfer).buffer as *const c_void,
                (*transfer).actual_length as gsize,
            ) as *mut guint8;
        }
        (*self_).pending -= 1;

        // completions arrive in order on one endpoint; the queue only
        // guards the append order
        while g_queue_is_empty(&(*self_).inflight) == FALSE
            && (*(g_queue_peek_head(&(*self_).inflight) as *mut ReadSlot)).done != FALSE
        {
            let head = g_queue_pop_head(&mut (*self_).inflight) as *mut ReadSlot;
            if (*head).len > 0
                && (*(*self_).stream).len as gsize + (*head).len as gsize > VFS495_STREAM_MAX_BYTES
            {
                if (*self_).read_error.is_null() {
                    note_warn(
                        self_,
                        format!(
                            "swipe stream over {} bytes: refusing it",
                            VFS495_STREAM_MAX_BYTES
                        ),
                    );
                    (*self_).read_error =
                        device_error(FP_DEVICE_ERROR_PROTO, "swipe stream too long".to_string());
                }
                g_cancellable_cancel((*self_).read_cancel);
            } else if (*head).len > 0 {
                if (*(*self_).stream).len == 0 {
                    (*self_).first_data = g_get_monotonic_time();
                }
                g_byte_array_append((*self_).stream, (*head).buf, (*head).len as guint);
                (*self_).last_data = g_get_monotonic_time();
                early_feed(self_, (*head).buf, (*head).len as gsize);
            }
            if (*head).len >= 0 && g_cancellable_is_cancelled((*self_).read_cancel) == FALSE {
                reader_submit(self_);
            }
            g_free((*head).buf as *mut c_void);
            g_free(head as *mut c_void);
        }

        if (*self_).pending == 0 && (*self_).reader_waiting != FALSE {
            (*self_).reader_waiting = FALSE;
            clear_source(&mut (*self_).stop_timer);
            fpi_ssm_next_state((*self_).capture_ssm);
        }
    }
}

unsafe fn reader_submit(self_: *mut FpiDeviceVfs495) {
    let transfer = unsafe { fpi_usb_transfer_new(self_ as *mut FpDevice) };
    let slot = unsafe { g_malloc0(std::mem::size_of::<ReadSlot>()) } as *mut ReadSlot;
    unsafe {
        fpi_usb_transfer_fill_bulk(
            transfer,
            VFS495_EP_DATA_IN as guint8,
            VFS495_READ_LEN as gsize,
        );
        g_queue_push_tail(&mut (*self_).inflight, slot as *mut c_void);
        (*self_).pending += 1;
        // no timeout: see VFS495_READ_LEN
        fpi_usb_transfer_submit(
            transfer,
            0,
            (*self_).read_cancel,
            read_cb,
            slot as *mut c_void,
        );
    }
}

/// Give up on every pending read: cancel them and detach them from the
/// loop, so a read that completes later (or never) can neither touch the
/// next loop's stream nor keep its pending count above zero. Before this,
/// a capture that failed with reads in flight (the abort command timing
/// out, say) dropped their cancellable without cancelling it; a late
/// completion then resubmitted itself with no cancellable at all, and the
/// next loop waited for ever in CAP_STOP_READER for a read that could not
/// be cancelled: the reader stayed dead until fprintd or the machine was
/// restarted.
unsafe fn reader_abandon(self_: *mut FpiDeviceVfs495) {
    unsafe {
        if !(*self_).read_cancel.is_null() {
            g_cancellable_cancel((*self_).read_cancel);
        }
        while g_queue_is_empty(&(*self_).inflight) == FALSE {
            let slot = g_queue_pop_head(&mut (*self_).inflight) as *mut ReadSlot;
            if (*slot).done != FALSE {
                g_free((*slot).buf as *mut c_void);
                g_free(slot as *mut c_void);
            } else {
                (*slot).orphan = TRUE;
            }
        }
        (*self_).pending = 0;
        (*self_).reader_waiting = FALSE;
        clear_source(&mut (*self_).stop_timer);
    }
}

unsafe extern "C" fn stop_reader_timeout(dev: *mut FpDevice, _user_data: *mut c_void) {
    let self_ = unsafe { self_of(dev) };
    unsafe {
        (*self_).stop_timer = std::ptr::null_mut();
        if (*self_).reader_waiting == FALSE || (*self_).capture_ssm.is_null() {
            return;
        }
        note_warn(
            self_,
            format!(
                "{} data reads still pending {} ms after cancelling them: giving up on them",
                (*self_).pending,
                STOP_READER_MS
            ),
        );
        reader_abandon(self_);
        fpi_ssm_mark_failed(
            (*self_).capture_ssm,
            device_error(FP_DEVICE_ERROR_PROTO, "data reads did not stop".to_string()),
        );
    }
}

unsafe fn reader_start(self_: *mut FpiDeviceVfs495) {
    unsafe {
        reader_abandon(self_);
        clear_object(&mut (*self_).read_cancel);
        clear_error(&mut (*self_).read_error);
        clear_byte_array(&mut (*self_).stream);
        (*self_).read_cancel = g_cancellable_new();
        (*self_).stream = g_byte_array_new();
        (*self_).last_data = g_get_monotonic_time();
        clear_decoder(&mut (*self_).decoder);
        vfs495_finger_off_init(&mut (*self_).off);
        (*self_).off_seen = FALSE;
        if (*self_).early_enabled != FALSE {
            (*self_).decoder = vfs495_stream_decoder_new(
                (*self_).image_key.as_ptr(),
                (*self_).image_iv.as_ptr(),
                (*(*self_).cmds).descramble.as_ptr(),
            );
        }
        for _ in 0..VFS495_READ_QUEUE {
            reader_submit(self_);
        }
    }
}

/// Decode new stream bytes and watch for the finger leaving
/// (vfs495_finger_off_push).
unsafe fn early_feed(self_: *mut FpiDeviceVfs495, buf: *const guint8, len: gsize) {
    let mut error: *mut GError = std::ptr::null_mut();
    unsafe {
        if (*self_).decoder.is_null() || (*self_).off_seen != FALSE {
            return;
        }
        let added = vfs495_stream_decoder_push((*self_).decoder, buf, len, &mut error);
        if added < 0 {
            note_warn(
                self_,
                format!(
                    "decoding while streaming: {}; processing after the stream ends",
                    error_message(error)
                ),
            );
            g_error_free(error);
            clear_decoder(&mut (*self_).decoder);
            return;
        }
        let mut n: c_int = 0;
        let lines = vfs495_stream_decoder_lines((*self_).decoder, &mut n);
        let mut i = n - added;
        while i < n && (*self_).off_seen == FALSE {
            (*self_).off_seen = vfs495_finger_off_push(
                &mut (*self_).off,
                lines.add(i as usize * VFS495_LINE_WIDTH as usize),
            );
            i += 1;
        }
    }
}

// ---- image processing (worker thread) --------------------------------------

#[repr(C)]
struct ProcessInput {
    stream: *mut GByteArray, // encrypted, or with plain set already decrypted
    plain: gboolean,
    early: gboolean,
    gen: guint, // early_gen at the start
    key: [guint8; 32],
    iv: [guint8; 16],
    descramble: [guint16; VFS495_LINE_WIDTH as usize],
    diag: *mut Vfs495Diag,
    record: Vfs495DiagSwipe, // filled in by the capture loop and process_thread
}

#[repr(C)]
struct ProcessResult {
    pixels: *mut guint8,
    rows: c_int,
    retry: c_int, // FpDeviceRetry, when pixels is NULL
}

unsafe extern "C" fn process_input_free(p: *mut c_void) {
    let in_ = p as *mut ProcessInput;
    unsafe {
        explicit_bzero(
            (*(*in_).stream).data as *mut c_void,
            (*(*in_).stream).len as gsize,
        );
        g_byte_array_unref((*in_).stream);
        vfs495_diag_unref((*in_).diag);
        explicit_bzero(in_ as *mut c_void, std::mem::size_of::<ProcessInput>());
        g_free(p);
    }
}

unsafe extern "C" fn process_result_free(p: *mut c_void) {
    let res = p as *mut ProcessResult;
    unsafe {
        g_free((*res).pixels as *mut c_void);
        g_free(p);
    }
}

unsafe extern "C" fn process_thread(
    task: *mut GTask,
    _source: *mut c_void,
    task_data: *mut c_void,
    _cancellable: *mut GCancellable,
) {
    let in_ = task_data as *mut ProcessInput;
    let res = unsafe { g_malloc0(std::mem::size_of::<ProcessResult>()) } as *mut ProcessResult;
    let mut error: *mut GError = std::ptr::null_mut();
    let mut info: Vfs495AssembleInfo = unsafe { std::mem::zeroed() };
    let mut decoded: Vfs495DecodeInfo = unsafe { std::mem::zeroed() };
    let record = unsafe { &mut (*in_).record };
    let mut start = unsafe { g_get_monotonic_time() };
    let mut plain_len: gsize = 0;
    let mut n: c_int = 0;

    let plain: *mut guint8 = unsafe {
        if (*in_).plain != FALSE {
            plain_len = (*(*in_).stream).len as gsize;
            g_memdup2((*(*in_).stream).data as *const c_void, plain_len) as *mut guint8
        } else {
            vfs495_decrypt_stream(
                (*(*in_).stream).data,
                (*(*in_).stream).len as gsize,
                (*in_).key.as_ptr(),
                (*in_).iv.as_ptr(),
                &mut plain_len,
                &mut error,
            )
        }
    };
    if plain.is_null() {
        unsafe {
            fp_warn(format!("swipe stream: {}", error_message(error)));
            record.verdict = c"undecodable".as_ptr();
            record.error = (*error).message;
            vfs495_diag_swipe(
                (*in_).diag,
                record,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
            );
            (*res).retry = FP_DEVICE_RETRY_GENERAL;
            g_error_free(error);
            g_task_return_pointer(task, res as *mut c_void, Some(process_result_free));
        }
        return;
    }
    let lines = unsafe {
        vfs495_frames_to_lines(
            plain,
            plain_len,
            (*in_).descramble.as_ptr(),
            &mut n,
            &mut decoded,
        )
    };
    record.decode_ms = (unsafe { g_get_monotonic_time() } - start) as f64 / 1000.0;
    start = unsafe { g_get_monotonic_time() };
    unsafe { (*res).pixels = vfs495_assemble(lines, n, &mut info, &mut error) };
    record.assemble_ms = (unsafe { g_get_monotonic_time() } - start) as f64 / 1000.0;
    let verdict = unsafe { vfs495_swipe_verdict((*res).pixels, &info) };
    let verdict_name = unsafe { vfs495_swipe_verdict_name(verdict) };
    unsafe {
        fp_dbg(format!(
            "swipe of {} lines ({} sequence gaps): {}; region {} lines, {} rows, fast {:.0}%, still {:.0}%, coverage {:.0}%{}{}",
            n,
            decoded.gaps,
            CStr::from_ptr(verdict_name).to_string_lossy(),
            info.region_lines,
            info.rows,
            100.0 * info.fast,
            100.0 * info.still_fraction,
            100.0 * info.coverage,
            if error.is_null() { "" } else { "; " },
            error_message(error)
        ));
        record.verdict = verdict_name;
        record.error = if error.is_null() {
            std::ptr::null()
        } else {
            (*error).message
        };
        record.lines = n;
        record.decoded = decoded;
        record.info = info;
        vfs495_diag_swipe(
            (*in_).diag,
            record,
            plain,
            plain_len,
            (*res).pixels,
            if (*res).pixels.is_null() {
                0
            } else {
                info.rows
            },
        );
        explicit_bzero(plain as *mut c_void, plain_len);
        g_free(plain as *mut c_void);
        g_free(lines as *mut c_void);
        if !error.is_null() {
            g_error_free(error);
        }
    }

    // A rejected swipe is reported as a retry, which fprintd answers by
    // waiting for another swipe; a poor image would instead fail to match
    // and use up the attempt.
    unsafe {
        match verdict {
            VFS495_SWIPE_OK => (*res).rows = info.rows,
            VFS495_SWIPE_RESTING => (*res).retry = FP_DEVICE_RETRY_REMOVE_FINGER,
            VFS495_SWIPE_OFF_CENTRE => (*res).retry = FP_DEVICE_RETRY_CENTER_FINGER,
            VFS495_SWIPE_TOO_FAST => (*res).retry = FP_DEVICE_RETRY_TOO_FAST,
            VFS495_SWIPE_TOO_SHORT => (*res).retry = FP_DEVICE_RETRY_TOO_SHORT,
            _ => {}
        }
        if verdict != VFS495_SWIPE_OK {
            g_free((*res).pixels as *mut c_void);
            (*res).pixels = std::ptr::null_mut();
        }
        g_task_return_pointer(task, res as *mut c_void, Some(process_result_free));
    }
}

unsafe extern "C" fn process_done(
    source: *mut c_void,
    result: *mut GAsyncResult,
    user_data: *mut c_void,
) {
    let self_ = source as *mut FpiDeviceVfs495;
    let dev = source as *mut FpImageDevice;
    let ssm = user_data as *mut FpiSsm;
    let res = unsafe { g_task_propagate_pointer(result as *mut GTask, std::ptr::null_mut()) }
        as *mut ProcessResult;
    let in_ = unsafe { g_task_get_task_data(result as *mut GTask) } as *mut ProcessInput;

    unsafe {
        if (*in_).early != FALSE {
            // the swipe was processed while the sensor streamed on; ssm
            // is not used, as the capture machine may have ended
            // (early_gen moved on) or be still collecting
            if (*in_).gen != (*self_).early_gen {
                fp_dbg("capture ended while processing early; dropping the swipe".to_string());
                process_result_free(res as *mut c_void);
                return;
            }
            (*self_).early_pending = FALSE;
            if (*self_).deactivating != FALSE {
                fp_dbg("deactivated while processing early; dropping the swipe".to_string());
            } else {
                if (*res).pixels.is_null() {
                    fpi_image_device_retry_scan(dev, (*res).retry);
                } else {
                    let img = fp_image_new(VFS495_MAIN_WIDTH, (*res).rows);
                    std::ptr::copy_nonoverlapping(
                        (*res).pixels,
                        (*img).data,
                        VFS495_MAIN_WIDTH as usize * (*res).rows as usize,
                    );
                    fpi_image_device_image_captured(dev, img);
                }
                (*self_).early_delivered = TRUE;
                // the finger has left: libfprint may now match, finish
                // or ask for the next swipe, while the capture machine
                // drains the rest of the stream
                if (*self_).finger_reported != FALSE {
                    (*self_).finger_reported = FALSE;
                    fpi_image_device_report_finger_status(dev, FALSE);
                }
            }
            process_result_free(res as *mut c_void);
            if (*self_).process_waiting != FALSE {
                (*self_).process_waiting = FALSE;
                fpi_ssm_mark_completed((*self_).capture_ssm);
            }
            return;
        }

        if (*self_).deactivating != FALSE {
            fp_dbg("deactivated while processing; dropping the swipe".to_string());
        } else if (*res).pixels.is_null() {
            fpi_image_device_retry_scan(dev, (*res).retry);
        } else {
            let img = fp_image_new(VFS495_MAIN_WIDTH, (*res).rows);
            std::ptr::copy_nonoverlapping(
                (*res).pixels,
                (*img).data,
                VFS495_MAIN_WIDTH as usize * (*res).rows as usize,
            );
            fpi_image_device_image_captured(dev, img);
        }
        process_result_free(res as *mut c_void);
        fpi_ssm_mark_completed(ssm);
    }
}

unsafe fn action_name(dev: *mut FpDevice) -> *const c_char {
    match unsafe { fpi_device_get_current_action(dev) } {
        FPI_DEVICE_ACTION_ENROLL => c"enroll".as_ptr(),
        FPI_DEVICE_ACTION_VERIFY => c"verify".as_ptr(),
        FPI_DEVICE_ACTION_IDENTIFY => c"identify".as_ptr(),
        FPI_DEVICE_ACTION_CAPTURE => c"capture".as_ptr(),
        _ => c"other".as_ptr(),
    }
}

/// Hand the swipe to the worker thread: the whole stream, or (early) the
/// lines decoded up to the moment the finger had left long enough
/// (vfs495_finger_off_push).
unsafe fn start_processing(self_: *mut FpiDeviceVfs495, ssm: *mut FpiSsm, early: gboolean) {
    let dev = self_ as *mut FpDevice;
    let task = unsafe {
        g_task_new(
            dev as *mut c_void,
            std::ptr::null_mut(),
            Some(process_done),
            ssm as *mut c_void,
        )
    };
    let in_ = unsafe { g_malloc0(std::mem::size_of::<ProcessInput>()) } as *mut ProcessInput;
    unsafe {
        (*in_).diag = vfs495_diag_ref((*self_).diag);
        (*in_).early = early;
        let record = &mut (*in_).record;
        record.action = action_name(dev);
        record.setup_ms = (*self_).setup_ms;
        record.port_reset = if (*self_).port_reset != FALSE && (*self_).setup_ms > 0.0 {
            TRUE
        } else {
            FALSE
        };
        record.recovering = (*self_).recovering;
        record.wait_ms = if (*self_).first_data != 0 {
            ((*self_).first_data - (*self_).arm_time) as f64 / 1000.0
        } else {
            0.0
        };
        record.swipe_ms = if (*self_).first_data != 0 {
            ((*self_).last_data - (*self_).first_data) as f64 / 1000.0
        } else {
            0.0
        };
        (*self_).setup_ms = 0.0;
        if early != FALSE {
            let mut len: gsize = 0;
            let plain = vfs495_stream_decoder_plain((*self_).decoder, &mut len);
            (*in_).plain = TRUE;
            (*in_).stream = g_byte_array_sized_new(len as guint);
            g_byte_array_append((*in_).stream, plain, len as guint);
            record.stream_bytes = (*(*self_).stream).len;
            record.early = TRUE;
            record.off_line = (*self_).off.off_at;
            clear_decoder(&mut (*self_).decoder);
            (*self_).early_started = TRUE;
            (*self_).early_pending = TRUE;
            (*self_).off_time = g_get_monotonic_time();
            (*in_).gen = (*self_).early_gen;
        } else {
            record.stream_bytes = (*self_).stream_len;
            record.after_abort = (*self_).after_abort;
            record.abort_status = if !(*self_).reply.is_null() && (*(*self_).reply).len > 1 {
                ((*(*(*self_).reply).data.add(1) as guint16) << 8
                    | *(*(*self_).reply).data as guint16) as guint16
            } else {
                0
            };
            (*in_).stream = (*self_).stream;
            (*self_).stream = std::ptr::null_mut();
        }
        (*in_).key = (*self_).image_key;
        (*in_).iv = (*self_).image_iv;
        (*in_).descramble = (*(*self_).cmds).descramble;
        g_task_set_task_data(task, in_ as *mut c_void, Some(process_input_free));
        g_task_run_in_thread(task, process_thread);
        g_object_unref(task as *mut c_void);
    }
}

// ---- capture loop ----------------------------------------------------------
// Arm, wait until the sensor streams, collect until the data endpoint is
// quiet, abort, stop the reads, process. Never send a command while the
// sensor may be streaming: it resets. Deactivation and suspend are
// honoured while waiting; a swipe in progress is always collected first.

const CAP_SESSION: c_int = 0;
const CAP_ARM_BEGIN: c_int = 1;
const CAP_ARM: c_int = 2;
const CAP_ARM_DONE: c_int = 3;
const CAP_READ_START: c_int = 4;
const CAP_WAIT: c_int = 5;
const CAP_FINGER: c_int = 6;
const CAP_COLLECT: c_int = 7;
const CAP_ABORT: c_int = 8;
const CAP_STOP_READER: c_int = 9;
const CAP_PROCESS: c_int = 10;
const CAP_NUM_STATES: c_int = 11;

unsafe extern "C" fn capture_handler(ssm: *mut FpiSsm, dev: *mut FpDevice) {
    let self_ = unsafe { self_of(dev) };
    let now = unsafe { g_get_monotonic_time() };
    let mut bytes: *mut guint8 = std::ptr::null_mut();
    let mut len: gsize = 0;

    unsafe {
        // a loop that was running when the machine slept: whatever it was
        // doing is void, and the sensor's state is unknown; fail, so
        // capture_done resets it and starts again
        if (*self_).stale != FALSE && (*self_).suspending == FALSE {
            (*self_).stale = FALSE;
            fpi_ssm_mark_failed(
                ssm,
                device_error(
                    FP_DEVICE_ERROR_GENERAL,
                    "capture interrupted by a suspend".to_string(),
                ),
            );
            return;
        }

        match fpi_ssm_get_cur_state(ssm) {
            CAP_SESSION => {
                if (*self_).session_open != FALSE {
                    fpi_ssm_next_state(ssm);
                } else {
                    fpi_ssm_start_subsm(ssm, setup_ssm(self_));
                }
            }
            CAP_ARM_BEGIN => {
                (*self_).cmd_index = 0;
                fpi_ssm_next_state(ssm);
            }
            CAP_ARM => {
                // the re-arm block (only after a capture), then the
                // arming command with a fresh key
                let mut i: c_int = -1;
                while i < 0 && (*self_).cmd_index < commands_len(self_) {
                    let c = command(self_, (*self_).cmd_index);
                    (*self_).cmd_index += 1;
                    if (*c).phase == VFS495_PHASE_ARM
                        || ((*c).phase == VFS495_PHASE_REARM && (*self_).captured != FALSE)
                    {
                        i = (*self_).cmd_index as c_int - 1;
                    }
                }
                if i < 0 {
                    fpi_ssm_jump_to_state(ssm, CAP_READ_START);
                    return;
                }
                bytes = command_bytes(self_, ssm, i as guint, &mut len);
                if bytes.is_null() {
                    return;
                }
                if (*command(self_, i as guint)).phase == VFS495_PHASE_ARM {
                    let off = (*command(self_, i as guint)).key_offset;
                    if off == VFS495_NO_KEY
                        || off as gsize + VFS495_KEY_FIELD_LEN as gsize > len
                        || vfs495_random((*self_).image_key.as_mut_ptr(), 32) == FALSE
                        || vfs495_random((*self_).image_iv.as_mut_ptr(), 16) == FALSE
                        || vfs495_random(
                            bytes.add(off as usize + 48),
                            (VFS495_KEY_FIELD_LEN - 48) as gsize,
                        ) == FALSE
                    {
                        fpi_ssm_mark_failed(
                            ssm,
                            device_error(
                                FP_DEVICE_ERROR_GENERAL,
                                "cannot set the image key".to_string(),
                            ),
                        );
                        g_free(bytes as *mut c_void);
                        return;
                    }
                    // the image stream is encrypted with key = field
                    // bytes 0-31, IV = bytes 32-47
                    std::ptr::copy_nonoverlapping(
                        (*self_).image_key.as_ptr(),
                        bytes.add(off as usize),
                        32,
                    );
                    std::ptr::copy_nonoverlapping(
                        (*self_).image_iv.as_ptr(),
                        bytes.add(off as usize + 32),
                        16,
                    );
                    run_session(
                        ssm,
                        self_,
                        bytes,
                        len,
                        (*command(self_, i as guint)).data_len,
                    );
                    explicit_bzero(bytes as *mut c_void, len);
                } else {
                    run_session(
                        ssm,
                        self_,
                        bytes,
                        len,
                        (*command(self_, i as guint)).data_len,
                    );
                }
            }
            CAP_ARM_DONE => {
                if reply_ok(self_, ssm) != FALSE {
                    fpi_ssm_jump_to_state(ssm, CAP_ARM);
                }
            }
            CAP_READ_START => {
                (*self_).early_started = FALSE;
                (*self_).early_pending = FALSE;
                (*self_).early_delivered = FALSE;
                (*self_).process_waiting = FALSE;
                (*self_).captured = TRUE;
                (*self_).arm_time = now;
                (*self_).first_data = 0;
                reader_start(self_);
                note(self_, "armed: waiting for a finger".to_string());
                fpi_ssm_next_state(ssm);
            }
            CAP_WAIT => {
                // No finger-state polls: the armed sensor starts
                // streaming by itself, and a command that arrives as a
                // stream starts makes it reset. So only watch for data
                // (see README, finding 22).
                if (*(*self_).stream).len > 0 || !(*self_).read_error.is_null() {
                    fpi_ssm_next_state(ssm);
                } else if (*self_).deactivating != FALSE || (*self_).suspending != FALSE {
                    fpi_ssm_jump_to_state(ssm, CAP_ABORT);
                } else if now - (*self_).arm_time > REARM_AFTER_MS * 1000 {
                    note(
                        self_,
                        format!(
                            "armed for {} s without a finger: arming again",
                            REARM_AFTER_MS / 1000
                        ),
                    );
                    (*self_).rearm = TRUE;
                    fpi_ssm_jump_to_state(ssm, CAP_ABORT);
                } else {
                    fpi_ssm_jump_to_state_delayed(ssm, CAP_WAIT, WAIT_TICK_MS);
                }
            }
            CAP_FINGER => {
                (*self_).awaiting = FALSE;
                (*self_).finger_reported = TRUE;
                (*self_).finger_time = now;
                (*self_).last_data = (*self_).last_data.max(now);
                fpi_image_device_report_finger_status(dev as *mut FpImageDevice, TRUE);
                fpi_ssm_next_state(ssm);
            }
            CAP_COLLECT => {
                // The finger has left but the sensor streams on: process
                // what is there now, and keep draining the stream (no
                // command may be sent while it streams).
                if (*self_).off_seen != FALSE
                    && !(*self_).decoder.is_null()
                    && (*self_).early_started == FALSE
                    && (*self_).read_error.is_null()
                    && (*self_).deactivating == FALSE
                {
                    note(
                        self_,
                        format!(
                            "finger left at line {}: processing while the sensor streams on",
                            (*self_).off.off_at
                        ),
                    );
                    start_processing(self_, ssm, TRUE);
                }
                // A short read is not the end of a swipe: the sensor
                // flushes a short packet whenever it pauses. The swipe
                // has ended when the endpoint stays quiet (see
                // VFS495_SWIPE_QUIET_MS).
                // Once the early result is delivered the rest of the
                // stream is blank lines: abort now instead of draining
                // to the swipe limit before the next stage can arm
                // (that drain was seconds between enrollment swipes).
                if (*self_).early_delivered != FALSE
                    || !(*self_).read_error.is_null()
                    || now - (*self_).last_data
                        >= 1000
                            * if ((*(*self_).stream).len as c_int) < VFS495_SWIPE_START_BYTES {
                                VFS495_SWIPE_QUIET_START_MS as i64
                            } else {
                                VFS495_SWIPE_QUIET_MS as i64
                            }
                    || now - (*self_).finger_time >= VFS495_SWIPE_LIMIT_MS as i64 * 1000
                {
                    fpi_ssm_next_state(ssm);
                } else {
                    fpi_ssm_jump_to_state_delayed(ssm, CAP_COLLECT, COLLECT_TICK_MS);
                }
            }
            CAP_ABORT => {
                // without a finger the sensor pushes one frame before it
                // replies; the pending reads take it, and it is cut off
                // below
                let abort_cmd = VFS495_CMD_ABORT;
                (*self_).stream_len = (*(*self_).stream).len;
                run_session(ssm, self_, &abort_cmd, 1, 0);
            }
            CAP_STOP_READER => {
                note(
                    self_,
                    format!(
                        "abort: status {:02x}{:02x}; stream {} bytes in {:.0} ms, {} after the abort",
                        if (*(*self_).reply).len > 1 {
                            *(*(*self_).reply).data.add(1)
                        } else {
                            0
                        },
                        if (*(*self_).reply).len > 0 {
                            *(*(*self_).reply).data
                        } else {
                            0
                        },
                        (*self_).stream_len,
                        if (*self_).first_data != 0 {
                            ((*self_).last_data - (*self_).first_data) as f64 / 1000.0
                        } else {
                            0.0
                        },
                        (*(*self_).stream).len - (*self_).stream_len
                    ),
                );
                g_cancellable_cancel((*self_).read_cancel);
                if (*self_).pending == 0 {
                    fpi_ssm_next_state(ssm);
                } else {
                    (*self_).reader_waiting = TRUE;
                    clear_source(&mut (*self_).stop_timer);
                    (*self_).stop_timer = fpi_device_add_timeout(
                        dev,
                        STOP_READER_MS,
                        stop_reader_timeout,
                        std::ptr::null_mut(),
                        None,
                    );
                }
            }
            CAP_PROCESS => {
                if !(*self_).read_error.is_null() {
                    let error = (*self_).read_error;
                    (*self_).read_error = std::ptr::null_mut();
                    fpi_ssm_mark_failed(ssm, error);
                    return;
                }
                if !(*self_).decoder.is_null() && (*self_).off_seen == FALSE {
                    let mut decoded_lines: c_int = 0;
                    vfs495_stream_decoder_lines((*self_).decoder, &mut decoded_lines);
                    note_warn(
                        self_,
                        format!(
                            "finger-off not detected: {} decoded lines, peak {:.2}, floor {:.2}, contrast {:.2}, low_since {}",
                            decoded_lines,
                            (*self_).off.peak,
                            (*self_).off.floor,
                            (*self_).off.peak - (*self_).off.floor,
                            (*self_).off.low_since
                        ),
                    );
                }
                (*self_).after_abort = (*(*self_).stream).len - (*self_).stream_len;
                g_byte_array_set_size((*self_).stream, (*self_).stream_len);
                if (*self_).early_started != FALSE {
                    note(
                        self_,
                        format!(
                            "stream ended {:.0} ms after processing started",
                            ((*self_).last_data - (*self_).off_time) as f64 / 1000.0
                        ),
                    );
                    if (*self_).early_pending != FALSE {
                        (*self_).process_waiting = TRUE; // process_done completes the machine
                    } else {
                        fpi_ssm_mark_completed(ssm);
                    }
                } else if (*self_).finger_reported == FALSE || (*self_).deactivating != FALSE {
                    fpi_ssm_mark_completed(ssm);
                } else {
                    start_processing(self_, ssm, FALSE);
                }
            }
            _ => {}
        }
        if !bytes.is_null() {
            g_free(bytes as *mut c_void);
        }
    }
}

/// The sensor or its handle is gone: no reset through this handle can
/// bring it back.
unsafe fn error_is_gone(error: *const GError) -> gboolean {
    unsafe {
        if g_error_matches(error, fp_device_error_quark(), FP_DEVICE_ERROR_REMOVED) != FALSE
            || g_error_matches(
                error,
                g_usb_device_error_quark(),
                G_USB_DEVICE_ERROR_NO_DEVICE,
            ) != FALSE
        {
            TRUE
        } else {
            FALSE
        }
    }
}

unsafe fn complete_suspend(self_: *mut FpiDeviceVfs495) {
    unsafe {
        clear_source(&mut (*self_).suspend_timer);
        if (*self_).suspend_done != FALSE {
            return;
        }
        (*self_).suspend_done = TRUE;
        fpi_device_suspend_complete(self_ as *mut FpDevice, std::ptr::null_mut());
    }
}

unsafe extern "C" fn restart_timeout(dev: *mut FpDevice, _user_data: *mut c_void) {
    let self_ = unsafe { self_of(dev) };
    unsafe {
        (*self_).restart_timer = std::ptr::null_mut();
        if (*self_).awaiting != FALSE
            && (*self_).loop_running == FALSE
            && (*self_).suspending == FALSE
            && (*self_).deactivating == FALSE
        {
            start_capture(self_);
        }
    }
}

/// Start the capture loop after a pause; until then the loop counts as
/// busy for libfprint's state changes (dev_change_state leaves it to the
/// timer).
unsafe fn schedule_capture(self_: *mut FpiDeviceVfs495, delay_ms: guint) {
    unsafe {
        clear_source(&mut (*self_).restart_timer);
        (*self_).restart_timer = fpi_device_add_timeout(
            self_ as *mut FpDevice,
            delay_ms as c_int,
            restart_timeout,
            std::ptr::null_mut(),
            None,
        );
    }
}

unsafe extern "C" fn capture_done(ssm: *mut FpiSsm, dev: *mut FpDevice, error: *mut GError) {
    let _ = ssm;
    let self_ = unsafe { self_of(dev) };
    let img_dev = dev as *mut FpImageDevice;
    let reported = unsafe { (*self_).finger_reported };
    let delivered = unsafe { (*self_).early_delivered };

    unsafe {
        (*self_).loop_running = FALSE;
        (*self_).capture_ssm = std::ptr::null_mut();
        (*self_).stale = FALSE;
        reader_abandon(self_);
        (*self_).finger_reported = FALSE;
        (*self_).early_delivered = FALSE;
        (*self_).process_waiting = FALSE;
        if (*self_).early_pending != FALSE {
            // its result would arrive after the loop: drop it
            (*self_).early_gen += 1;
            (*self_).early_pending = FALSE;
        }
        clear_object(&mut (*self_).read_cancel);
        clear_byte_array(&mut (*self_).stream);
        clear_decoder(&mut (*self_).decoder);

        if !error.is_null() {
            // the sensor's state is unknown: the next capture starts
            // with a port reset and setup
            (*self_).session_open = FALSE;
            (*self_).force_reset = TRUE;
            if delivered != FALSE {
                // the swipe already went to libfprint; only the sensor
                // needs setting up again
                note_warn(
                    self_,
                    format!(
                        "capture failed after the swipe was processed: {}",
                        error_message(error)
                    ),
                );
                (*self_).recovering = FALSE;
            } else if (*self_).deactivating == FALSE && (*self_).suspending == FALSE {
                let gone = error_is_gone(error);
                if reported == FALSE && gone == FALSE && (*self_).recover_count < RECOVER_TRIES {
                    let mut delay: guint = 250u32 << (*self_).recover_count;
                    let settle =
                        RESUME_SETTLE_MS - (g_get_monotonic_time() - (*self_).resume_time) / 1000;
                    if (*self_).resume_time != 0 && settle > delay as i64 {
                        delay = settle as guint; // not before the bus has settled after a resume
                    }
                    (*self_).recover_count += 1;
                    note_warn(
                        self_,
                        format!(
                            "capture failed ({}); resetting the sensor and trying again in {} ms ({}/{})",
                            error_message(error),
                            delay,
                            (*self_).recover_count,
                            RECOVER_TRIES
                        ),
                    );
                    (*self_).recovering = TRUE;
                    g_error_free(error);
                    schedule_capture(self_, delay);
                    return;
                }
                if reported == FALSE || gone != FALSE {
                    note_warn(
                        self_,
                        format!(
                            "capture failed{}: {}",
                            if gone != FALSE {
                                ", sensor gone"
                            } else {
                                " again"
                            },
                            error_message(error)
                        ),
                    );
                    if reported != FALSE {
                        fpi_image_device_report_finger_status(img_dev, FALSE);
                    }
                    fpi_image_device_session_error(img_dev, error);
                    return;
                }
                note_warn(
                    self_,
                    format!("capture failed during a swipe: {}", error_message(error)),
                );
                fpi_image_device_retry_scan(img_dev, FP_DEVICE_RETRY_GENERAL);
            } else {
                note(
                    self_,
                    format!("capture failed while stopping: {}", error_message(error)),
                );
            }
            g_error_free(error);
        } else if reported != FALSE || delivered != FALSE {
            (*self_).recovering = FALSE;
            (*self_).recover_count = 0;
        }

        if reported != FALSE {
            fpi_image_device_report_finger_status(img_dev, FALSE);
        }

        if (*self_).suspending != FALSE {
            // the sensor loses power in suspend; set it up again after
            // resume
            (*self_).session_open = FALSE;
            complete_suspend(self_);
        }
        if (*self_).deactivating != FALSE {
            (*self_).deactivating = FALSE;
            fpi_image_device_deactivate_complete(img_dev, std::ptr::null_mut());
            return;
        }
        // re-arm after a timeout, or when libfprint asked for the next
        // finger (after an early finish, while the stream was still
        // draining)
        if ((*self_).rearm != FALSE || (*self_).awaiting != FALSE)
            && (*self_).suspending == FALSE
            && (*self_).loop_running == FALSE
        {
            (*self_).rearm = FALSE;
            start_capture(self_);
        }
    }
}

unsafe fn start_capture(self_: *mut FpiDeviceVfs495) {
    unsafe {
        assert!((*self_).loop_running == FALSE);
        (*self_).loop_running = TRUE;
        (*self_).rearm = FALSE;
        (*self_).capture_ssm = ssm_new(
            self_ as *mut FpDevice,
            capture_handler,
            CAP_NUM_STATES,
            c"CAP_NUM_STATES",
        );
        fpi_ssm_start((*self_).capture_ssm, capture_done);
    }
}

// ---- close -----------------------------------------------------------------

const CLOSE_CMD: c_int = 0;
const CLOSE_CMD_DONE: c_int = 1;
const CLOSE_NOTIFY: c_int = 2;
const CLOSE_NOTIFY_DONE: c_int = 3;
const CLOSE_NUM_STATES: c_int = 4;

unsafe extern "C" fn close_handler(ssm: *mut FpiSsm, dev: *mut FpDevice) {
    let self_ = unsafe { self_of(dev) };
    let notify: [guint8; 2] = [0x01, 0x00];
    let mut bytes: *mut guint8 = std::ptr::null_mut();
    let mut len: gsize = 0;

    unsafe {
        match fpi_ssm_get_cur_state(ssm) {
            CLOSE_CMD => {
                // HP's ending: unload the session patch and reload the
                // pre-session one
                let i = next_command(self_, VFS495_PHASE_CLOSE);
                if i < 0 {
                    fpi_ssm_jump_to_state(ssm, CLOSE_NOTIFY);
                    return;
                }
                bytes = command_bytes(self_, ssm, i as guint, &mut len);
                if !bytes.is_null() {
                    run_session(
                        ssm,
                        self_,
                        bytes,
                        len,
                        (*command(self_, i as guint)).data_len,
                    );
                }
            }
            CLOSE_CMD_DONE => {
                if reply_ok(self_, ssm) != FALSE {
                    fpi_ssm_jump_to_state(ssm, CLOSE_CMD);
                }
            }
            CLOSE_NOTIFY => {
                let sealed = vfs495_crypto_seal(&mut (*self_).crypto, 0x15, notify.as_ptr(), 2);
                if !sealed.is_null() {
                    run_cmd_full(ssm, self_, sealed, 0x15, FALSE, 0);
                } else {
                    fpi_ssm_jump_to_state(ssm, CLOSE_NOTIFY_DONE);
                }
            }
            CLOSE_NOTIFY_DONE => {
                fpi_ssm_mark_completed(ssm);
            }
            _ => {}
        }
        if !bytes.is_null() {
            g_free(bytes as *mut c_void);
        }
    }
}

unsafe extern "C" fn close_done(ssm: *mut FpiSsm, dev: *mut FpDevice, error: *mut GError) {
    let _ = ssm;
    let self_ = unsafe { self_of(dev) };
    unsafe {
        if !error.is_null() {
            fp_dbg(format!("closing the session: {}", error_message(error)));
            g_error_free(error);
        }
        (*self_).session_open = FALSE;
        clear_source(&mut (*self_).restart_timer);
        clear_source(&mut (*self_).suspend_timer);
        vfs495_crypto_clear(&mut (*self_).crypto);
        if (*self_).claimed != FALSE {
            g_usb_device_release_interface(
                fpi_device_get_usb_device(dev),
                0,
                0,
                std::ptr::null_mut(),
            );
        }
        (*self_).claimed = FALSE;
        clear_byte_array(&mut (*self_).flash);
        clear_byte_array(&mut (*self_).cmd_out);
        clear_byte_array(&mut (*self_).reply);
        clear_byte_array(&mut (*self_).data);
        clear_cmds(&mut (*self_).cmds);
        note(self_, "closed".to_string());
        clear_diag(&mut (*self_).diag);
        fpi_image_device_close_complete(dev as *mut FpImageDevice, std::ptr::null_mut());
    }
}

// ---- device vfuncs ---------------------------------------------------------

unsafe extern "C" fn open_done(ssm: *mut FpiSsm, dev: *mut FpDevice, error: *mut GError) {
    let _ = ssm;
    let self_ = unsafe { self_of(dev) };
    let mut error = error;
    unsafe {
        if !error.is_null() && (*self_).open_retried == FALSE {
            // seen once in testing: the sensor dropped off the bus right
            // after the port reset
            note_warn(
                self_,
                format!(
                    "sensor setup failed ({}); trying once more",
                    error_message(error)
                ),
            );
            g_error_free(error);
            (*self_).open_retried = TRUE;
            (*self_).force_reset = TRUE;
            fpi_ssm_start(setup_ssm(self_), open_done);
            return;
        }
        if !error.is_null() {
            note_warn(
                self_,
                format!("sensor setup failed: {}", error_message(error)),
            );
            if (*self_).claimed != FALSE {
                g_usb_device_release_interface(
                    fpi_device_get_usb_device(dev),
                    0,
                    0,
                    std::ptr::null_mut(),
                );
            }
            (*self_).claimed = FALSE;
            clear_cmds(&mut (*self_).cmds);
            clear_diag(&mut (*self_).diag);
        }
        fpi_image_device_open_complete(dev as *mut FpImageDevice, error);
        error = std::ptr::null_mut();
        let _ = error;
    }
}

unsafe extern "C" fn dev_open(dev: *mut FpImageDevice) {
    let self_ = dev as *mut FpiDeviceVfs495;
    let path = unsafe { g_getenv(c"VFS495_COMMANDS".as_ptr()) };
    let mut error: *mut GError = std::ptr::null_mut();
    unsafe {
        // libfprint's tests replay recorded USB traffic
        // (tests/umockdev): every value the driver sends must then be
        // the same as in the recording
        vfs495_random_set_deterministic(
            if g_strcmp0(g_getenv(c"FP_DEVICE_EMULATION".as_ptr()), c"1".as_ptr()) == 0 {
                TRUE
            } else {
                FALSE
            },
        );
        clear_diag(&mut (*self_).diag);
        (*self_).diag = vfs495_diag_open();
        note(
            self_,
            format!(
                "open: driver {}{}",
                VFS495_VERSION,
                if (*self_).diag.is_null() {
                    ""
                } else {
                    ", diagnostics on"
                }
            ),
        );
        let path_c = if path.is_null() {
            std::ffi::CString::new(COMMANDS_PATH).unwrap()
        } else {
            CStr::from_ptr(path).to_owned()
        };
        (*self_).cmds = vfs495_commands_load(path_c.as_ptr(), &mut error);
        if (*self_).cmds.is_null() {
            fpi_image_device_open_complete(
                dev,
                device_error(
                    FP_DEVICE_ERROR_GENERAL,
                    format!("VFS495 command data: {}", error_message(error)),
                ),
            );
            g_error_free(error);
            return;
        }
        (*self_).open_retried = FALSE;
        (*self_).early_enabled =
            if g_strcmp0(g_getenv(c"VFS495_EARLY_FINISH".as_ptr()), c"0".as_ptr()) != 0 {
                TRUE
            } else {
                FALSE
            };
        fpi_ssm_start(setup_ssm(self_), open_done);
    }
}

unsafe extern "C" fn dev_close(dev: *mut FpImageDevice) {
    let self_ = dev as *mut FpiDeviceVfs495;
    unsafe {
        if (*self_).session_open == FALSE {
            close_done(
                std::ptr::null_mut(),
                dev as *mut FpDevice,
                std::ptr::null_mut(),
            );
            return;
        }
        (*self_).cmd_index = 0;
        fpi_ssm_start(
            ssm_new(
                dev as *mut FpDevice,
                close_handler,
                CLOSE_NUM_STATES,
                c"CLOSE_NUM_STATES",
            ),
            close_done,
        );
    }
}

unsafe extern "C" fn dev_activate(dev: *mut FpImageDevice) {
    let self_ = dev as *mut FpiDeviceVfs495;
    unsafe {
        (*self_).deactivating = FALSE;
        (*self_).recovering = FALSE;
        (*self_).recover_count = 0;
        fpi_image_device_activate_complete(dev, std::ptr::null_mut());
    }
}

unsafe extern "C" fn dev_change_state(dev: *mut FpImageDevice, state: c_int) {
    let self_ = dev as *mut FpiDeviceVfs495;
    unsafe {
        if state != FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_ON {
            return;
        }
        (*self_).awaiting = TRUE;
        if (*self_).loop_running == FALSE
            && (*self_).suspending == FALSE
            && (*self_).restart_timer.is_null()
        {
            start_capture(self_);
        }
    }
}

unsafe extern "C" fn dev_deactivate(dev: *mut FpImageDevice) {
    let self_ = dev as *mut FpiDeviceVfs495;
    unsafe {
        (*self_).awaiting = FALSE;
        clear_source(&mut (*self_).restart_timer);
        if (*self_).loop_running != FALSE {
            (*self_).deactivating = TRUE;
        } else {
            fpi_image_device_deactivate_complete(dev, std::ptr::null_mut());
        }
    }
}

unsafe extern "C" fn suspend_deadline(dev: *mut FpDevice, _user_data: *mut c_void) {
    let self_ = unsafe { self_of(dev) };
    unsafe {
        (*self_).suspend_timer = std::ptr::null_mut();
        if (*self_).suspending == FALSE
            || (*self_).suspend_done != FALSE
            || (*self_).loop_running == FALSE
        {
            return;
        }
        note_warn(
            self_,
            format!(
                "capture loop still busy {} ms into the suspend: suspending anyway",
                SUSPEND_DEADLINE_MS
            ),
        );
        (*self_).stale = TRUE;
        (*self_).session_open = FALSE;
        (*self_).force_reset = TRUE;
        complete_suspend(self_);
    }
}

unsafe extern "C" fn dev_suspend(dev: *mut FpDevice) {
    let self_ = unsafe { self_of(dev) };
    unsafe {
        (*self_).suspending = TRUE;
        (*self_).suspend_done = FALSE;
        clear_source(&mut (*self_).restart_timer);
        note(
            self_,
            format!(
                "suspend{}",
                if (*self_).loop_running != FALSE {
                    " while armed"
                } else {
                    ""
                }
            ),
        );
        if (*self_).loop_running == FALSE {
            (*self_).session_open = FALSE;
            complete_suspend(self_);
            return;
        }
        // Otherwise the capture loop stops at its next check and
        // completes the suspend. But a setup (up to 7 s) or a swipe (up
        // to VFS495_SWIPE_LIMIT_MS) can outlast logind's 5 s, after
        // which the machine sleeps mid-transfer anyway and fprintd's
        // suspend never completes. So complete it in time ourselves; the
        // loop is marked stale and fails after resume.
        (*self_).suspend_timer = fpi_device_add_timeout(
            dev,
            SUSPEND_DEADLINE_MS,
            suspend_deadline,
            std::ptr::null_mut(),
            None,
        );
    }
}

unsafe extern "C" fn dev_resume(dev: *mut FpDevice) {
    let self_ = unsafe { self_of(dev) };
    unsafe {
        (*self_).suspending = FALSE;
        (*self_).session_open = FALSE;
        // the sensor may have kept power (and its patches) or lost it,
        // and the controller may have been reinitialised: start from a
        // port reset, after the bus has settled
        (*self_).force_reset = TRUE;
        (*self_).recover_count = 0;
        (*self_).resume_time = g_get_monotonic_time();
        clear_source(&mut (*self_).suspend_timer);
        note(
            self_,
            format!(
                "resume{}",
                if (*self_).loop_running != FALSE {
                    " (the loop from before the suspend is cut short)"
                } else {
                    ""
                }
            ),
        );
        if (*self_).loop_running != FALSE {
            (*self_).stale = TRUE;
        } else if (*self_).awaiting != FALSE {
            schedule_capture(self_, RESUME_SETTLE_MS as guint);
        }
        fpi_device_resume_complete(dev, std::ptr::null_mut());
    }
}

// ---- type registration -----------------------------------------------------

/// The parent class, for chaining finalize (fpi_device_vfs495_parent_class
/// in the C G_DEFINE_TYPE).
static PARENT_CLASS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn fpi_device_vfs495_finalize(object: *mut c_void) {
    let self_ = object as *mut FpiDeviceVfs495;
    unsafe {
        vfs495_crypto_clear(&mut (*self_).crypto);
        clear_cmds(&mut (*self_).cmds);
        clear_diag(&mut (*self_).diag);
        clear_byte_array(&mut (*self_).flash);
        clear_byte_array(&mut (*self_).cmd_out);
        clear_byte_array(&mut (*self_).reply);
        clear_byte_array(&mut (*self_).data);
        clear_byte_array(&mut (*self_).stream);
        clear_decoder(&mut (*self_).decoder);
        // libfprint has destroyed the device's timeout sources by now
        (*self_).stop_timer = std::ptr::null_mut();
        (*self_).suspend_timer = std::ptr::null_mut();
        (*self_).restart_timer = std::ptr::null_mut();
        reader_abandon(self_);
        clear_object(&mut (*self_).read_cancel);
        clear_error(&mut (*self_).read_error);
        // G_OBJECT_CLASS (fpi_device_vfs495_parent_class)->finalize
        let parent = PARENT_CLASS.load(Ordering::Relaxed) as *const u8;
        if !parent.is_null() {
            let finalize: Option<unsafe extern "C" fn(*mut c_void)> =
                std::ptr::read(parent.add(OFF_FINALIZE) as *const _);
            if let Some(finalize) = finalize {
                finalize(object);
            }
        }
    }
}

unsafe extern "C" fn fpi_device_vfs495_init(instance: *mut c_void, _klass: *mut c_void) {
    let self_ = instance as *mut FpiDeviceVfs495;
    unsafe { g_queue_init(&mut (*self_).inflight) };
}

unsafe fn class_write<T>(klass: *mut u8, offset: usize, value: T) {
    unsafe { std::ptr::write(klass.add(offset) as *mut T, value) };
}

unsafe extern "C" fn fpi_device_vfs495_class_init(klass: *mut c_void, _data: *mut c_void) {
    let klass = klass as *mut u8;
    unsafe {
        PARENT_CLASS.store(
            g_type_class_peek_parent(klass as *mut c_void) as usize,
            Ordering::Relaxed,
        );
        // GObjectClass
        class_write(
            klass,
            OFF_FINALIZE,
            Some(fpi_device_vfs495_finalize as unsafe extern "C" fn(*mut c_void)),
        );
        // FpDeviceClass
        class_write(klass, OFF_ID, c"vfs495".as_ptr());
        class_write(klass, OFF_FULL_NAME, c"Validity VFS495".as_ptr());
        class_write(klass, OFF_TYPE, FP_DEVICE_TYPE_USB);
        class_write(klass, OFF_ID_TABLE, ID_TABLE.as_ptr());
        class_write(klass, OFF_SCAN_TYPE, FP_SCAN_TYPE_SWIPE);
        // Swipes vary more than touches. Simulated on 31 swipes from five
        // sessions, enrolling in one sitting and verifying from others:
        // 5 templates missed 2.5% of good swipes, 6 or more none; other
        // fingers never scored above 18 of the 40 needed, however many
        // templates.
        class_write(klass, OFF_NR_ENROLL_STAGES, 8 as c_int);
        class_write(
            klass,
            OFF_SUSPEND,
            Some(dev_suspend as unsafe extern "C" fn(*mut FpDevice)),
        );
        class_write(
            klass,
            OFF_RESUME,
            Some(dev_resume as unsafe extern "C" fn(*mut FpDevice)),
        );
        // FpImageDeviceClass
        class_write(
            klass,
            OFF_IMG_OPEN,
            Some(dev_open as unsafe extern "C" fn(*mut FpImageDevice)),
        );
        class_write(
            klass,
            OFF_IMG_CLOSE,
            Some(dev_close as unsafe extern "C" fn(*mut FpImageDevice)),
        );
        class_write(
            klass,
            OFF_ACTIVATE,
            Some(dev_activate as unsafe extern "C" fn(*mut FpImageDevice)),
        );
        class_write(
            klass,
            OFF_CHANGE_STATE,
            Some(dev_change_state as unsafe extern "C" fn(*mut FpImageDevice, c_int)),
        );
        class_write(
            klass,
            OFF_DEACTIVATE,
            Some(dev_deactivate as unsafe extern "C" fn(*mut FpImageDevice)),
        );
        class_write(klass, OFF_IMG_WIDTH, VFS495_MAIN_WIDTH);
        class_write(klass, OFF_IMG_HEIGHT, -1 as c_int);
    }
}

static TYPE_ID: AtomicUsize = AtomicUsize::new(0);
static TYPE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn fpi_device_vfs495_get_type() -> GType {
    // G_DEFINE_TYPE registers once, thread-safely (g_once).
    let existing = TYPE_ID.load(Ordering::Acquire);
    if existing != 0 {
        return existing;
    }
    let _guard = TYPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let existing = TYPE_ID.load(Ordering::Acquire);
    if existing != 0 {
        return existing;
    }
    let type_id = unsafe {
        g_type_register_static_simple(
            fp_image_device_get_type(),
            c"FpiDeviceVfs495".as_ptr(),
            CLASS_SIZE as guint,
            Some(fpi_device_vfs495_class_init),
            std::mem::size_of::<FpiDeviceVfs495>() as guint,
            Some(fpi_device_vfs495_init),
            0,
        )
    };
    TYPE_ID.store(type_id, Ordering::Release);
    type_id
}

/// The driver's GType is registered statically and can never be
/// unregistered, so the module must stay loaded: libfprint closes TOD
/// modules when its context is freed, and a device object that outlives
/// the context would then call into unmapped code.
#[no_mangle]
pub unsafe extern "C" fn g_module_check_init(module: *mut GModule) -> *const c_char {
    unsafe { g_module_make_resident(module) };
    std::ptr::null()
}

/// The TOD loader's entry point.
#[no_mangle]
pub unsafe extern "C" fn fpi_tod_shared_driver_get_type() -> GType {
    fpi_device_vfs495_get_type()
}

// c_uint is part of the guint alias used above.
#[allow(dead_code)]
type _Unused = c_uint;
