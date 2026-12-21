//! vfs495-setup-rs: set up fingerprints for the Validity VFS495 reader, phone-style.
//!
//! Rust port of `driver/tools/setup.py` (same behaviour, no Python dependency).
//! All ten fingers fprintd knows can be enrolled (that is the maximum: one print
//! per named finger), each with the driver's eight enrollment swipes plus fprintd's
//! duplicate check. Enrollment, deletion and verification go through fprintd over
//! D-Bus, so prints land exactly where login, the lock screen and sudo look for
//! them, and any enrolled finger unlocks.
//!
//! While enrolling, an animated fingerprint fills in swipe by swipe and the guidance
//! text says what to do next (swipe, lift, centre, slower), like a phone's setup.
//! fprintd does not send fingerprint images over D-Bus, so "Preview a swipe"
//! captures one swipe directly through libfprint (in a subprocess of this binary,
//! `--preview-capture`) and shows the real image the sensor saw, revealed top to
//! bottom. The preview image lives only in memory: it is never saved, and it is
//! cleared when you leave the preview or close the window.
//!
//! Usage:
//!   vfs495-setup-rs            open the setup window
//!   vfs495-setup-rs --demo     simulated reader, to see the flow without hardware
//!   vfs495-setup-rs --self-test  check the finger/status tables and exit

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::Write;
use std::rc::Rc;
use std::time::Duration;

use gtk4 as gtk;
use gtk::gdk;
use gtk::gdk_pixbuf;
use gtk::gio;
use gtk::glib;
use gtk::prelude::*;
use gtk::{Align, Application, ApplicationWindow, Box as GtkBox, Button, CssProvider,
          DrawingArea, Justification, Label, Orientation, Picture, ProgressBar, SpinButton};

/// fprintd's ten named fingers: the maximum that can be enrolled per user.
const FINGERS: [(&str, &str); 10] = [
    ("left-thumb", "Left thumb"),
    ("left-index-finger", "Left index"),
    ("left-middle-finger", "Left middle"),
    ("left-ring-finger", "Left ring"),
    ("left-little-finger", "Left little"),
    ("right-thumb", "Right thumb"),
    ("right-index-finger", "Right index"),
    ("right-middle-finger", "Right middle"),
    ("right-ring-finger", "Right ring"),
    ("right-little-finger", "Right little"),
];
const MAX_FINGERS: usize = FINGERS.len();

fn finger_label(name: &str) -> &str {
    FINGERS.iter().find(|(n, _)| *n == name).map(|(_, l)| *l).unwrap_or(name)
}

/// Guidance for each accepted swipe, like a phone asking for the edges of the print.
const STAGE_TIPS: [&str; 9] = [
    "Place your finger flat on the reader and swipe slowly downward.",
    "Lift your finger, then swipe again — use the centre of the fingertip.",
    "Again, a little to the left this time.",
    "Again, a little to the right.",
    "Swipe with the tip of your finger.",
    "Swipe with more of the finger pad.",
    "Nearly there — one steady swipe.",
    "Last ones: swipe naturally, as you will to unlock.",
    "One more natural swipe.",
];

fn stage_tip(stage: usize, total: usize) -> &'static str {
    if stage == 0 {
        STAGE_TIPS[0]
    } else if stage + 1 >= total {
        STAGE_TIPS[STAGE_TIPS.len() - 1]
    } else {
        STAGE_TIPS[stage.min(STAGE_TIPS.len() - 2)]
    }
}

fn enroll_message(status: &str) -> &'static str {
    match status {
        "enroll-stage-passed" => "Good swipe. Lift your finger, then swipe again.",
        "enroll-completed" => "Fingerprint saved.",
        "enroll-duplicate" => "That finger is already enrolled — try a different finger.",
        "enroll-retry-scan" => "That swipe was not clear. Swipe again, slowly and flat.",
        "enroll-swipe-too-short" => "Swipe was too short. Start higher and swipe the whole finger.",
        "enroll-finger-not-centered" => "Finger was off centre. Centre it on the reader and swipe again.",
        "enroll-too-fast" => "Too fast. Swipe slowly, with light steady pressure.",
        "enroll-remove-and-retry" => "Lift your finger completely, then swipe again.",
        "enroll-data-full" => "No room for more fingerprints.",
        "enroll-failed" => "Enrollment failed. Please try again.",
        "enroll-disconnected" => "The reader disconnected. Reconnect it and try again.",
        "enroll-unknown-error" => "Something went wrong. Please try again.",
        _ => "Swipe again.",
    }
}

fn verify_message(status: &str) -> &'static str {
    match status {
        "verify-match" => "Matched — this finger can unlock.",
        "verify-no-match" => "No match. That finger is not enrolled, or the swipe was unclear.",
        "verify-retry-scan" => "That swipe was not clear. Try again.",
        "verify-swipe-too-short" => "Swipe was too short. Swipe the whole finger.",
        "verify-finger-not-centered" => "Finger was off centre. Centre it and try again.",
        "verify-too-fast" => "Too fast. Swipe slowly.",
        "verify-disconnected" => "The reader disconnected.",
        "verify-unknown-error" => "Something went wrong. Please try again.",
        _ => "Try again.",
    }
}

fn is_retry(status: &str) -> bool {
    !matches!(status, "enroll-stage-passed" | "enroll-completed" | "verify-match")
}

/// A fingerprint-like greyscale image for --demo (never a real print).
fn synthetic_preview(width: usize, height: usize) -> (Vec<u8>, usize, usize) {
    let (cx, cy) = (width as f64 / 2.0, height as f64 * 0.42);
    let mut out = vec![0u8; width * height];
    for y in 0..height {
        for x in 0..width {
            let (dx, dy) = (x as f64 - cx, y as f64 - cy);
            let d = ((dx * 1.25).powi(2) + dy.powi(2)).sqrt();
            let ridge = (d * 0.55 + 2.2 * (dy.atan2(dx) * 2.0).sin()).sin();
            let edge = (1.0 - (dx.abs() / (width as f64 * 0.46)).powi(3)).max(0.0);
            out[y * width + x] = (235.0 - edge * (110.0 + 90.0 * ridge)) as u8;
        }
    }
    (out, width, height)
}

fn self_test() -> i32 {
    assert_eq!(MAX_FINGERS, 10);
    let unique: HashSet<_> = FINGERS.iter().map(|(n, _)| *n).collect();
    assert_eq!(unique.len(), 10);
    assert_eq!(finger_label("right-index-finger"), "Right index");
    assert!(stage_tip(0, 9).starts_with("Place"));
    assert!(stage_tip(8, 9).starts_with("One more"));
    assert!(enroll_message("enroll-duplicate").contains("already enrolled"));
    assert!(enroll_message("enroll-finger-not-centered").contains("off centre"));
    assert!(verify_message("verify-match").contains("Matched"));
    assert!(is_retry("enroll-too-fast") && !is_retry("enroll-completed"));
    let (img, w, h) = synthetic_preview(40, 50);
    assert_eq!(img.len(), w * h);
    println!("vfs495-setup self-test: ok (10 fingers, guidance, messages, demo image)");
    0
}

// ---------------------------------------------------------------------------
// Preview capture helper (--preview-capture): one swipe via libfprint, FFI.
// Stdout protocol: READY line, "width height minutiae" line, raw greyscale.
// ---------------------------------------------------------------------------

#[allow(non_camel_case_types)]
mod ffi {
    use std::ffi::{c_char, c_int, c_uint, c_void};

    pub enum FpContext {}
    pub enum FpDevice {}
    pub enum FpImage {}
    pub enum GCancellable {}

    #[repr(C)]
    pub struct GError {
        pub domain: u32,
        pub code: c_int,
        pub message: *mut c_char,
    }

    #[repr(C)]
    pub struct GPtrArray {
        pub pdata: *mut *mut c_void,
        pub len: c_uint,
    }

    #[link(name = "fprint-2")]
    extern "C" {
        pub fn fp_context_new() -> *mut FpContext;
        pub fn fp_context_enumerate(context: *mut FpContext);
        pub fn fp_context_get_devices(context: *mut FpContext) -> *mut GPtrArray;
        pub fn fp_device_get_driver(device: *mut FpDevice) -> *const c_char;
        pub fn fp_device_open_sync(
            device: *mut FpDevice,
            cancellable: *mut GCancellable,
            error: *mut *mut GError,
        ) -> i32;
        pub fn fp_device_capture_sync(
            device: *mut FpDevice,
            wait_for_finger: i32,
            cancellable: *mut GCancellable,
            error: *mut *mut GError,
        ) -> *mut FpImage;
        pub fn fp_device_close_sync(
            device: *mut FpDevice,
            cancellable: *mut GCancellable,
            error: *mut *mut GError,
        ) -> i32;
        pub fn fp_image_get_width(image: *mut FpImage) -> c_uint;
        pub fn fp_image_get_height(image: *mut FpImage) -> c_uint;
        pub fn fp_image_get_data(image: *mut FpImage, len: *mut usize) -> *const u8;
        pub fn fp_image_get_minutiae(image: *mut FpImage) -> *mut GPtrArray;
    }

    #[link(name = "gobject-2.0")]
    extern "C" {
        pub fn g_object_unref(object: *mut c_void);
    }

    #[link(name = "glib-2.0")]
    extern "C" {
        pub fn g_error_free(error: *mut GError);
        pub fn g_main_context_iteration(context: *mut c_void, may_block: i32) -> i32;
    }
}

fn preview_capture() -> i32 {
    use std::ffi::CStr;
    use std::ptr;

    unsafe {
        let ctx = ffi::fp_context_new();
        if ctx.is_null() {
            eprintln!("could not create libfprint context");
            return 1;
        }
        // The context owns the USB context the device uses; it must outlive the
        // open/capture/close, and libfprint allows one Context per process —
        // which is why capture runs in this subprocess at all.
        ffi::fp_context_enumerate(ctx);
        // Let USB enumeration settle: opening immediately can race the device
        // address assignment (libusb sees /dev/bus/usb/001/000, no such device).
        for _ in 0..50 {
            ffi::g_main_context_iteration(ptr::null_mut(), 0);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let devices = ffi::fp_context_get_devices(ctx);
        let mut chosen: *mut ffi::FpDevice = ptr::null_mut();
        let mut first: *mut ffi::FpDevice = ptr::null_mut();
        if !devices.is_null() {
            for i in 0..(*devices).len as isize {
                let dev = *(*devices).pdata.offset(i) as *mut ffi::FpDevice;
                if first.is_null() {
                    first = dev;
                }
                let driver = ffi::fp_device_get_driver(dev);
                if !driver.is_null() && CStr::from_ptr(driver).to_bytes() == b"vfs495" {
                    chosen = dev;
                    break;
                }
            }
        }
        let dev = if chosen.is_null() { first } else { chosen };
        if dev.is_null() {
            eprintln!("no reader");
            ffi::g_object_unref(ctx as *mut std::ffi::c_void);
            return 1;
        }

        let mut error: *mut ffi::GError = ptr::null_mut();
        let mut opened = false;
        for attempt in 0..6 {
            if ffi::fp_device_open_sync(dev, ptr::null_mut(), &mut error) != 0 {
                opened = true;
                break;
            }
            if attempt < 5 {
                if !error.is_null() {
                    ffi::g_error_free(error);
                    error = ptr::null_mut();
                }
                for _ in 0..30 {
                    ffi::g_main_context_iteration(ptr::null_mut(), 0);
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
        if !opened {
            report_gerror(error, "could not open reader");
            return 1;
        }

        let mut result = 1;
        println!("READY");
        let _ = std::io::stdout().flush();
        let img = ffi::fp_device_capture_sync(dev, 1, ptr::null_mut(), &mut error);
        if img.is_null() {
            report_gerror(error, "capture failed");
        } else {
            let (w, h) = (ffi::fp_image_get_width(img), ffi::fp_image_get_height(img));
            let minutiae_ptr = ffi::fp_image_get_minutiae(img);
            let minutiae = if minutiae_ptr.is_null() { 0 } else { (*minutiae_ptr).len };
            let mut len: usize = 0;
            let data = ffi::fp_image_get_data(img, &mut len);
            let expected = (w as usize) * (h as usize);
            if !data.is_null() && len >= expected {
                let stdout = std::io::stdout();
                let mut out = stdout.lock();
                let _ = writeln!(out, "{w} {h} {minutiae}");
                let _ = out.write_all(std::slice::from_raw_parts(data, expected));
                let _ = out.flush();
                result = 0;
            } else {
                eprintln!("capture returned no image data");
            }
            ffi::g_object_unref(img as *mut std::ffi::c_void);
        }

        let mut close_error: *mut ffi::GError = ptr::null_mut();
        ffi::fp_device_close_sync(dev, ptr::null_mut(), &mut close_error);
        if !close_error.is_null() {
            ffi::g_error_free(close_error);
        }
        // Deliberately leak the context and exit via process::exit in main:
        // disposing context/device in the wrong order segfaults in
        // libusb_unref_device after a successful capture (seen in Python).
        let _ = ctx;
        result
    }
}

unsafe fn report_gerror(error: *mut ffi::GError, what: &str) {
    if error.is_null() {
        eprintln!("{what}");
    } else {
        let msg = if (*error).message.is_null() {
            what.to_string()
        } else {
            std::ffi::CStr::from_ptr((*error).message).to_string_lossy().into_owned()
        };
        eprintln!("{msg}");
        ffi::g_error_free(error);
    }
}

// ---------------------------------------------------------------------------
// GUI (GTK 4)
// ---------------------------------------------------------------------------

const FPRINT: &str = "net.reactivated.Fprint";
const ACCENT: (f64, f64, f64) = (0.13, 0.55, 0.95);
const GREEN: (f64, f64, f64) = (0.16, 0.72, 0.38);
const RED: (f64, f64, f64) = (0.88, 0.28, 0.25);
const GREY: (f64, f64, f64) = (0.55, 0.57, 0.60);

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Idle,
    Waiting,
    Success,
    Retry,
}

/// Phone-style animated fingerprint state: ridges fill in as swipes pass, a scan
/// line sweeps while waiting, success draws a check, a retry shakes.
struct ViewState {
    mode: Mode,
    fill: f64,
    fill_target: f64,
    phase: f64,
    shake: f64,
}

impl ViewState {
    fn new() -> Self {
        ViewState { mode: Mode::Idle, fill: 0.0, fill_target: 0.0, phase: 0.0, shake: 0.0 }
    }
    fn set_progress(&mut self, done: usize, total: usize) {
        self.fill_target = if total > 0 { done as f64 / total as f64 } else { 0.0 };
    }
    fn reset(&mut self) {
        self.mode = Mode::Idle;
        self.fill = 0.0;
        self.fill_target = 0.0;
    }
}

fn ridges(cr: &gtk::cairo::Context, w: f64, h: f64, colour: (f64, f64, f64), alpha: f64,
          clip_top: Option<f64>) {
    use std::f64::consts::PI;
    let (cx, cy) = (w / 2.0, h * 0.46);
    let _ = cr.save();
    if let Some(top) = clip_top {
        cr.rectangle(0.0, top, w, h - top);
        cr.clip();
    }
    cr.set_source_rgba(colour.0, colour.1, colour.2, alpha);
    cr.set_line_width(3.2);
    cr.set_line_cap(gtk::cairo::LineCap::Round);
    for i in 1..15 {
        let (rx, ry) = (i as f64 * 7.6, i as f64 * 10.2);
        let gap = 0.55 + 0.35 * (i as f64 * 2.3).sin();
        let start = -PI / 2.0 + gap;
        let _ = cr.save();
        cr.translate(cx, cy);
        cr.scale(1.0, ry / rx);
        cr.arc(0.0, 0.0, rx, start, start + 2.0 * PI - 2.0 * gap);
        let _ = cr.restore();
        let _ = cr.stroke();
    }
    let _ = cr.restore();
}

fn draw_view(state: &ViewState, cr: &gtk::cairo::Context, w: i32, h: i32) {
    use std::f64::consts::PI;
    let (w, h) = (w as f64, h as f64);
    let shake_x = if state.shake > 0.0 {
        (state.phase * 55.0).sin() * 7.0 * state.shake
    } else {
        0.0
    };
    cr.translate(shake_x, 0.0);
    let pulse = if matches!(state.mode, Mode::Idle | Mode::Waiting) {
        0.75 + 0.25 * (state.phase * 2.4).sin()
    } else {
        1.0
    };
    // fingertip outline
    cr.set_source_rgba(GREY.0, GREY.1, GREY.2, 0.35 * pulse);
    cr.set_line_width(2.0);
    let _ = cr.save();
    cr.translate(w / 2.0, h * 0.46);
    cr.scale(1.0, 1.34);
    cr.arc(0.0, 0.0, w * 0.40, 0.0, 2.0 * PI);
    let _ = cr.restore();
    let _ = cr.stroke();
    ridges(cr, w, h, GREY, 0.38, None);
    if state.fill > 0.0 {
        let colour = if state.mode == Mode::Success { GREEN } else { ACCENT };
        ridges(cr, w, h, colour, 0.95, Some(h * (1.0 - state.fill)));
    }
    if state.mode == Mode::Waiting {
        let y = (state.phase * 0.45).rem_euclid(1.0) * h;
        let grad = gtk::cairo::LinearGradient::new(0.0, y - 46.0, 0.0, y + 6.0);
        grad.add_color_stop_rgba(0.0, ACCENT.0, ACCENT.1, ACCENT.2, 0.0);
        grad.add_color_stop_rgba(1.0, ACCENT.0, ACCENT.1, ACCENT.2, 0.30);
        let _ = cr.set_source(&grad);
        cr.rectangle(w * 0.08, y - 46.0, w * 0.84, 52.0);
        let _ = cr.fill();
        cr.set_source_rgba(ACCENT.0, ACCENT.1, ACCENT.2, 0.9);
        cr.set_line_width(2.5);
        cr.move_to(w * 0.08, y);
        cr.line_to(w * 0.92, y);
        let _ = cr.stroke();
    }
    if state.mode == Mode::Success {
        cr.set_source_rgba(GREEN.0, GREEN.1, GREEN.2, 1.0);
        cr.set_line_width(9.0);
        cr.set_line_cap(gtk::cairo::LineCap::Round);
        cr.set_line_join(gtk::cairo::LineJoin::Round);
        let (cx, cy) = (w / 2.0, h * 0.46);
        cr.move_to(cx - 42.0, cy + 2.0);
        cr.line_to(cx - 13.0, cy + 32.0);
        cr.line_to(cx + 46.0, cy - 36.0);
        let _ = cr.stroke();
    }
    if state.mode == Mode::Retry {
        cr.set_source_rgba(RED.0, RED.1, RED.2, 0.85);
        cr.set_line_width(4.0);
        cr.arc(w / 2.0, h * 0.46, w * 0.43, 0.0, 2.0 * PI);
        let _ = cr.stroke();
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Busy {
    Enroll,
    Verify,
    Preview,
    Delete,
}

struct Card {
    card: GtkBox,
    chip: Label,
    enroll: Button,
    delete: Button,
}

struct App {
    window: ApplicationWindow,
    demo: bool,
    username: String,
    device: Option<gio::DBusProxy>,
    enrolled: HashSet<String>,
    total_stages: usize,
    busy: Option<Busy>,
    current_finger: Option<String>,
    stage: usize,
    queue: Vec<String>,
    claimed: bool,
    // A Claim D-Bus call is in flight: claimed is still false, but fprintd is
    // about to open the reader, so a preview must not open it directly yet.
    claim_pending: bool,
    claim_gen: u64,
    preview_proc: Option<gio::Subprocess>,
    view_state: Rc<RefCell<ViewState>>,
    // widgets
    status: Label,
    count_bar: ProgressBar,
    cards: Vec<(String, Card)>,
    enroll_all_btn: Button,
    view: DrawingArea,
    preview_picture: Picture,
    guidance: Label,
    detail: Label,
    dots: Label,
    preview_btn: Button,
    verify_btn: Button,
    cancel_btn: Button,
}

type Shared = Rc<RefCell<App>>;

thread_local! {
    static SIGNAL_APP: RefCell<Option<Shared>> = const { RefCell::new(None) };
}

impl App {
    fn set_status(&self, text: &str) {
        self.status.set_text(text);
    }

    fn guide(&self, main: &str, detail: &str) {
        self.guidance.set_text(main);
        self.detail.set_text(detail);
    }

    fn fail(&self, message: &str) {
        self.guide("Something went wrong", message);
        let mut v = self.view_state.borrow_mut();
        v.mode = Mode::Retry;
        v.shake = 1.0;
    }

    fn dots(&self) {
        if self.busy == Some(Busy::Enroll) {
            let filled = "●".repeat(self.stage);
            let empty = "○".repeat(self.total_stages.saturating_sub(self.stage));
            self.dots.set_text(&format!(
                "{filled}{empty}   swipe {} of {}",
                (self.stage + 1).min(self.total_stages),
                self.total_stages
            ));
        } else {
            self.dots.set_text("");
        }
    }

    fn refresh_fingers(&self) {
        for (name, widgets) in &self.cards {
            let done = self.enrolled.contains(name);
            widgets.chip.set_label(if done { "✓ Enrolled" } else { "Not set up" });
            widgets.enroll.set_label(if done { "Re-enroll" } else { "Enroll" });
            widgets.delete.set_sensitive(done && self.busy.is_none());
            widgets.enroll.set_sensitive(self.busy.is_none());
            if done {
                widgets.card.add_css_class("card-enrolled");
            } else {
                widgets.card.remove_css_class("card-enrolled");
            }
        }
        let count = self.enrolled.len();
        self.count_bar.set_fraction(count as f64 / MAX_FINGERS as f64);
        self.count_bar.set_text(Some(&format!(
            "{count} of {MAX_FINGERS} fingers enrolled{}",
            if count == MAX_FINGERS { " — maximum setup complete" } else { "" }
        )));
        self.enroll_all_btn.set_sensitive(self.busy.is_none() && count < MAX_FINGERS);
        self.preview_btn.set_sensitive(self.busy.is_none());
        self.verify_btn.set_sensitive(self.busy.is_none() && count > 0);
    }

    fn set_busy(&mut self, busy: Option<Busy>) {
        self.busy = busy;
        self.cancel_btn.set_visible(busy.is_some());
        self.refresh_fingers();
        self.dots();
    }

    fn show_animation(&self) {
        self.preview_picture.set_visible(false);
        self.preview_picture.set_paintable(gdk::Paintable::NONE);
        self.view.set_visible(true);
    }
}

fn about(window: &ApplicationWindow) {
    let dialog = gtk::AboutDialog::builder()
        .transient_for(window)
        .modal(true)
        .program_name("Fingerprint Setup — VFS495")
        .version("0.9.0")
        .comments("Setup for the Validity VFS495 fingerprint reader: enroll all \
                   10 fingers with guided animation and swipe preview.")
        .authors(vec!["Muhammad Hamza Mushtaq (mhmdeve)".to_string()])
        .website("https://github.com/mhmdeve/vfs495-driver")
        .website_label("github.com/mhmdeve/vfs495-driver")
        .license_type(gtk::License::Lgpl21)
        .copyright("© Muhammad Hamza Mushtaq (mhmdeve)")
        .build();
    dialog.present();
}

fn build_window(app: &gtk::Application, demo: bool) -> Shared {
    let css = CssProvider::new();
    css.load_from_string(
        ".card { border: 1px solid alpha(currentColor, 0.18); border-radius: 12px; padding: 7px; }
         .card-enrolled { border-color: rgba(41,184,97,0.65); }
         .guidance { font-size: 17px; font-weight: 600; }
         .subtle { opacity: 0.72; }
         .chip { border-radius: 999px; padding: 2px 10px; font-size: 12px; }",
    );
    if let Some(display) = gdk::Display::default() {
        gtk::style_context_add_provider_for_display(
            &display,
            &css,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }

    let window = ApplicationWindow::builder()
        .application(app)
        .title("Fingerprint Setup — VFS495")
        .default_width(1020)
        .default_height(620)
        .build();

    let root = GtkBox::new(Orientation::Vertical, 10);
    root.set_margin_top(14);
    root.set_margin_bottom(14);
    root.set_margin_start(16);
    root.set_margin_end(16);
    window.set_child(Some(&root));

    let title = Label::builder().label("Fingerprint setup").xalign(0.0).build();
    title.add_css_class("title-1");
    root.append(&title);
    let status = Label::builder()
        .label("Looking for the fingerprint reader…")
        .xalign(0.0)
        .wrap(true)
        .build();
    status.add_css_class("subtle");
    root.append(&status);
    let count_bar = ProgressBar::builder().show_text(true).build();
    root.append(&count_bar);

    let panes = GtkBox::new(Orientation::Horizontal, 16);
    panes.set_vexpand(true);
    root.append(&panes);

    // left: the ten fingers
    let left = GtkBox::new(Orientation::Vertical, 8);
    left.set_size_request(430, -1);
    panes.append(&left);
    let hands = GtkBox::new(Orientation::Horizontal, 10);
    hands.set_vexpand(true);
    left.append(&hands);

    let mut cards: Vec<(String, Card)> = Vec::new();
    let mut enroll_buttons: Vec<(String, Button)> = Vec::new();
    let mut delete_buttons: Vec<(String, Button)> = Vec::new();
    for (hand, fingers) in [("Left hand", &FINGERS[..5]), ("Right hand", &FINGERS[5..])] {
        let column = GtkBox::new(Orientation::Vertical, 8);
        column.set_hexpand(true);
        let heading = Label::builder().label(hand).xalign(0.0).build();
        heading.add_css_class("heading");
        column.append(&heading);
        for (name, label) in fingers {
            let card = GtkBox::new(Orientation::Vertical, 4);
            card.add_css_class("card");
            let row = GtkBox::new(Orientation::Horizontal, 6);
            let card_title = Label::builder().label(*label).xalign(0.0).build();
            card_title.set_hexpand(true);
            row.append(&card_title);
            let chip = Label::new(Some("Not set up"));
            chip.add_css_class("chip");
            row.append(&chip);
            card.append(&row);
            let actions = GtkBox::new(Orientation::Horizontal, 6);
            let enroll = Button::with_label("Enroll");
            enroll.set_hexpand(true);
            actions.append(&enroll);
            let delete = Button::with_label("Delete");
            actions.append(&delete);
            card.append(&actions);
            column.append(&card);
            enroll_buttons.push((name.to_string(), enroll.clone()));
            delete_buttons.push((name.to_string(), delete.clone()));
            cards.push((name.to_string(), Card { card, chip, enroll, delete }));
        }
        hands.append(&column);
    }
    let enroll_all_btn = Button::with_label("Enroll all remaining fingers (maximum setup)");
    enroll_all_btn.add_css_class("suggested-action");
    left.append(&enroll_all_btn);

    // right: animated stage + guidance + preview
    let right = GtkBox::new(Orientation::Vertical, 8);
    right.set_hexpand(true);
    panes.append(&right);

    let view_state = Rc::new(RefCell::new(ViewState::new()));
    let view = DrawingArea::new();
    view.set_size_request(210, 250);
    view.set_halign(Align::Center);
    {
        let state = view_state.clone();
        view.set_draw_func(move |_, cr, w, h| draw_view(&state.borrow(), cr, w, h));
    }
    right.append(&view);
    {
        let state = view_state.clone();
        let view_tick = view.clone();
        glib::timeout_add_local(Duration::from_millis(16), move || {
            {
                let mut s = state.borrow_mut();
                s.phase += 0.016;
                if (s.fill_target - s.fill).abs() > 0.001 {
                    s.fill += (s.fill_target - s.fill) * 0.12;
                }
                if s.shake > 0.0 {
                    s.shake = (s.shake - 0.05).max(0.0);
                }
            }
            view_tick.queue_draw();
            glib::ControlFlow::Continue
        });
    }

    let preview_picture = Picture::new();
    preview_picture.set_size_request(180, 250);
    preview_picture.set_halign(Align::Center);
    preview_picture.set_visible(false);
    right.append(&preview_picture);

    let guidance = Label::builder()
        .label("Choose a finger to enroll. You can set up all 10 fingers.")
        .wrap(true)
        .justify(Justification::Center)
        .build();
    guidance.add_css_class("guidance");
    right.append(&guidance);
    let detail = Label::builder().label("").wrap(true).justify(Justification::Center).build();
    detail.add_css_class("subtle");
    right.append(&detail);
    let dots = Label::new(Some(""));
    dots.set_halign(Align::Center);
    right.append(&dots);

    let buttons = GtkBox::new(Orientation::Horizontal, 8);
    buttons.set_halign(Align::Center);
    let preview_btn = Button::with_label("Preview a swipe (see my fingerprint)");
    buttons.append(&preview_btn);
    let verify_btn = Button::with_label("Test unlock (any finger)");
    buttons.append(&verify_btn);
    let cancel_btn = Button::with_label("Cancel");
    cancel_btn.set_visible(false);
    buttons.append(&cancel_btn);
    right.append(&buttons);

    // PAM settings: swipe timeout + tries, written to the pam-config and
    // applied with pam-auth-update (pkexec asks for the admin password).
    let (cur_timeout, cur_tries) = read_pam_settings();
    let settings = GtkBox::new(Orientation::Horizontal, 8);
    settings.set_halign(Align::Center);
    settings.append(&Label::new(Some("Swipe timeout (s):")));
    let timeout_spin = SpinButton::with_range(5.0, 120.0, 5.0);
    timeout_spin.set_value(cur_timeout as f64);
    settings.append(&timeout_spin);
    settings.append(&Label::new(Some("Tries:")));
    let tries_spin = SpinButton::with_range(1.0, 5.0, 1.0);
    tries_spin.set_value(cur_tries as f64);
    settings.append(&tries_spin);
    let apply_btn = Button::with_label("Apply");
    settings.append(&apply_btn);
    right.append(&settings);

    let note = Label::builder()
        .label("Enrollment is stored by fprintd for login, lock screen and sudo. \
                The preview image is shown only here and is never saved.")
        .wrap(true)
        .justify(Justification::Center)
        .build();
    note.add_css_class("subtle");
    right.append(&note);
    let credit = Button::with_label("Developed by Muhammad Hamza Mushtaq (mhmdeve)");
    credit.add_css_class("flat");
    credit.add_css_class("subtle");
    right.append(&credit);

    let shared: Shared = Rc::new(RefCell::new(App {
        window: window.clone(),
        demo,
        username: glib::user_name().to_string_lossy().into_owned(),
        device: None,
        enrolled: HashSet::new(),
        total_stages: 9, // 8 driver swipes + fprintd duplicate check
        busy: None,
        current_finger: None,
        stage: 0,
        queue: Vec::new(),
        claimed: false,
        claim_pending: false,
        claim_gen: 0,
        preview_proc: None,
        view_state,
        status,
        count_bar,
        cards,
        enroll_all_btn: enroll_all_btn.clone(),
        view,
        preview_picture,
        guidance,
        detail,
        dots,
        preview_btn: preview_btn.clone(),
        verify_btn: verify_btn.clone(),
        cancel_btn: cancel_btn.clone(),
    }));

    // wire buttons
    for (name, button) in enroll_buttons {
        let s = shared.clone();
        button.connect_clicked(move |_| start_enroll(&s, vec![name.clone()]));
    }
    for (name, button) in delete_buttons {
        let s = shared.clone();
        let b = button.clone();
        button.connect_clicked(move |_| delete_finger(&s, &name, &b));
    }
    {
        let s = shared.clone();
        enroll_all_btn.connect_clicked(move |_| {
            let remaining: Vec<String> = {
                let app = s.borrow();
                FINGERS.iter().map(|(n, _)| n.to_string())
                    .filter(|n| !app.enrolled.contains(n)).collect()
            };
            if !remaining.is_empty() {
                start_enroll(&s, remaining);
            }
        });
    }
    {
        let s = shared.clone();
        preview_btn.connect_clicked(move |_| preview(&s));
    }
    {
        let s = shared.clone();
        verify_btn.connect_clicked(move |_| verify(&s));
    }
    {
        let s = shared.clone();
        cancel_btn.connect_clicked(move |_| cancel(&s));
    }
    {
        let w = window.clone();
        credit.connect_clicked(move |_| about(&w));
    }
    {
        let s = shared.clone();
        let timeout_spin = timeout_spin.clone();
        let tries_spin = tries_spin.clone();
        apply_btn.connect_clicked(move |_| {
            apply_pam_settings(&s, timeout_spin.value() as u32, tries_spin.value() as u32);
        });
    }
    {
        let s = shared.clone();
        window.connect_close_request(move |_| {
            on_close(&s);
            glib::Propagation::Proceed
        });
    }

    if demo {
        let mut app = shared.borrow_mut();
        app.enrolled.insert("right-index-finger".to_string());
        app.set_status("Demo reader (simulated) — no hardware is used.");
        app.refresh_fingers();
    } else {
        connect_fprintd(&shared);
    }
    shared
}

// -- fprintd over D-Bus -------------------------------------------------------

fn device_proxy(path: &str) -> Result<gio::DBusProxy, glib::Error> {
    gio::DBusProxy::for_bus_sync(
        gio::BusType::System,
        gio::DBusProxyFlags::NONE,
        None::<&gio::DBusInterfaceInfo>,
        FPRINT,
        path,
        &format!("{FPRINT}.Device"),
        None::<&gio::Cancellable>,
    )
}

fn prop_string(proxy: &gio::DBusProxy, name: &str) -> Option<String> {
    proxy.cached_property(name).and_then(|v| v.get::<String>())
}

fn connect_fprintd(shared: &Shared) {
    let manager = gio::DBusProxy::for_bus_sync(
        gio::BusType::System,
        gio::DBusProxyFlags::NONE,
        None::<&gio::DBusInterfaceInfo>,
        FPRINT,
        "/net/reactivated/Fprint/Manager",
        &format!("{FPRINT}.Manager"),
        None::<&gio::Cancellable>,
    );
    let paths: Vec<String> = match manager.and_then(|m| {
        m.call_sync("GetDevices", None, gio::DBusCallFlags::NONE, 5000, None::<&gio::Cancellable>)
    }) {
        Ok(v) => v.child_get::<Vec<String>>(0),
        Err(e) => {
            let app = shared.borrow();
            app.set_status(&format!("fprintd is not reachable: {}", e.message()));
            app.guide("Start fprintd, then reopen this window.", "");
            return;
        }
    };
    if paths.is_empty() {
        shared.borrow().set_status(
            "No fingerprint reader found. Check the reader is present (lsusb: 138a:003f).");
        return;
    }
    // Prefer the VFS495 if several readers exist.
    let mut chosen = paths[0].clone();
    for path in &paths {
        if let Ok(proxy) = device_proxy(path) {
            let name = prop_string(&proxy, "name").unwrap_or_default().to_lowercase();
            if name.contains("vfs495") || name.contains("validity") {
                chosen = path.clone();
                break;
            }
        }
    }
    let device = match device_proxy(&chosen) {
        Ok(d) => d,
        Err(e) => {
            shared.borrow().set_status(&format!("fprintd is not reachable: {}", e.message()));
            return;
        }
    };
    {
        // connect_g_signal requires Send; the app state is main-thread only,
        // so reach it through a thread-local slot (signals arrive on the
        // main context).
        SIGNAL_APP.with(|slot| *slot.borrow_mut() = Some(shared.clone()));
        device.connect_g_signal(move |_, _, signal, params| {
            SIGNAL_APP.with(|slot| {
                if let Some(s) = slot.borrow().as_ref() {
                    on_signal(s, signal, params);
                }
            });
        });
    }
    let name = prop_string(&device, "name").unwrap_or_else(|| "Fingerprint reader".into());
    {
        let mut app = shared.borrow_mut();
        if let Some(stages) = device.cached_property("num-enroll-stages")
            .and_then(|v| v.get::<i32>())
        {
            if stages > 0 {
                app.total_stages = stages as usize;
            }
        }
        app.device = Some(device);
        app.set_status(&format!(
            "{name} — {} swipes per finger (first swipe checks the finger is not already enrolled).",
            app.total_stages
        ));
    }
    // Take the reader from fprintd now and hold it for the whole setup session:
    // login/lock-screen prompts cannot steal it between preview and enrollment,
    // and every operation below starts from a known state. Released on close.
    claim(shared, 0, Box::new(|s, _ok| reload_enrolled(s)));
}

fn call_device(shared: &Shared, method: &'static str, params: Option<glib::Variant>,
               timeout_ms: i32, done: impl FnOnce(&Shared, Result<glib::Variant, glib::Error>) + 'static) {
    let device = shared.borrow().device.clone();
    let Some(device) = device else {
        done(shared, Err(glib::Error::new(gio::IOErrorEnum::NotFound, "no reader")));
        return;
    };
    let s = shared.clone();
    glib::spawn_future_local(async move {
        let result = device
            .call_future(method, params.as_ref(), gio::DBusCallFlags::ALLOW_INTERACTIVE_AUTHORIZATION, timeout_ms)
            .await;
        done(&s, result);
    });
}

fn swallow(shared: &Shared, method: &'static str) {
    call_device(shared, method, None, 5000, |_, _| {});
}

fn reload_enrolled(shared: &Shared) {
    if shared.borrow().demo {
        shared.borrow().refresh_fingers();
        return;
    }
    let username = shared.borrow().username.clone();
    call_device(shared, "ListEnrolledFingers", Some((username,).to_variant()), 30000,
        |s, result| {
            let mut app = s.borrow_mut();
            app.enrolled = match result {
                Ok(v) => v.child_get::<Vec<String>>(0).into_iter().collect(),
                Err(_) => HashSet::new(),
            };
            app.refresh_fingers();
        });
}

type ClaimDone = Box<dyn FnOnce(&Shared, bool)>;

fn claim(shared: &Shared, attempt: u32, then: ClaimDone) {
    {
        let app = shared.borrow();
        if app.demo || app.claimed {
            drop(app);
            then(shared, true);
            return;
        }
        if app.claim_pending {
            // Another Claim is already in flight (e.g. the re-claim after a
            // preview). Wait for it to settle instead of issuing a second
            // Claim, which fprintd would refuse as already open.
            drop(app);
            if attempt < 50 {
                let s = shared.clone();
                let mut then = Some(then);
                glib::timeout_add_local_once(Duration::from_millis(300), move || {
                    if let Some(then) = then.take() {
                        claim(&s, attempt + 1, then);
                    }
                });
            } else {
                then(shared, false);
            }
            return;
        }
        if app.preview_proc.is_some() {
            // A preview still holds the reader directly; fprintd cannot open it
            // until that closes. Wait for the close instead of failing the claim.
            app.guide("Reader is finishing the preview…", "One moment.");
            drop(app);
            if attempt < 20 {
                let s = shared.clone();
                let mut then = Some(then);
                glib::timeout_add_local_once(Duration::from_millis(400), move || {
                    if let Some(then) = then.take() {
                        claim(&s, attempt + 1, then);
                    }
                });
            } else {
                shared.borrow().fail("The preview did not release the reader. Close and reopen setup.");
                then(shared, false);
            }
            return;
        }
    }
    let username = shared.borrow().username.clone();
    shared.borrow_mut().claim_pending = true;
    let mut then = Some(then);
    call_device(shared, "Claim", Some((username,).to_variant()), 30000, move |s, result| {
        s.borrow_mut().claim_pending = false;
        let then = then.take().expect("claim callback once");
        match result {
            Ok(_) => {
                s.borrow_mut().claimed = true;
                then(s, true);
            }
            Err(e) if e.message().to_lowercase().contains("already open") && attempt < 8 => {
                // fprintd/PAM may still be finishing another operation.
                s.borrow().guide("Reader is busy…", "Waiting for it to free up.");
                let s2 = s.clone();
                glib::timeout_add_local_once(Duration::from_millis(700), move || {
                    claim(&s2, attempt + 1, then);
                });
            }
            Err(e) => {
                s.borrow().fail(&format!("Could not claim the reader: {}", e.message()));
                then(s, false);
            }
        }
    });
}

fn release(shared: &Shared, then: Option<Box<dyn FnOnce(&Shared)>>) {
    release_wait(shared, then, 0)
}

fn release_wait(shared: &Shared, then: Option<Box<dyn FnOnce(&Shared)>>, attempt: u32) {
    // A Claim still in flight means claimed is false but fprintd is about to
    // open the reader. Starting a preview now races that open: the helper
    // and fprintd fight over the USB device and the preview stalls on
    // "Opening the reader…". Wait for the claim to settle, then release it.
    if shared.borrow().claim_pending && attempt < 100 {
        let s = shared.clone();
        let mut then = then;
        glib::timeout_add_local_once(Duration::from_millis(300), move || {
            release_wait(&s, then.take(), attempt + 1);
        });
        return;
    }
    {
        let mut app = shared.borrow_mut();
        if app.demo || !app.claimed {
            drop(app);
            if let Some(then) = then {
                then(shared);
            }
            return;
        }
        app.claimed = false;
    }
    let mut then = then;
    call_device(shared, "Release", None, 5000, move |s, _| {
        if let Some(then) = then.take() {
            then(s);
        }
    });
}

// -- enrollment ----------------------------------------------------------------

fn start_enroll(shared: &Shared, fingers: Vec<String>) {
    {
        let mut app = shared.borrow_mut();
        if app.busy.is_some() || fingers.is_empty() {
            return;
        }
        app.queue = fingers;
    }
    next_in_queue(shared);
}

fn next_in_queue(shared: &Shared) {
    let (finger, label, remaining, total, demo) = {
        let mut app = shared.borrow_mut();
        if app.queue.is_empty() {
            app.set_busy(None);
            drop(app);
            reload_enrolled(shared); // claim held for the session
            return;
        }
        let finger = app.queue.remove(0);
        app.current_finger = Some(finger.clone());
        app.stage = 0;
        app.show_animation();
        {
            let mut v = app.view_state.borrow_mut();
            v.reset();
            v.mode = Mode::Waiting;
        }
        app.set_busy(Some(Busy::Enroll));
        let remaining = if app.queue.is_empty() {
            String::new()
        } else {
            format!(" ({} more after this)", app.queue.len())
        };
        (finger.clone(), finger_label(&finger).to_string(), remaining, app.total_stages, app.demo)
    };
    shared.borrow().guide(
        &format!("Enroll your {}{remaining}", label.to_lowercase()),
        stage_tip(0, total),
    );
    shared.borrow().dots();
    if demo {
        let s = shared.clone();
        glib::timeout_add_local_once(Duration::from_millis(1400), move || demo_stage(&s));
        return;
    }
    claim(shared, 0, Box::new(move |s, ok| {
        if !ok {
            let mut app = s.borrow_mut();
            app.queue.clear();
            app.set_busy(None);
            app.view_state.borrow_mut().reset();
            return;
        }
        call_device(s, "EnrollStart", Some((finger,).to_variant()), 30000,
            |s, result| started(s, result, "Enroll"));
    }));
}

fn started(shared: &Shared, result: Result<glib::Variant, glib::Error>, what: &str) {
    if let Err(e) = result {
        let hint = if e.message().to_lowercase().contains("already") {
            " Delete the finger first, then enroll it again."
        } else {
            ""
        };
        let mut app = shared.borrow_mut();
        app.fail(&format!("{what} could not start: {}.{hint}", e.message()));
        app.queue.clear();
        app.set_busy(None);
    }
}

fn demo_stage(shared: &Shared) {
    let (busy, stage, total) = {
        let app = shared.borrow();
        (app.busy, app.stage, app.total_stages)
    };
    if busy != Some(Busy::Enroll) {
        return;
    }
    enroll_status(shared, "enroll-stage-passed", false);
    let app = shared.borrow();
    if app.busy == Some(Busy::Enroll) && stage + 1 < total {
        drop(app);
        let s = shared.clone();
        glib::timeout_add_local_once(Duration::from_millis(1400), move || demo_stage(&s));
    }
}

fn enroll_status(shared: &Shared, status: &str, done: bool) {
    let (label, stage, total) = {
        let app = shared.borrow();
        let label = app.current_finger.as_deref()
            .map(|f| finger_label(f).to_string()).unwrap_or_else(|| "finger".into());
        (label, app.stage, app.total_stages)
    };
    if status == "enroll-stage-passed" && !done {
        let new_stage = (stage + 1).min(total);
        {
            let mut app = shared.borrow_mut();
            app.stage = new_stage;
            let mut v = app.view_state.borrow_mut();
            v.set_progress(new_stage, total);
            v.mode = Mode::Waiting;
        }
        shared.borrow().guide(
            &format!("{label}: good swipe ({new_stage}/{total})"),
            stage_tip(new_stage, total),
        );
        shared.borrow().dots();
        if new_stage >= total {
            enroll_status(shared, "enroll-completed", true);
        }
    } else if status == "enroll-completed" || (done && status == "enroll-stage-passed") {
        let next = {
            let mut app = shared.borrow_mut();
            if let Some(f) = app.current_finger.clone() {
                app.enrolled.insert(f);
            }
            let mut v = app.view_state.borrow_mut();
            v.fill_target = 1.0;
            v.mode = Mode::Success;
            app.queue.first().map(|f| finger_label(f).to_lowercase())
        };
        shared.borrow().guide(
            &format!("{label} enrolled ✓"),
            &format!("This finger can now unlock. {}",
                     next.map(|n| format!("Next: {n}.")).unwrap_or_default()),
        );
        finish_operation(shared);
        let s = shared.clone();
        glib::timeout_add_local_once(Duration::from_millis(1600), move || {
            s.borrow().view_state.borrow_mut().reset();
            next_in_queue(&s);
        });
    } else if is_retry(status) && !done {
        {
            let app = shared.borrow();
            let mut v = app.view_state.borrow_mut();
            v.mode = Mode::Retry;
            v.shake = 1.0;
            app.guide(enroll_message(status), stage_tip(stage, total));
        }
        let s = shared.clone();
        glib::timeout_add_local_once(Duration::from_millis(900), move || {
            let app = s.borrow();
            if app.busy == Some(Busy::Enroll) {
                app.view_state.borrow_mut().mode = Mode::Waiting;
            }
        });
    } else {
        let skipping = !shared.borrow().queue.is_empty();
        {
            let app = shared.borrow();
            app.guide(enroll_message(status), if skipping { "Skipping this finger." } else { "" });
            let mut v = app.view_state.borrow_mut();
            v.mode = Mode::Retry;
            v.shake = 1.0;
        }
        finish_operation(shared);
        let s = shared.clone();
        glib::timeout_add_local_once(Duration::from_millis(1600), move || {
            s.borrow().view_state.borrow_mut().reset();
            next_in_queue(&s);
        });
    }
}

fn finish_operation(shared: &Shared) {
    let (demo, busy) = {
        let app = shared.borrow();
        (app.demo, app.busy)
    };
    if !demo && busy == Some(Busy::Enroll) {
        swallow(shared, "EnrollStop");
    }
    let mut app = shared.borrow_mut();
    app.busy = None;
    app.cancel_btn.set_visible(false);
    app.refresh_fingers();
    app.dots();
}

// -- verify ----------------------------------------------------------------------

fn verify(shared: &Shared) {
    let demo = {
        let mut app = shared.borrow_mut();
        if app.busy.is_some() {
            return;
        }
        app.show_animation();
        {
            let mut v = app.view_state.borrow_mut();
            v.reset();
            v.mode = Mode::Waiting;
        }
        app.set_busy(Some(Busy::Verify));
        app.guide("Test unlock", "Swipe any enrolled finger.");
        app.demo
    };
    if demo {
        let s = shared.clone();
        glib::timeout_add_local_once(Duration::from_millis(1600), move || {
            verify_status(&s, "verify-match", true);
        });
        return;
    }
    claim(shared, 0, Box::new(|s, ok| {
        if !ok {
            let mut app = s.borrow_mut();
            app.set_busy(None);
            app.view_state.borrow_mut().reset();
            return;
        }
        call_device(s, "VerifyStart", Some(("any",).to_variant()), 30000,
            |s, result| started(s, result, "Verify"));
    }));
}

fn verify_status(shared: &Shared, status: &str, done: bool) {
    if status == "verify-match" {
        let app = shared.borrow();
        let mut v = app.view_state.borrow_mut();
        v.fill_target = 1.0;
        v.mode = Mode::Success;
        drop(v);
        app.guide(verify_message(status), "");
    } else if done || matches!(status, "verify-no-match" | "verify-disconnected" | "verify-unknown-error") {
        let app = shared.borrow();
        let mut v = app.view_state.borrow_mut();
        v.mode = Mode::Retry;
        v.shake = 1.0;
        drop(v);
        app.guide(verify_message(status), "");
    } else {
        {
            let app = shared.borrow();
            let mut v = app.view_state.borrow_mut();
            v.mode = Mode::Retry;
            v.shake = 1.0;
            drop(v);
            app.guide(verify_message(status), "Swipe again.");
        }
        let s = shared.clone();
        glib::timeout_add_local_once(Duration::from_millis(900), move || {
            let app = s.borrow();
            if app.busy == Some(Busy::Enroll) {
                app.view_state.borrow_mut().mode = Mode::Waiting;
            }
        });
        return;
    }
    if !shared.borrow().demo {
        swallow(shared, "VerifyStop");
    }
    shared.borrow_mut().set_busy(None);
    reload_enrolled(shared);
}

// -- delete ------------------------------------------------------------------------

fn delete_finger(shared: &Shared, name: &str, button: &Button) {
    if shared.borrow().busy.is_some() {
        return;
    }
    if button.label().as_deref() != Some("Confirm delete?") {
        button.set_label("Confirm delete?");
        let b = button.clone();
        glib::timeout_add_local_once(Duration::from_millis(3000), move || {
            b.set_label("Delete");
        });
        return;
    }
    button.set_label("Delete");
    let demo = {
        let mut app = shared.borrow_mut();
        app.set_busy(Some(Busy::Delete));
        app.guide(&format!("Deleting {}…", finger_label(name).to_lowercase()), "");
        app.demo
    };
    let name = name.to_string();
    let do_delete = |s: &Shared, name: &str| {
        let mut app = s.borrow_mut();
        app.enrolled.remove(name);
        app.set_busy(None);
        app.guide(&format!("{} deleted.", finger_label(name)), "Enroll it again any time.");
        drop(app);
        reload_enrolled(s);
    };
    if demo {
        let s = shared.clone();
        glib::timeout_add_local_once(Duration::from_millis(500), move || do_delete(&s, &name));
        return;
    }
    claim(shared, 0, Box::new(move |s, ok| {
        if !ok {
            s.borrow_mut().set_busy(None);
            return;
        }
        let name2 = name.clone();
        call_device(s, "DeleteEnrolledFinger", Some((name,).to_variant()), 30000,
            move |s, result| {
                if let Err(e) = result {
                    s.borrow().fail(&format!("Delete failed: {}", e.message()));
                }
                do_delete(s, &name2);
            });
    }));
}

// -- preview: the real image, through libfprint directly ---------------------------

fn preview(shared: &Shared) {
    let demo = {
        let mut app = shared.borrow_mut();
        if app.busy.is_some() {
            return;
        }
        app.claim_gen += 1;
        app.set_busy(Some(Busy::Preview));
        app.show_animation();
        {
            let mut v = app.view_state.borrow_mut();
            v.reset();
            v.mode = Mode::Waiting;
        }
        app.guide("Opening the reader…",
                  "Keep your finger off the sensor until it says Swipe now — \
                   swiping during opening can stall the capture.");
        app.demo
    };
    if demo {
        let s = shared.clone();
        glib::timeout_add_local_once(Duration::from_millis(1600), move || {
            let (img, w, h) = synthetic_preview(200, 320);
            show_preview_image(&s, &img, w, h,
                "Demo image (simulated ridges, not a real print).");
        });
        return;
    }
    // fprintd's claim holds the USB device open, so preview cannot open it
    // directly while claimed. Release, capture, then re-claim — the session
    // claim resumes by itself.
    release(shared, Some(Box::new(|s| {
        let s = s.clone();
        glib::timeout_add_local_once(Duration::from_millis(250), move || preview_start(&s));
    })));
}

fn preview_start(shared: &Shared) { preview_start_try(shared, 0) }

fn preview_start_try(shared: &Shared, attempt: u32) {
    // Capture in a subprocess: libfprint allows one Context per process and
    // re-opening its device hangs, and a stalled/crashed capture must never
    // take the setup window down. The helper prints READY, then a header
    // line "width height minutiae", then the raw greyscale bytes.
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| std::path::PathBuf::from("vfs495-setup-rs"));
    let proc = gio::Subprocess::newv(
        &[exe.as_os_str(), "--preview-capture".as_ref()],
        gio::SubprocessFlags::STDOUT_PIPE | gio::SubprocessFlags::STDERR_PIPE,
    );
    let proc = match proc {
        Ok(p) => p,
        Err(e) => {
            let mut app = shared.borrow_mut();
            app.fail(&format!("Could not start preview capture: {}", e.message()));
            app.set_busy(None);
            drop(app);
            claim(shared, 0, Box::new(|_, _| {}));
            return;
        }
    };
    shared.borrow_mut().preview_proc = Some(proc.clone());
    // watchdog: a stalled capture must recover by itself, never hang the app
    {
        let s = shared.clone();
        let p = proc.clone();
        glib::timeout_add_local_once(Duration::from_secs(60), move || {
            let app = s.borrow();
            let still = app.busy == Some(Busy::Preview)
                && app.preview_proc.as_ref().map(|x| x.identifier())
                    == Some(p.identifier());
            if still {
                app.guide("Preview timed out.",
                          "The capture stalled; preview again and keep your finger off until Swipe now.");
                drop(app);
                p.force_exit();
            }
        });
    }
    let Some(stdout) = proc.stdout_pipe() else {
        preview_failed(shared, &proc, "the reader did not open");
        return;
    };
    let stream = gio::DataInputStream::new(&stdout);
    let s = shared.clone();
    glib::spawn_future_local(async move {
        // READY line
        let ready = stream.read_line_future(glib::Priority::DEFAULT).await;
        let ready_ok = matches!(&ready, Ok(line) if line.trim_ascii() == b"READY");
        if !ready_ok {
            if attempt < 3 && s.borrow().busy == Some(Busy::Preview) {
                // USB re-enumeration after the previous capture can race the
                // open; a fresh helper process usually lands it.
                s.borrow_mut().preview_proc = None;
                let s2 = s.clone();
                glib::timeout_add_local_once(Duration::from_millis(700), move || {
                    if s2.borrow().busy == Some(Busy::Preview) {
                        preview_start_try(&s2, attempt + 1);
                    }
                });
                return;
            }
            preview_failed(&s, &proc, "the reader did not open");
            return;
        }
        s.borrow().guide("Preview a swipe", "Swipe now, slowly and flat.");
        // header line
        let header = stream.read_line_future(glib::Priority::DEFAULT).await;
        let parsed = header.ok().and_then(|line| {
            let text = String::from_utf8_lossy(&line).into_owned();
            let mut parts = text.split_whitespace();
            let w: usize = parts.next()?.parse().ok()?;
            let h: usize = parts.next()?.parse().ok()?;
            let m: usize = parts.next()?.parse().ok()?;
            Some((w, h, m))
        });
        let Some((width, height, minutiae)) = parsed else {
            preview_failed(&s, &proc, "that swipe was not clear");
            return;
        };
        let bytes = stream
            .read_bytes_future(width * height, glib::Priority::DEFAULT)
            .await;
        match bytes {
            Ok(b) if b.len() == width * height => {
                let caption = format!(
                    "Your swipe as the sensor saw it ({width}×{height}{}). \
                     Clear, centred ridges enroll and unlock best.",
                    if minutiae > 0 {
                        format!(", {minutiae} ridge points found")
                    } else {
                        String::new()
                    }
                );
                show_preview_image(&s, &b, width, height, &caption);
                preview_done(&s, &proc);
            }
            _ => preview_failed(&s, &proc, "that swipe was not clear"),
        }
    });
}

fn preview_failed(shared: &Shared, proc: &gio::Subprocess, what: &str) {
    {
        let app = shared.borrow();
        if app.busy == Some(Busy::Preview) {
            let mut capitalised = what.to_string();
            if let Some(first) = capitalised.get_mut(0..1) {
                first.make_ascii_uppercase();
            }
            app.guide("Preview did not finish.",
                      &format!("{capitalised} — preview again, keeping your finger off until Swipe now."));
            let mut v = app.view_state.borrow_mut();
            v.mode = Mode::Retry;
            v.shake = 1.0;
        }
    }
    preview_done(shared, proc);
}

fn preview_done(shared: &Shared, proc: &gio::Subprocess) {
    {
        let mut app = shared.borrow_mut();
        if app.preview_proc.as_ref().map(|p| p.identifier()) == Some(proc.identifier()) {
            app.preview_proc = None;
        }
        if app.busy == Some(Busy::Preview) {
            app.set_busy(None);
        }
    }
    let p = proc.clone();
    glib::spawn_future_local(async move {
        let _ = p.wait_future().await;
    });
    let gen = shared.borrow().claim_gen;
    let s = shared.clone();
    glib::timeout_add_local_once(Duration::from_millis(1200), move || {
        if s.borrow().claim_gen == gen && s.borrow().busy.is_none() {
            claim(&s, 0, Box::new(|_, _| {}));
        }
    });
}

fn show_preview_image(shared: &Shared, gray: &[u8], width: usize, height: usize, caption: &str) {
    let mut rgb = vec![0u8; width * height * 3];
    for (i, &g) in gray.iter().enumerate() {
        rgb[i * 3] = g;
        rgb[i * 3 + 1] = g;
        rgb[i * 3 + 2] = g;
    }
    let pixbuf = gdk_pixbuf::Pixbuf::from_bytes(
        &glib::Bytes::from_owned(rgb),
        gdk_pixbuf::Colorspace::Rgb,
        false,
        8,
        width as i32,
        height as i32,
        (width * 3) as i32,
    );
    {
        let app = shared.borrow();
        app.view.set_visible(false);
        app.preview_picture.set_visible(true);
        app.guide("Your fingerprint", caption);
    }
    // Reveal top to bottom, like a phone showing the captured print.
    let picture = shared.borrow().preview_picture.clone();
    let steps = 24usize;
    fn reveal(picture: &Picture, pixbuf: &gdk_pixbuf::Pixbuf, width: usize, height: usize,
              steps: usize, step: usize) {
        let shown = (height * (step + 1) / steps).max(1);
        let sub = pixbuf.new_subpixbuf(0, 0, width as i32, shown as i32);
        picture.set_paintable(Some(&gdk::Texture::for_pixbuf(&sub)));
        if step + 1 < steps {
            let picture = picture.clone();
            let pixbuf = pixbuf.clone();
            glib::timeout_add_local_once(Duration::from_millis(28), move || {
                reveal(&picture, &pixbuf, width, height, steps, step + 1);
            });
        }
    }
    reveal(&picture, &pixbuf, width, height, steps, 0);
    shared.borrow_mut().set_busy(None);
}

// -- PAM settings --------------------------------------------------------------------

fn read_pam_settings() -> (u32, u32) {
    let mut timeout = 15;
    let mut tries = 2;
    if let Ok(text) = std::fs::read_to_string("/etc/pam.d/common-auth") {
        for line in text.lines() {
            if line.contains("pam_fprintd.so") {
                for part in line.split_whitespace() {
                    if let Some(v) = part.strip_prefix("timeout=") {
                        timeout = v.parse().unwrap_or(timeout);
                    }
                    if let Some(v) = part.strip_prefix("max-tries=") {
                        tries = v.parse().unwrap_or(tries);
                    }
                }
            }
        }
    }
    (timeout, tries)
}

fn apply_pam_settings(shared: &Shared, timeout: u32, tries: u32) {
    if shared.borrow().demo {
        shared.borrow().guide("Demo mode.", "PAM settings are not changed in demo mode.");
        return;
    }
    let timeout = timeout.clamp(5, 120);
    let tries = tries.clamp(1, 5);
    // Fixed command with validated integers only; pkexec prompts for admin.
    let script = format!(
        "sed -i 's/max-tries=[0-9]*/max-tries={tries}/; s/timeout=[0-9]*/timeout={timeout}/' \
         /usr/share/pam-configs/vfs495-driver && \
         pam-auth-update --package --enable vfs495-driver && \
         sed -i 's/max-tries=[0-9]*/max-tries={tries}/; s/timeout=[0-9]*/timeout={timeout}/' /etc/pam.d/sudo /etc/pam.d/kde-fingerprint /etc/pam.d/sddm"
    );
    let proc = gio::Subprocess::newv(
        &["pkexec".as_ref(), "sh".as_ref(), "-c".as_ref(), script.as_str().as_ref()],
        gio::SubprocessFlags::NONE,
    );
    match proc {
        Ok(proc) => {
            shared.borrow().guide("Applying PAM settings…",
                "Enter the admin password if asked.");
            let s = shared.clone();
            glib::spawn_future_local(async move {
                let ok = proc.wait_future().await.map(|_| proc.is_successful()).unwrap_or(false);
                if ok {
                    s.borrow().guide("PAM settings applied.",
                        &format!("Swipe timeout {timeout}s, {tries} tries. Applies to login, lock screen and sudo."));
                } else {
                    s.borrow().fail("Could not apply PAM settings (admin password cancelled or failed).");
                }
            });
        }
        Err(e) => shared.borrow().fail(&format!("Could not start pkexec: {}", e.message())),
    }
}

// -- signals / cancel / misc ---------------------------------------------------------

fn on_signal(shared: &Shared, signal: &str, params: &glib::Variant) {
    let busy = shared.borrow().busy;
    match signal {
        "EnrollStatus" if busy == Some(Busy::Enroll) => {
            let status = params.child_get::<String>(0);
            let done = params.child_get::<bool>(1);
            enroll_status(shared, &status, done);
        }
        "VerifyStatus" if busy == Some(Busy::Verify) => {
            let status = params.child_get::<String>(0);
            let done = params.child_get::<bool>(1);
            verify_status(shared, &status, done);
        }
        "VerifyFingerSelected" => {
            let finger = params.child_get::<String>(0);
            let label = finger_label(&finger).to_lowercase();
            shared.borrow().detail.set_text(&format!("Reader is checking your {label}."));
        }
        _ => {}
    }
}

fn cancel(shared: &Shared) {
    let (demo, busy, proc) = {
        let mut app = shared.borrow_mut();
        app.queue.clear();
        (app.demo, app.busy, app.preview_proc.clone())
    };
    if busy == Some(Busy::Preview) {
        if let Some(proc) = proc {
            proc.force_exit(); // helper dies, claim resumes in its callback
        }
    }
    if demo {
        let mut app = shared.borrow_mut();
        app.set_busy(None);
        app.view_state.borrow_mut().reset();
        app.guide("Cancelled.", "Choose a finger to enroll.");
        return;
    }
    match busy {
        Some(Busy::Enroll) => swallow(shared, "EnrollStop"),
        Some(Busy::Verify) => swallow(shared, "VerifyStop"),
        _ => {}
    }
    {
        let mut app = shared.borrow_mut();
        app.set_busy(None);
        app.view_state.borrow_mut().reset();
        app.guide("Cancelled.", "Choose a finger to enroll.");
    }
    reload_enrolled(shared);
}

fn on_close(shared: &Shared) {
    let (busy, demo) = {
        let app = shared.borrow();
        // the preview image is never kept
        app.preview_picture.set_paintable(gdk::Paintable::NONE);
        (app.busy, app.demo)
    };
    if busy.is_some() && !demo {
        cancel(shared);
    }
    release(shared, None); // give the reader back to fprintd
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--preview-capture") {
        std::process::exit(preview_capture());
    }
    if args.iter().any(|a| a == "--self-test") {
        return std::process::ExitCode::from(self_test() as u8);
    }
    let demo = args.iter().any(|a| a == "--demo");
    let app = Application::builder()
        .application_id("com.loopguy.vfs495.setup")
        .build();
    app.connect_activate(move |app| {
        let shared = build_window(app, demo);
        shared.borrow().window.present();
    });
    let _ = app.run_with_args::<&str>(&[]);
    std::process::ExitCode::SUCCESS
}
