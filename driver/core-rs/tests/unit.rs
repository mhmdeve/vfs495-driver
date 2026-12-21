//! Tests that need no recorded data: the stitcher on simulated swipes
//! (sim.rs), the swipe stream decoder, the command file parser, the
//! session crypto against a locally generated RSA key, signed patches
//! and the beta diagnostics. Rust port of tests/vfs495-unit.c -- the
//! same 23 cases; run by `cargo test` and `meson test`. The tests on
//! recorded data are the vfs495-test binary.

#[path = "common/sim.rs"]
mod sim;

use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::sync::Mutex;

use sim::*;
use vfs495_core::assemble::*;
use vfs495_core::commands::*;
use vfs495_core::diag::*;
use vfs495_core::image::*;
use vfs495_core::protocol::*;
use vfs495_core::{
    GByteArray, GBytes, GError, FALSE, TRUE, VFS495_FLAG_FLASH_SIGNATURE, VFS495_KEY_FIELD_LEN,
    VFS495_LINE_WIDTH, VFS495_MAIN_WIDTH, VFS495_NO_KEY, VFS495_OFF_MAX_TAIL, VFS495_OFF_MIN_TAIL,
    VFS495_OFF_SMOOTH, VFS495_RSA_LEN,
};

/// Tests that touch process-global state (the diagnostics environment
/// variable, deterministic random mode) must not run at the same time.
static GLOBAL_LOCK: Mutex<()> = Mutex::new(());

fn global_guard() -> std::sync::MutexGuard<'static, ()> {
    GLOBAL_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ---- FFI helpers -----------------------------------------------------------

extern "C" {
    fn g_free(mem: *mut c_void);
    fn g_error_free(error: *mut GError);
    fn g_bytes_new(data: *const c_void, size: usize) -> *mut GBytes;
    fn g_bytes_unref(bytes: *mut GBytes);
    fn g_bytes_get_size(bytes: *mut GBytes) -> usize;
    fn g_byte_array_new() -> *mut GByteArray;
    fn g_byte_array_append(array: *mut GByteArray, data: *const u8, len: c_uint)
        -> *mut GByteArray;
    fn g_byte_array_unref(array: *mut GByteArray) -> c_int;
    fn g_get_real_time() -> i64;

    // OpenSSL, for the RSA key the handshake test makes
    fn EVP_PKEY_Q_keygen(
        libctx: *mut c_void,
        propq: *const c_char,
        type_: *const c_char,
        bits: usize,
    ) -> *mut c_void;
    fn EVP_PKEY_get_bn_param(pkey: *mut c_void, key: *const c_char, bn: *mut *mut c_void) -> c_int;
    fn BN_bn2lebinpad(a: *const c_void, to: *mut u8, tolen: c_int) -> c_int;
    fn BN_free(a: *mut c_void);
    fn EVP_PKEY_CTX_new_from_pkey(
        libctx: *mut c_void,
        pkey: *mut c_void,
        propquery: *const c_char,
    ) -> *mut c_void;
    fn EVP_PKEY_CTX_free(ctx: *mut c_void);
    fn EVP_PKEY_free(pkey: *mut c_void);
    fn EVP_PKEY_decrypt_init(ctx: *mut c_void) -> c_int;
    fn EVP_PKEY_CTX_set_rsa_padding(ctx: *mut c_void, pad: c_int) -> c_int;
    fn EVP_PKEY_decrypt(
        ctx: *mut c_void,
        out: *mut u8,
        outlen: *mut usize,
        in_: *const u8,
        inlen: usize,
    ) -> c_int;
}

const G_IO_ERROR_FAILED: c_int = 0;
const G_IO_ERROR_INVALID_DATA: c_int = 35;
const RSA_PKCS1_PADDING: c_int = 1;

unsafe fn assert_error(error: *mut GError, code: c_int) {
    assert!(!error.is_null(), "expected a GError");
    assert_eq!(unsafe { (*error).code }, code);
}

unsafe fn free_error(error: *mut GError) {
    if !error.is_null() {
        unsafe { g_error_free(error) };
    }
}

fn zeroed<T>() -> T {
    unsafe { std::mem::zeroed() }
}

// ---- stitcher on simulated swipes ------------------------------------------

struct Swiped {
    verdict: Vfs495SwipeVerdict,
    info: Vfs495AssembleInfo,
    image: *mut u8,
    match_: SimMatch,
}

impl Drop for Swiped {
    fn drop(&mut self) {
        unsafe { g_free(self.image as *mut c_void) };
    }
}

fn swipe(seed: u32, s: &SimSwipe) -> Swiped {
    let f = sim_finger_new(seed, 600);
    let mut error: *mut GError = std::ptr::null_mut();
    let (lines, n) = sim_swipe_lines(&f, s);
    let mut info: Vfs495AssembleInfo = zeroed();
    let image = unsafe { vfs495_assemble(lines.as_ptr(), n, &mut info, &mut error) };
    let verdict = unsafe { vfs495_swipe_verdict(image, &info) };
    let match_ = if image.is_null() {
        SimMatch {
            correlation: 0.0,
            scale: 0.0,
        }
    } else {
        let pixels = unsafe {
            std::slice::from_raw_parts(image, info.rows as usize * VFS495_MAIN_WIDTH as usize)
        };
        sim_match(&f, pixels, info.rows)
    };
    eprintln!(
        "seed {seed}: {n} lines, {}, rows {}, region {}, lag {:.1}, fast {:.2}, still {:.2}, coverage {:.2}, bad columns {}, correlation {:.2}, scale {:.3}",
        unsafe { CStr::from_ptr(vfs495_swipe_verdict_name(verdict)) }.to_string_lossy(),
        info.rows,
        info.region_lines,
        info.median_lag,
        info.fast,
        info.still_fraction,
        info.coverage,
        info.bad_columns,
        match_.correlation,
        match_.scale
    );
    unsafe { free_error(error) };
    Swiped {
        verdict,
        info,
        image,
        match_,
    }
}

#[test]
fn assemble_normal() {
    for seed in 1..=4 {
        let mut s = sim_swipe_default();
        s.seed = seed;
        let r = swipe(seed, &s);
        assert_eq!(r.verdict, VFS495_SWIPE_OK);
        // the finger moved 0.3 px per line: a ridge needs 8 / 0.3 = 26.7
        // lines between the lines
        assert!((r.info.median_lag - SIM_LINE_DISTANCE / 0.3).abs() <= 2.0);
        // nearly all of the 560 rows that passed, at the right scale
        assert!(r.info.rows >= 480);
        assert!(r.info.coverage >= 0.85);
        assert!(r.info.detail_fraction >= 0.05);
        assert!(r.match_.correlation >= 0.6);
        assert!((r.match_.scale - 1.0).abs() <= 0.15);
    }
}

#[test]
fn assemble_speed_change() {
    for seed in 1..=3 {
        let mut s = sim_swipe_default();
        s.seed = seed;
        s.speed_start = 0.15;
        s.speed_end = 0.6;
        let r = swipe(seed, &s);
        assert_eq!(r.verdict, VFS495_SWIPE_OK);
        assert!(r.info.median_lag >= SIM_LINE_DISTANCE / 0.6);
        assert!(r.info.median_lag <= SIM_LINE_DISTANCE / 0.15);
        assert!(r.info.rows >= 480);
        assert!(r.match_.correlation >= 0.6);
        assert!((r.match_.scale - 1.0).abs() <= 0.15);
    }
}

#[test]
fn assemble_verdicts() {
    // (name, speed, travel, start, rest, right, want)
    let cases: [(&str, f64, f64, f64, c_int, c_int, Vfs495SwipeVerdict); 3] = [
        // faster than the 8 lines of lag the stitcher trusts: 1.5 px per
        // line is a 5-line lag
        (
            "too fast",
            1.5,
            560.0,
            20.0,
            0,
            VFS495_MAIN_WIDTH,
            VFS495_SWIPE_TOO_FAST,
        ),
        // the finger over the left 90 columns only
        (
            "off centre",
            0.3,
            560.0,
            20.0,
            0,
            90,
            VFS495_SWIPE_OFF_CENTRE,
        ),
        // resting where ridges cross the line, then lifted
        (
            "resting",
            0.3,
            0.5,
            300.0,
            800,
            VFS495_MAIN_WIDTH,
            VFS495_SWIPE_RESTING,
        ),
    ];
    for (name, speed, travel, start, rest, right, want) in cases {
        for seed in 1..=4 {
            eprintln!("{name}");
            let mut s = sim_swipe_default();
            s.seed = seed;
            s.speed_start = speed;
            s.speed_end = speed;
            s.travel = travel;
            s.start_row = start;
            s.rest_lines = rest;
            s.right = right;
            let r = swipe(seed, &s);
            assert_eq!(r.verdict, want, "{name} seed {seed}");
        }
    }
}

#[test]
fn assemble_short() {
    for seed in 1..=4 {
        let mut s = sim_swipe_default();
        s.seed = seed;
        s.travel = 150.0;
        let r = swipe(seed, &s);
        // a quarter of a finger, stitched right but too little to match
        assert_eq!(r.verdict, VFS495_SWIPE_TOO_SHORT);
        assert!(r.info.rows < 185);
    }
}

#[test]
fn assemble_tiny() {
    let lines = vec![0u8; 50 * VFS495_LINE_WIDTH as usize];
    let mut error: *mut GError = std::ptr::null_mut();
    let mut info: Vfs495AssembleInfo = zeroed();
    let image = unsafe { vfs495_assemble(lines.as_ptr(), 50, &mut info, &mut error) };
    assert!(image.is_null());
    unsafe {
        assert_error(error, G_IO_ERROR_FAILED);
        free_error(error);
        assert_eq!(
            vfs495_swipe_verdict(std::ptr::null(), &info),
            VFS495_SWIPE_TOO_SHORT
        );
    }
}

#[test]
fn assemble_dead_column() {
    let mut s = sim_swipe_default();
    s.dead_column = 37;
    let r = swipe(1, &s);
    assert_eq!(r.verdict, VFS495_SWIPE_OK);
    assert!(r.info.bad_columns >= 1);
    // repaired from its neighbours: the column carries ridges like the rest
    let pixels = unsafe {
        std::slice::from_raw_parts(r.image, r.info.rows as usize * VFS495_MAIN_WIDTH as usize)
    };
    let mut mean = 0.0;
    for y in 0..r.info.rows as usize {
        mean += pixels[y * VFS495_MAIN_WIDTH as usize + 37] as f64;
    }
    mean /= r.info.rows as f64;
    let mut var = 0.0;
    for y in 0..r.info.rows as usize {
        var += (pixels[y * VFS495_MAIN_WIDTH as usize + 37] as f64 - mean).powi(2);
    }
    assert!((var / r.info.rows as f64).sqrt() > 20.0);
}

#[test]
fn assemble_deterministic() {
    let f = sim_finger_new(7, 600);
    let s = sim_swipe_default();
    // the lag search runs on all cores; its result must not depend on
    // their timing
    let (lines, n) = sim_swipe_lines(&f, &s);
    let mut ia: Vfs495AssembleInfo = zeroed();
    let mut ib: Vfs495AssembleInfo = zeroed();
    let a = unsafe { vfs495_assemble(lines.as_ptr(), n, &mut ia, std::ptr::null_mut()) };
    let b = unsafe { vfs495_assemble(lines.as_ptr(), n, &mut ib, std::ptr::null_mut()) };
    assert!(!a.is_null());
    assert_eq!(ia.rows, ib.rows);
    let a_slice =
        unsafe { std::slice::from_raw_parts(a, ia.rows as usize * VFS495_MAIN_WIDTH as usize) };
    let b_slice =
        unsafe { std::slice::from_raw_parts(b, ib.rows as usize * VFS495_MAIN_WIDTH as usize) };
    assert_eq!(a_slice, b_slice);
    unsafe {
        g_free(a as *mut c_void);
        g_free(b as *mut c_void);
    }
}

// ---- swipe stream ------------------------------------------------------------

const IMAGE_KEY: [u8; 32] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32,
];
const IMAGE_IV: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

#[test]
fn stream_round_trip() {
    let f = sim_finger_new(3, 600);
    let mut s = sim_swipe_default();
    s.travel = 120.0;
    s.tail_lines = 10;
    let (lines, n) = sim_swipe_lines(&f, &s);
    let table = sim_descramble_table();
    let plain = sim_frames(&lines, n, &table, &[]);
    let stream = sim_encrypt(&plain, &IMAGE_KEY, &IMAGE_IV);
    let mut error: *mut GError = std::ptr::null_mut();
    let mut info: Vfs495DecodeInfo = zeroed();
    let mut m: c_int = 0;
    let decoded = unsafe {
        vfs495_decode_stream(
            stream.data(),
            stream.len(),
            IMAGE_KEY.as_ptr(),
            IMAGE_IV.as_ptr(),
            table.as_ptr(),
            &mut m,
            &mut info,
            &mut error,
        )
    };
    assert!(error.is_null());
    assert_eq!(m, n);
    let decoded_slice =
        unsafe { std::slice::from_raw_parts(decoded, m as usize * VFS495_LINE_WIDTH as usize) };
    assert_eq!(
        decoded_slice,
        &lines[..n as usize * VFS495_LINE_WIDTH as usize]
    );
    assert_eq!(info.frames, n as c_uint);
    assert_eq!(info.gaps, 0);
    // the status frame: its first byte is skipped, then less than a frame
    // is left
    assert_eq!(info.stray, 1);
    unsafe { g_free(decoded as *mut c_void) };
}

#[test]
fn stream_dropped_frames() {
    let lines = vec![0u8; 300 * VFS495_LINE_WIDTH as usize];
    let drop = [10, 11, 200];
    let table = sim_descramble_table();
    let mut plain = sim_frames(&lines, 300, &table, &drop);
    // a stream cut short mid-frame, and junk between frames
    plain.set_size(plain.len() - 272 - 100);
    plain.prepend(&[0x01, 0x00, 0xfe, 0x01, 0x02]);
    let mut info: Vfs495DecodeInfo = zeroed();
    let mut m: c_int = 0;
    let decoded = unsafe {
        vfs495_frames_to_lines(plain.data(), plain.len(), table.as_ptr(), &mut m, &mut info)
    };
    assert_eq!(m, 300 - 3 - 1);
    assert_eq!(info.gaps, 2);
    assert_eq!(info.stray, 5);
    unsafe { g_free(decoded as *mut c_void) };
}

#[test]
fn stream_wrong_key() {
    let lines = vec![0u8; 100 * VFS495_LINE_WIDTH as usize];
    let other = [0u8; 32];
    let table = sim_descramble_table();
    let plain = sim_frames(&lines, 100, &table, &[]);
    let stream = sim_encrypt(&plain, &IMAGE_KEY, &IMAGE_IV);
    let mut info: Vfs495DecodeInfo = zeroed();
    let mut m: c_int = 0;
    // an odd length, as a stream cut off mid-block
    let decoded = unsafe {
        vfs495_decode_stream(
            stream.data(),
            stream.len() - 7,
            other.as_ptr(),
            IMAGE_IV.as_ptr(),
            table.as_ptr(),
            &mut m,
            &mut info,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(m, 0);
    assert_eq!(info.frames, 0);
    unsafe { g_free(decoded as *mut c_void) };
}

/// The same stream pushed in uneven pieces decodes exactly as in one go,
/// junk and drops included.
#[test]
fn stream_incremental() {
    let f = sim_finger_new(5, 600);
    let mut s = sim_swipe_default();
    s.travel = 200.0;
    s.tail_lines = 50;
    let (lines, n) = sim_swipe_lines(&f, &s);
    let drop = [3, 4, 500];
    let table = sim_descramble_table();
    let mut plain = sim_frames(&lines, n, &table, &drop);
    plain.prepend(&[0x01, 0x00, 0xfe]);
    plain.set_size(plain.len() - plain.len() % 16);
    let stream = sim_encrypt(&plain, &IMAGE_KEY, &IMAGE_IV);
    let mut m: c_int = 0;
    let whole = unsafe {
        vfs495_decode_stream(
            stream.data(),
            stream.len(),
            IMAGE_KEY.as_ptr(),
            IMAGE_IV.as_ptr(),
            table.as_ptr(),
            &mut m,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    let mut whole_plain_len: usize = 0;
    let whole_plain = unsafe {
        vfs495_decrypt_stream(
            stream.data(),
            stream.len(),
            IMAGE_KEY.as_ptr(),
            IMAGE_IV.as_ptr(),
            &mut whole_plain_len,
            std::ptr::null_mut(),
        )
    };

    let d =
        unsafe { vfs495_stream_decoder_new(IMAGE_KEY.as_ptr(), IMAGE_IV.as_ptr(), table.as_ptr()) };
    assert!(!d.is_null());
    let mut off = 0usize;
    let mut total = 0;
    let mut step: u32 = 1;
    while off < stream.len() {
        // piece sizes 1 .. 1500, not multiples of the block or frame size
        step = step.wrapping_mul(1103515245).wrapping_add(12345);
        let len = (stream.len() - off).min(1 + (step % 1500) as usize);
        let added = unsafe {
            vfs495_stream_decoder_push(d, stream.data().add(off), len, std::ptr::null_mut())
        };
        assert!(added >= 0);
        total += added;
        off += len;
    }
    let mut k: c_int = 0;
    let got = unsafe { vfs495_stream_decoder_lines(d, &mut k) };
    let mut plain_len: usize = 0;
    let got_plain = unsafe { vfs495_stream_decoder_plain(d, &mut plain_len) };
    assert_eq!(k, m);
    assert_eq!(total, m);
    assert_eq!(m, n - drop.len() as c_int);
    let got_slice =
        unsafe { std::slice::from_raw_parts(got, k as usize * VFS495_LINE_WIDTH as usize) };
    let whole_slice =
        unsafe { std::slice::from_raw_parts(whole, m as usize * VFS495_LINE_WIDTH as usize) };
    assert_eq!(got_slice, whole_slice);
    let got_plain_slice = unsafe { std::slice::from_raw_parts(got_plain, plain_len) };
    let whole_plain_slice = unsafe { std::slice::from_raw_parts(whole_plain, whole_plain_len) };
    assert_eq!(got_plain_slice, whole_plain_slice);
    unsafe {
        vfs495_stream_decoder_free(d);
        g_free(whole as *mut c_void);
        g_free(whole_plain as *mut c_void);
    }
}

// ---- finger-off --------------------------------------------------------------

struct OffResult {
    lines: c_int, // in the stream
    stop: c_int,  // lines fed when the finger was reported off, or -1
    off_at: c_int,
    full: Swiped,  // stitched from the whole stream
    early: Swiped, // stitched from the lines up to stop
}

fn finger_off(seed: u32, s: &SimSwipe) -> OffResult {
    let f = sim_finger_new(seed, 600);
    let (lines, n) = sim_swipe_lines(&f, s);
    let mut off: Vfs495FingerOff = zeroed();
    let mut r = OffResult {
        lines: n,
        stop: -1,
        off_at: 0,
        full: Swiped {
            verdict: 0,
            info: zeroed(),
            image: std::ptr::null_mut(),
            match_: SimMatch {
                correlation: 0.0,
                scale: 0.0,
            },
        },
        early: Swiped {
            verdict: 0,
            info: zeroed(),
            image: std::ptr::null_mut(),
            match_: SimMatch {
                correlation: 0.0,
                scale: 0.0,
            },
        },
    };
    unsafe { vfs495_finger_off_init(&mut off) };
    for i in 0..n {
        let reported = unsafe {
            vfs495_finger_off_push(
                &mut off,
                lines.as_ptr().add(i as usize * VFS495_LINE_WIDTH as usize),
            )
        };
        if reported != FALSE {
            r.stop = i + 1;
            break;
        }
    }
    r.off_at = off.off_at;
    for pass in 0..2 {
        let m = if pass != 0 && r.stop > 0 { r.stop } else { n };
        let mut error: *mut GError = std::ptr::null_mut();
        let w = if pass != 0 { &mut r.early } else { &mut r.full };
        w.image = unsafe { vfs495_assemble(lines.as_ptr(), m, &mut w.info, &mut error) };
        w.verdict = unsafe { vfs495_swipe_verdict(w.image, &w.info) };
        if !w.image.is_null() {
            let pixels = unsafe {
                std::slice::from_raw_parts(
                    w.image,
                    w.info.rows as usize * VFS495_MAIN_WIDTH as usize,
                )
            };
            w.match_ = sim_match(&f, pixels, w.info.rows);
        }
        unsafe { free_error(error) };
    }
    eprintln!(
        "seed {seed}: {} lines, off at {}, stop at {}; full {} rows {} corr {:.2}; early {} rows {} corr {:.2}",
        r.lines,
        r.off_at,
        r.stop,
        unsafe { CStr::from_ptr(vfs495_swipe_verdict_name(r.full.verdict)) }.to_string_lossy(),
        r.full.info.rows,
        r.full.match_.correlation,
        unsafe { CStr::from_ptr(vfs495_swipe_verdict_name(r.early.verdict)) }.to_string_lossy(),
        r.early.info.rows,
        r.early.match_.correlation
    );
    r
}

/// Every kind of swipe: reported when the finger has really left, and the
/// early lines judge and stitch like the whole stream.
#[test]
fn finger_off_swipes() {
    // (name, speed_start, speed_end, travel, start, noise, rest, right, dead, tail)
    type Case = (
        &'static str,
        f64,
        f64,
        f64,
        f64,
        f64,
        c_int,
        c_int,
        c_int,
        c_int,
    );
    let cases: [Case; 9] = [
        (
            "normal",
            0.3,
            0.3,
            560.0,
            20.0,
            4.0,
            0,
            VFS495_MAIN_WIDTH,
            -1,
            1200,
        ),
        (
            "long tail",
            0.3,
            0.3,
            560.0,
            20.0,
            4.0,
            0,
            VFS495_MAIN_WIDTH,
            -1,
            3000,
        ),
        (
            "speed change",
            0.2,
            0.6,
            560.0,
            20.0,
            4.0,
            0,
            VFS495_MAIN_WIDTH,
            -1,
            1200,
        ),
        (
            "slow",
            0.15,
            0.15,
            560.0,
            20.0,
            4.0,
            0,
            VFS495_MAIN_WIDTH,
            -1,
            1200,
        ),
        (
            "noisy",
            0.3,
            0.3,
            560.0,
            20.0,
            10.0,
            0,
            VFS495_MAIN_WIDTH,
            -1,
            1200,
        ),
        (
            "dead column",
            0.3,
            0.3,
            560.0,
            20.0,
            4.0,
            0,
            VFS495_MAIN_WIDTH,
            50,
            1200,
        ),
        (
            "too fast",
            1.5,
            1.5,
            560.0,
            20.0,
            4.0,
            0,
            VFS495_MAIN_WIDTH,
            -1,
            1200,
        ),
        ("off centre", 0.3, 0.3, 560.0, 20.0, 4.0, 0, 90, -1, 1200),
        (
            "resting",
            0.3,
            0.3,
            0.5,
            300.0,
            4.0,
            800,
            VFS495_MAIN_WIDTH,
            -1,
            1200,
        ),
    ];
    for (name, speed_start, speed_end, travel, start, noise, rest, right, dead, tail) in cases {
        for seed in 1..=3 {
            eprintln!("{name}");
            let mut s = sim_swipe_default();
            s.seed = seed;
            s.speed_start = speed_start;
            s.speed_end = speed_end;
            s.travel = travel;
            s.start_row = start;
            s.noise = noise;
            s.rest_lines = rest;
            s.right = right;
            s.dead_column = dead;
            s.tail_lines = tail;
            let r = finger_off(seed, &s);
            let finger_lines = r.lines - s.tail_lines;
            // Reported after the finger had left, well before the end.
            // off_at is where the smoothed energy crossed the threshold:
            // as the fingertip leaves, contact (and energy) declines
            // gradually, so the crossing can land up to one smoothing
            // window before the last finger line. The early image is
            // stitched from every line up to the stop, not truncated at
            // off_at, and its quality is asserted below.
            assert!(r.stop > 0, "{name} seed {seed}");
            assert!(r.off_at >= finger_lines - VFS495_OFF_SMOOTH);
            assert!(r.off_at <= finger_lines + 2 * VFS495_OFF_SMOOTH);
            assert!(r.stop <= r.off_at + VFS495_OFF_MAX_TAIL);
            assert!(r.stop - r.off_at >= VFS495_OFF_MIN_TAIL);
            // the same verdict, and as good a print
            assert_eq!(r.early.verdict, r.full.verdict);
            if r.full.verdict == VFS495_SWIPE_OK {
                // the bar of assemble_normal, or near the full stream's
                // when that is lower
                assert!(r.early.match_.correlation >= 0.6f64.min(r.full.match_.correlation - 0.1));
                assert!(r.early.info.rows >= r.full.info.rows * 9 / 10);
            }
        }
    }
}

/// Not reported when it cannot be sure: a tail too short to stitch from
/// (the whole stream is processed then, as before), a finger resting a
/// long time, or no finger at all.
#[test]
fn finger_off_not_reported() {
    for seed in 1..=3 {
        let mut s = sim_swipe_default();
        s.seed = seed;
        s.tail_lines = VFS495_OFF_MIN_TAIL - 50;
        let r = finger_off(seed, &s);
        assert_eq!(r.stop, -1);

        // resting for 1500 lines before moving: not reported until it
        // has moved and left
        s = sim_swipe_default();
        s.seed = seed;
        s.rest_lines = 1500;
        let r = finger_off(seed, &s);
        assert!(r.off_at >= r.lines - s.tail_lines - VFS495_OFF_SMOOTH);
        assert_eq!(r.early.verdict, r.full.verdict);
    }

    {
        let mut flat = vec![0u8; 2000 * VFS495_LINE_WIDTH as usize];
        let mut rand = Rand::new(1);
        let mut off: Vfs495FingerOff = zeroed();
        // the sensor's no-finger level with a column pattern and noise
        for i in 0..2000usize {
            for c in 0..VFS495_LINE_WIDTH as usize {
                flat[i * VFS495_LINE_WIDTH as usize + c] =
                    (122 + ((c * 7) % 11) as c_int - 5 + rand.int_range(-4, 5)) as u8;
            }
        }
        unsafe { vfs495_finger_off_init(&mut off) };
        for i in 0..2000usize {
            let reported = unsafe {
                vfs495_finger_off_push(&mut off, flat.as_ptr().add(i * VFS495_LINE_WIDTH as usize))
            };
            assert_eq!(reported, FALSE);
        }
    }

    {
        // Some readers have a strong fixed column pattern: no-finger
        // energy is high enough that the finger is not twice as
        // energetic, although the drop after removal is clear.
        let mut pattern = vec![0u8; 3000 * VFS495_LINE_WIDTH as usize];
        let mut off: Vfs495FingerOff = zeroed();
        let mut stopped = -1;
        for r in 0..3000usize {
            for c in 0..VFS495_LINE_WIDTH as usize {
                let mut value: c_int = 100 + ((c * 37) % 31) as c_int - 15;
                if r < 1800 && c < VFS495_MAIN_WIDTH as usize {
                    value += if c & 1 != 0 { 12 } else { -12 };
                }
                pattern[r * VFS495_LINE_WIDTH as usize + c] = value as u8;
            }
        }
        unsafe { vfs495_finger_off_init(&mut off) };
        for r in 0..3000usize {
            let reported = unsafe {
                vfs495_finger_off_push(
                    &mut off,
                    pattern.as_ptr().add(r * VFS495_LINE_WIDTH as usize),
                )
            };
            if reported != FALSE {
                stopped = r as c_int + 1;
                break;
            }
        }
        assert!(stopped > 0);
        assert!(off.off_at >= 1795);
        assert!(off.off_at <= 1816);
        assert!(stopped - off.off_at >= VFS495_OFF_MIN_TAIL);
    }
}

// ---- command file ------------------------------------------------------------

fn put_entry(b: *mut GByteArray, phase: u8, flags: u8, key: u16, data_len: u32, p: &[u8]) {
    let e: [u8; 12] = [
        phase,
        flags,
        key as u8,
        (key >> 8) as u8,
        data_len as u8,
        (data_len >> 8) as u8,
        (data_len >> 16) as u8,
        (data_len >> 24) as u8,
        p.len() as u8,
        (p.len() >> 8) as u8,
        (p.len() >> 16) as u8,
        (p.len() >> 24) as u8,
    ];
    unsafe {
        g_byte_array_append(b, e.as_ptr(), e.len() as c_uint);
        g_byte_array_append(b, p.as_ptr(), p.len() as c_uint);
    }
}

/// A small command file in the real file's order: pre, hello, setup, arm,
/// close and the descramble table last (count may be wrong on purpose).
fn command_file(count: u32, table: &[u16; VFS495_LINE_WIDTH as usize]) -> ByteArray {
    let b = ByteArray(unsafe { g_byte_array_new() });
    let hdr: [u8; 12] = [
        b'V',
        b'F',
        b'S',
        b'4',
        b'9',
        b'5',
        b'C',
        b'2',
        count as u8,
        0,
        0,
        0,
    ];
    let status = [0x01u8];
    let mut hello = [0u8; 50];
    hello[0] = 0x11;
    let setup = [0x02u8; 4];
    let mut arm = [0u8; 120];
    arm[0] = 0x02;
    let mut t = [0u8; 2 * VFS495_LINE_WIDTH as usize];
    for i in 0..VFS495_LINE_WIDTH as usize {
        t[2 * i] = table[i] as u8;
        t[2 * i + 1] = (table[i] >> 8) as u8;
    }
    unsafe { g_byte_array_append(b.0, hdr.as_ptr(), hdr.len() as c_uint) };
    put_entry(b.0, VFS495_PHASE_PRE as u8, 0, VFS495_NO_KEY, 4096, &status);
    put_entry(b.0, VFS495_PHASE_HELLO as u8, 0, VFS495_NO_KEY, 0, &hello);
    put_entry(b.0, VFS495_PHASE_SETUP as u8, 0, VFS495_NO_KEY, 0, &setup);
    put_entry(b.0, VFS495_PHASE_ARM as u8, 0, 10, 0, &arm);
    put_entry(b.0, VFS495_PHASE_CLOSE as u8, 0, VFS495_NO_KEY, 0, &setup);
    put_entry(b.0, VFS495_PHASE_DESCRAMBLE as u8, 0, VFS495_NO_KEY, 0, &t);
    b
}

#[test]
fn commands_parse() {
    let table = sim_descramble_table();
    let b = command_file(6, &table);
    let mut error: *mut GError = std::ptr::null_mut();
    let cmds = unsafe { vfs495_commands_parse(b.data(), b.len(), c"test".as_ptr(), &mut error) };
    assert!(error.is_null());
    assert!(!cmds.is_null());
    unsafe {
        assert_eq!((*(*cmds).commands).len, 5);
        let c = *(*(*cmds).commands).pdata as *const Vfs495Command;
        assert_eq!((*c).phase, VFS495_PHASE_PRE);
        assert_eq!((*c).data_len, 4096);
        assert_eq!((*c).key_offset, VFS495_NO_KEY);
        let c = *(*(*cmds).commands).pdata.add(3) as *const Vfs495Command;
        assert_eq!((*c).phase, VFS495_PHASE_ARM);
        assert_eq!((*c).key_offset, 10);
        assert_eq!(g_bytes_get_size((*c).payload), 120);
        assert_eq!((*cmds).descramble, table);
        vfs495_commands_free(cmds);
    }
}

fn expect_bad(b: &ByteArray) {
    let mut error: *mut GError = std::ptr::null_mut();
    let cmds = unsafe { vfs495_commands_parse(b.data(), b.len(), c"test".as_ptr(), &mut error) };
    assert!(cmds.is_null());
    unsafe {
        assert_error(error, G_IO_ERROR_INVALID_DATA);
        free_error(error);
    }
}

#[test]
fn commands_malformed() {
    let table = sim_descramble_table();
    {
        let b = command_file(6, &table);
        unsafe { *b.data() = b'X' }; // not a command file
        expect_bad(&b);
    }
    {
        let b = command_file(7, &table); // more entries than the file has
        expect_bad(&b);
    }
    {
        let b = command_file(5, &table); // no descramble table
        expect_bad(&b);
    }
    {
        let mut b = command_file(6, &table);
        b.set_size(b.len() - 1); // truncated table
        expect_bad(&b);
    }
    {
        let b = command_file(6, &table);
        unsafe { *b.data().add(12) = 9 }; // unknown phase
        expect_bad(&b);
    }
    {
        let mut dup = table;
        dup[5] = dup[6]; // not a permutation
        let b = command_file(6, &dup);
        expect_bad(&b);
    }
    {
        let mut big = table;
        big[0] = VFS495_LINE_WIDTH as u16; // outside the line
        let b = command_file(6, &big);
        expect_bad(&b);
    }
    {
        let mut b = command_file(6, &table);
        b.append(b"x"); // trailing garbage
        expect_bad(&b);
    }
    {
        let b = command_file(6, &table);
        unsafe { *b.data().add(13) = 0x02 }; // unknown flag on the first entry
        expect_bad(&b);
    }
    {
        let b = command_file(6, &table);
        // first entry payload length 0: the driver would read payload[0]
        // of an empty command
        unsafe {
            for i in 0..4 {
                *b.data().add(12 + 8 + i) = 0;
            }
        }
        expect_bad(&b);
    }
    {
        let b = command_file(6, &table);
        unsafe {
            // data_len far beyond any real block
            *b.data().add(12 + 4) = 0xff;
            *b.data().add(12 + 5) = 0xff;
            *b.data().add(12 + 6) = 0xff;
            *b.data().add(12 + 7) = 0x7f;
        }
        expect_bad(&b);
    }
}

// ---- session crypto ----------------------------------------------------------

/// The sensor's side of the records: a copy of the client with the
/// directions swapped.
fn sensor_side(host: &Vfs495Crypto) -> Vfs495Crypto {
    let mut s: Vfs495Crypto = zeroed();
    s.client = host.server;
    s.server = host.client;
    s
}

fn byte_array_slice(b: *mut GByteArray) -> Vec<u8> {
    unsafe { std::slice::from_raw_parts((*b).data, (*b).len as usize).to_vec() }
}

#[test]
fn crypto_records() {
    let mut premaster = [0u8; 48];
    premaster[0] = 3;
    premaster[2] = 7;
    let mut cr = [0u8; 32];
    cr[0] = 1;
    let mut sr = [0u8; 32];
    sr[0] = 2;
    let msg = b"configuration program\0";
    let mut master = [0u8; 48];
    let mut keyblock = [0u8; 136];
    let mut host: Vfs495Crypto = zeroed();
    unsafe {
        vfs495_crypto_derive(
            &mut host,
            premaster.as_ptr(),
            cr.as_ptr(),
            sr.as_ptr(),
            master.as_mut_ptr(),
            keyblock.as_mut_ptr(),
        )
    };
    let mut sensor = sensor_side(&host);
    for round in 0..3usize {
        let mut error: *mut GError = std::ptr::null_mut();
        let rec = unsafe { vfs495_crypto_seal(&mut host, 0x17, msg.as_ptr(), msg.len()) };
        let reply_rec = unsafe { vfs495_crypto_seal(&mut sensor, 0x17, msg.as_ptr(), round + 1) };
        assert_eq!(unsafe { (*rec).len } % 16, 5);
        let got = unsafe {
            vfs495_crypto_open(&mut sensor, (*rec).data, (*rec).len as usize, &mut error)
        };
        assert!(error.is_null());
        assert_eq!(byte_array_slice(got), msg);
        let reply = unsafe {
            vfs495_crypto_open(
                &mut host,
                (*reply_rec).data,
                (*reply_rec).len as usize,
                &mut error,
            )
        };
        assert!(error.is_null());
        assert_eq!(byte_array_slice(reply), &msg[..round + 1]);
        unsafe {
            g_byte_array_unref(rec);
            g_byte_array_unref(reply_rec);
            g_byte_array_unref(got);
            g_byte_array_unref(reply);
        }
    }
    // a changed byte fails the MAC, and a cut record is refused
    {
        let rec = unsafe { vfs495_crypto_seal(&mut sensor, 0x17, msg.as_ptr(), msg.len()) };
        let mut error: *mut GError = std::ptr::null_mut();
        let mut copy = host;
        unsafe {
            *(*rec).data.add((*rec).len as usize - 20) ^= 1;
            assert!(
                vfs495_crypto_open(&mut copy, (*rec).data, (*rec).len as usize, &mut error)
                    .is_null()
            );
            assert_error(error, G_IO_ERROR_INVALID_DATA);
            free_error(error);
            error = std::ptr::null_mut();
            copy = host;
            assert!(vfs495_crypto_open(
                &mut copy,
                (*rec).data,
                (*rec).len as usize - 1,
                &mut error
            )
            .is_null());
            assert_error(error, G_IO_ERROR_INVALID_DATA);
            free_error(error);
            g_byte_array_unref(rec);
        }
    }
    // trailing bytes, an unknown record type and an empty reply are
    // refused, not ignored
    {
        let rec = unsafe { vfs495_crypto_seal(&mut sensor, 0x17, msg.as_ptr(), msg.len()) };
        let mut error: *mut GError = std::ptr::null_mut();
        let mut copy = host;
        unsafe {
            g_byte_array_append(rec, b"xyz".as_ptr(), 3);
            assert!(
                vfs495_crypto_open(&mut copy, (*rec).data, (*rec).len as usize, &mut error)
                    .is_null()
            );
            assert_error(error, G_IO_ERROR_INVALID_DATA);
            free_error(error);
            error = std::ptr::null_mut();
            copy = host;
            *(*rec).data = 0x42;
            assert!(vfs495_crypto_open(
                &mut copy,
                (*rec).data,
                (*rec).len as usize - 3,
                &mut error
            )
            .is_null());
            assert_error(error, G_IO_ERROR_INVALID_DATA);
            free_error(error);
            error = std::ptr::null_mut();
            copy = host;
            assert!(vfs495_crypto_open(&mut copy, (*rec).data, 0, &mut error).is_null());
            assert_error(error, G_IO_ERROR_INVALID_DATA);
            free_error(error);
            g_byte_array_unref(rec);
        }
    }
}

/// The sensor's handshake reply: CCS alone is not a Finished, and neither
/// is a first record that is not one; CCS + Finished + the unsolicited
/// record is accepted.
#[test]
fn crypto_finish() {
    let mut premaster = [0u8; 48];
    premaster[0] = 3;
    premaster[2] = 7;
    let mut cr = [0u8; 32];
    cr[0] = 1;
    let mut sr = [0u8; 32];
    sr[0] = 2;
    let ccs: [u8; 6] = [0x14, 0x03, 0x00, 0x00, 0x01, 0x01];
    let mut fin_hs = [0u8; 40];
    fin_hs[0] = 0x14;
    fin_hs[3] = 0x24;
    let mut master = [0u8; 48];
    let mut keyblock = [0u8; 136];
    let mut host: Vfs495Crypto = zeroed();
    unsafe {
        vfs495_crypto_derive(
            &mut host,
            premaster.as_ptr(),
            cr.as_ptr(),
            sr.as_ptr(),
            master.as_mut_ptr(),
            keyblock.as_mut_ptr(),
        )
    };
    {
        let mut error: *mut GError = std::ptr::null_mut();
        let mut copy = host;
        let ok = unsafe { vfs495_crypto_finish(&mut copy, ccs.as_ptr(), ccs.len(), &mut error) };
        assert_eq!(ok, FALSE);
        assert!(!error.is_null());
        unsafe { free_error(error) };
    }
    {
        let mut sensor = sensor_side(&host);
        let reply = ByteArray(unsafe { g_byte_array_new() });
        let rec = unsafe { vfs495_crypto_seal(&mut sensor, 0x17, fin_hs.as_ptr(), fin_hs.len()) };
        let mut error: *mut GError = std::ptr::null_mut();
        let mut copy = host;
        unsafe {
            g_byte_array_append(reply.0, ccs.as_ptr(), ccs.len() as c_uint);
            g_byte_array_append(reply.0, (*rec).data, (*rec).len);
            // application data, not a Finished
            let ok = vfs495_crypto_finish(&mut copy, reply.data(), reply.len(), &mut error);
            assert_eq!(ok, FALSE);
            assert!(!error.is_null());
            free_error(error);
            g_byte_array_unref(rec);
        }
    }
    {
        let mut sensor = sensor_side(&host);
        let reply = ByteArray(unsafe { g_byte_array_new() });
        let fin = unsafe { vfs495_crypto_seal(&mut sensor, 0x16, fin_hs.as_ptr(), fin_hs.len()) };
        let extra = unsafe { vfs495_crypto_seal(&mut sensor, 0x17, fin_hs.as_ptr(), 4) };
        let mut error: *mut GError = std::ptr::null_mut();
        let mut copy = host;
        unsafe {
            g_byte_array_append(reply.0, ccs.as_ptr(), ccs.len() as c_uint);
            g_byte_array_append(reply.0, (*fin).data, (*fin).len);
            g_byte_array_append(reply.0, (*extra).data, (*extra).len);
            let ok = vfs495_crypto_finish(&mut copy, reply.data(), reply.len(), &mut error);
            assert_eq!(ok, TRUE);
            assert!(error.is_null());
            assert_eq!(copy.server.seq, 2);
            g_byte_array_unref(fin);
            g_byte_array_unref(extra);
        }
    }
}

fn rsa_key(modulus_le: &mut [u8; VFS495_RSA_LEN as usize]) -> *mut c_void {
    unsafe {
        // EVP_RSA_gen(2048)
        let pkey = EVP_PKEY_Q_keygen(
            std::ptr::null_mut(),
            std::ptr::null(),
            c"RSA".as_ptr(),
            2048,
        );
        assert!(!pkey.is_null());
        let mut n: *mut c_void = std::ptr::null_mut();
        // OSSL_PKEY_PARAM_RSA_N
        assert_ne!(EVP_PKEY_get_bn_param(pkey, c"n".as_ptr(), &mut n), 0);
        assert_eq!(
            BN_bn2lebinpad(n, modulus_le.as_mut_ptr(), VFS495_RSA_LEN),
            VFS495_RSA_LEN
        );
        BN_free(n);
        pkey
    }
}

/// A ClientHello template: command 11, length, record header, then the
/// hello message.
fn hello_template() -> *mut GBytes {
    let mut t = [0u8; 3 + 5 + 4 + 2 + 32 + 4];
    t[0] = 0x11;
    t[3] = 0x16;
    t[4] = 0x03;
    t[7] = 42;
    t[8] = 0x01;
    t[11] = 38;
    t[12] = 0x03;
    t[1] = (t.len() - 3) as u8;
    unsafe { g_bytes_new(t.as_ptr() as *const c_void, t.len()) }
}

/// The key exchange against a key made here: the sensor's private key
/// recovers a well-formed pre-master secret from the PKCS#1 block, and
/// the host's Finished verifies under the keys both sides derive from it.
#[test]
fn crypto_handshake() {
    let _guard = global_guard();
    let mut modulus = [0u8; VFS495_RSA_LEN as usize];
    let mut premaster = [0u8; VFS495_RSA_LEN as usize];
    let mut master = [0u8; 48];
    let mut keyblock = [0u8; 136];
    let mut fin = [0u8; 36];
    // with fields after the random and trailing bytes after the record,
    // as the sensor sends
    let mut server_hello = [0u8; 5 + 53];
    server_hello[0] = 0x16;
    server_hello[1] = 0x03;
    server_hello[4] = 53;
    server_hello[5] = 0x02;
    server_hello[8] = 45;
    server_hello[9] = 0x03;
    let tpl = hello_template();
    let mut error: *mut GError = std::ptr::null_mut();
    let pkey = rsa_key(&mut modulus);
    let ctx = unsafe { EVP_PKEY_CTX_new_from_pkey(std::ptr::null_mut(), pkey, std::ptr::null()) };
    let mut host: Vfs495Crypto = zeroed();
    let mut sensor: Vfs495Crypto = zeroed();
    let mut client_random = [0u8; 32];
    let mut cke_be = [0u8; VFS495_RSA_LEN as usize];
    let mut pm_len: usize = premaster.len(); // OpenSSL wants room for a whole RSA block

    for i in 0..32 {
        server_hello[11 + i] = (0x40 + i) as u8;
    }
    let hello = unsafe { vfs495_crypto_hello(&mut host, tpl, &mut error) };
    assert!(error.is_null());
    unsafe {
        client_random.copy_from_slice(std::slice::from_raw_parts((*hello).data.add(3 + 11), 32));
    }
    let flight = unsafe {
        vfs495_crypto_key_exchange(
            &mut host,
            server_hello.as_ptr(),
            server_hello.len(),
            modulus.as_ptr(),
            &mut error,
        )
    };
    assert!(error.is_null());

    // 11 | len | 16 03 00 01 04 | 10 00 01 00 | RSA block | CCS |
    // Finished record
    unsafe {
        assert_eq!(*(*flight).data, 0x11);
        assert_eq!(
            (*flight).len as usize - 3,
            *(*flight).data.add(1) as usize | (*(*flight).data.add(2) as usize) << 8
        );
        let cke = (*flight).data.add(3 + 5 + 4);
        let cke_len = cke_be.len();
        cke_be.copy_from_slice(std::slice::from_raw_parts(cke, cke_len));
        assert!(EVP_PKEY_decrypt_init(ctx) > 0);
        assert!(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) > 0);
        assert!(
            EVP_PKEY_decrypt(
                ctx,
                premaster.as_mut_ptr(),
                &mut pm_len,
                cke_be.as_ptr(),
                cke_be.len()
            ) > 0
        );
        assert_eq!(pm_len, 48);
        assert_eq!(premaster[0], 0x03);
        assert_eq!(premaster[1], 0x00);

        vfs495_crypto_derive(
            &mut sensor,
            premaster.as_ptr(),
            client_random.as_ptr(),
            server_hello.as_ptr().add(11),
            master.as_mut_ptr(),
            keyblock.as_mut_ptr(),
        );
        let hs = ByteArray(g_byte_array_new());
        g_byte_array_append(hs.0, (*hello).data.add(3 + 5), (*hello).len - 3 - 5);
        g_byte_array_append(hs.0, server_hello.as_ptr().add(5), 53); // the whole record, as recorded
        g_byte_array_append(hs.0, cke.sub(4), 4 + VFS495_RSA_LEN as c_uint);
        vfs495_crypto_finished(master.as_ptr(), hs.data(), hs.len(), fin.as_mut_ptr());
        let mut s = sensor_side(&sensor);
        let rec = cke.add(VFS495_RSA_LEN as usize + 6);
        let finished = vfs495_crypto_open(
            &mut s,
            rec,
            (*flight).data.add((*flight).len as usize).offset_from(rec) as usize,
            &mut error,
        );
        assert!(error.is_null());
        assert_eq!((*finished).len, 40);
        assert_eq!(
            std::slice::from_raw_parts((*finished).data.add(4), 36),
            &fin
        );
        g_byte_array_unref(finished);
        g_byte_array_unref(hello);
        g_byte_array_unref(flight);
        g_bytes_unref(tpl);
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        vfs495_crypto_clear(&mut host);
    }
}

/// Deterministic mode repeats a session's random values; normal mode
/// never does.
#[test]
fn crypto_deterministic() {
    let _guard = global_guard();
    let tpl = hello_template();
    let mut c: Vfs495Crypto = zeroed();
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    for mode in [TRUE, FALSE] {
        unsafe {
            vfs495_random_set_deterministic(mode);
            let h1 = vfs495_crypto_hello(&mut c, tpl, std::ptr::null_mut());
            assert_eq!(vfs495_random(a.as_mut_ptr(), a.len()), TRUE);
            vfs495_random_set_deterministic(mode);
            let h2 = vfs495_crypto_hello(&mut c, tpl, std::ptr::null_mut());
            assert_eq!(vfs495_random(b.as_mut_ptr(), b.len()), TRUE);
            if mode != FALSE {
                assert_eq!(byte_array_slice(h1), byte_array_slice(h2));
                assert_eq!(a, b);
            } else {
                assert_ne!(
                    std::slice::from_raw_parts((*h1).data.add(14), 32),
                    std::slice::from_raw_parts((*h2).data.add(14), 32)
                );
                assert_ne!(a, b);
            }
            g_byte_array_unref(h1);
            g_byte_array_unref(h2);
        }
    }
    unsafe {
        vfs495_crypto_clear(&mut c);
        g_bytes_unref(tpl);
    }
}

// ---- signed patches ------------------------------------------------------------

#[test]
fn patch_for_sensor() {
    let label: [u8; 8] = [0x00, 0x40, 0x00, 0x00, 0x02, b'P', b'S', 0xff];
    let mut payload = [0u8; 8 + 5 + 256 + 20];
    let mut flash = [0u8; 4096];
    let mut error: *mut GError = std::ptr::null_mut();
    let mut len: usize = 0;

    payload[..8].copy_from_slice(&label);
    payload[8] = 0x06;
    payload[9] = 0x02;
    payload[10] = 0x00;
    payload[11] = 0x00;
    payload[12] = 0x01;
    payload[13..13 + 256].fill(0x5a); // RSA signature
    payload[13 + 256..].fill(0xb0); // body

    // no cache entry: the patch as HP ships it
    flash.fill(0xff);
    let rsa = unsafe {
        vfs495_patch_for_sensor(
            payload.as_ptr(),
            payload.len(),
            flash.as_ptr(),
            flash.len(),
            &mut len,
            &mut error,
        )
    };
    assert!(error.is_null());
    assert_eq!(
        unsafe { std::slice::from_raw_parts(rsa, len) },
        &payload[8..]
    );

    // the label at a non-cache offset is not a cache entry: still the RSA
    // form
    flash[3000..3008].copy_from_slice(&label);
    flash[3008..3040].fill(0xee);
    let again = unsafe {
        vfs495_patch_for_sensor(
            payload.as_ptr(),
            payload.len(),
            flash.as_ptr(),
            flash.len(),
            &mut len,
            &mut error,
        )
    };
    assert!(error.is_null());
    assert_eq!(
        unsafe { std::slice::from_raw_parts(again, len) },
        &payload[8..]
    );
    unsafe { g_free(again as *mut c_void) };

    // with the entry in a cache slot: 06 02 00 20 00, the cached HMAC,
    // the body
    flash[3936..3944].copy_from_slice(&label);
    flash[3936 + 8..3936 + 8 + 32].fill(0xcc);
    let cached = unsafe {
        vfs495_patch_for_sensor(
            payload.as_ptr(),
            payload.len(),
            flash.as_ptr(),
            flash.len(),
            &mut len,
            &mut error,
        )
    };
    assert!(error.is_null());
    assert_eq!(len, 5 + 32 + 20);
    let cached_slice = unsafe { std::slice::from_raw_parts(cached, len) };
    assert_eq!(&cached_slice[..5], &[0x06, 0x02, 0x00, 0x20, 0x00]);
    assert_eq!(cached_slice[5], 0xcc);
    assert_eq!(cached_slice[5 + 31], 0xcc);
    assert_eq!(cached_slice[5 + 32], 0xb0);

    // not a signed patch
    payload[8] = 0x07;
    let bad = unsafe {
        vfs495_patch_for_sensor(
            payload.as_ptr(),
            payload.len(),
            flash.as_ptr(),
            flash.len(),
            &mut len,
            &mut error,
        )
    };
    assert!(bad.is_null());
    unsafe {
        assert_error(error, G_IO_ERROR_INVALID_DATA);
        free_error(error);
        g_free(rsa as *mut c_void);
        g_free(cached as *mut c_void);
    }
    let _ = VFS495_FLAG_FLASH_SIGNATURE;
    let _ = VFS495_KEY_FIELD_LEN;
}

// ---- beta diagnostics ----------------------------------------------------------

fn diag_dir_with_until(until: i64) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vfs495-diag-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("until"), format!("{until}\n")).unwrap();
    std::env::set_var("VFS495_DIAG_DIR", &dir);
    dir
}

fn remove_tree(path: &std::path::Path) {
    let _ = std::fs::remove_dir_all(path);
}

fn count_swipes(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit())
        })
        .count()
}

#[test]
fn diag_switch() {
    let _guard = global_guard();
    let now = unsafe { g_get_real_time() } / 1_000_000;
    let past = diag_dir_with_until(now - 1);
    assert!(unsafe { vfs495_diag_open() }.is_null()); // expired
    remove_tree(&past);
    assert!(unsafe { vfs495_diag_open() }.is_null()); // no folder: off
    let future = diag_dir_with_until(now + 3600);
    let d = unsafe { vfs495_diag_open() };
    assert!(!d.is_null());
    unsafe { vfs495_diag_unref(d) };
    remove_tree(&future);
    std::env::remove_var("VFS495_DIAG_DIR");
}

#[test]
fn diag_records() {
    let _guard = global_guard();
    use std::os::unix::fs::PermissionsExt;
    let dir = diag_dir_with_until(unsafe { g_get_real_time() } / 1_000_000 + 3600);
    let d = unsafe { vfs495_diag_open() };
    assert!(!d.is_null());
    let mut image = [0u8; VFS495_MAIN_WIDTH as usize * 2];
    image[0] = 7;
    let mut plain = [0u8; 272];
    plain[0] = 1;
    plain[1] = 0xfe;
    let mut w: Vfs495DiagSwipe = zeroed();
    w.action = c"verify".as_ptr();
    w.verdict = c"ok".as_ptr();
    w.error = c"a \"quoted\" message".as_ptr();
    w.lines = 2;
    unsafe {
        diag_event_text(d, "armed: waiting");
    }
    w.info.rows = 2;
    unsafe {
        vfs495_diag_swipe(d, &w, plain.as_ptr(), plain.len(), image.as_ptr(), 2);
    }

    let events_path = dir.join("events.log");
    let events = std::fs::read_to_string(&events_path).unwrap();
    assert!(events.contains("ms  armed: waiting\n"), "{events}");
    assert_eq!(
        std::fs::metadata(&events_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let swipe_dir = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .find(|e| {
            e.file_name()
                .to_string_lossy()
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit())
        })
        .map(|e| e.path())
        .expect("a swipe folder");
    assert!(swipe_dir.to_string_lossy().ends_with("-verify"));
    assert_eq!(
        std::fs::metadata(&swipe_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let json = std::fs::read_to_string(swipe_dir.join("swipe.json")).unwrap();
    assert!(json.contains("\"verdict\": \"ok\""), "{json}");
    assert!(
        json.contains("\"error\": \"a \\\"quoted\\\" message\""),
        "{json}"
    );
    assert!(json.contains("\"rows\": 2"), "{json}");
    let pgm = std::fs::read(swipe_dir.join("image.pgm")).unwrap();
    assert!(pgm.starts_with(b"P5\n200 2\n255\n"));
    assert_eq!(pgm.len(), "P5\n200 2\n255\n".len() + image.len());
    assert_eq!(
        std::fs::metadata(swipe_dir.join("image.pgm"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    unsafe { vfs495_diag_unref(d) };
    remove_tree(&dir);
    std::env::remove_var("VFS495_DIAG_DIR");
}

#[test]
fn diag_prune() {
    let _guard = global_guard();
    let dir = diag_dir_with_until(unsafe { g_get_real_time() } / 1_000_000 + 3600);
    let d = unsafe { vfs495_diag_open() };
    assert!(!d.is_null());
    let mut w: Vfs495DiagSwipe = zeroed();
    w.action = c"verify".as_ptr();
    w.verdict = c"ok".as_ptr();

    // things that are not our swipe folders must survive pruning: a
    // digit-named folder with a file in it, and a symlink with a
    // swipe-like name pointing at it
    let keep = dir.join("20200101-keep");
    let keep_file = keep.join("important.txt");
    let link = dir.join("20200101-000000.000-verify");
    std::fs::create_dir(&keep).unwrap();
    std::fs::write(&keep_file, "keep me").unwrap();
    std::os::unix::fs::symlink(&keep, &link).unwrap();
    for _ in 0..VFS495_DIAG_MAX_SWIPES + 5 {
        unsafe { vfs495_diag_swipe(d, &w, std::ptr::null(), 0, std::ptr::null(), 0) };
    }
    assert!(keep_file.exists());
    assert!(std::fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(count_swipes(&dir), VFS495_DIAG_MAX_SWIPES + 2); // + keep folder and link
    unsafe { vfs495_diag_unref(d) };
    remove_tree(&dir);
    std::env::remove_var("VFS495_DIAG_DIR");
}
