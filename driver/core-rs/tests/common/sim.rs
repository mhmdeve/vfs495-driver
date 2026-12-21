//! A simulated VFS495: synthetic fingers swiped over the sensor's two
//! sensing lines, as scan lines and as the encrypted frame stream the
//! sensor sends. No recorded data, so the tests built on it can be
//! published and run anywhere. Rust port of tests/vfs495-sim.c; the
//! GRand draws and arithmetic order are identical, so a seed produces
//! the same finger and swipe as the C simulator.
//!
//! The model follows the README: 264-pixel lines, the main line in
//! columns 0-199 (ridges dark), an auxiliary line in columns 200-263 with
//! inverted polarity over main columns 68-131 that sits LINE_DISTANCE (8)
//! pixels ahead in the swipe direction, so a ridge reaches the main line
//! 8 / speed lines after the aux line. Pixel levels and noise are those
//! of recorded scans: about 122 without a finger, ridges and valleys
//! about 70 either side of 127 under one.

#![allow(dead_code)]

use std::ffi::{c_int, c_uint, c_void};

use vfs495_core::{GByteArray, VFS495_LINE_WIDTH, VFS495_MAIN_WIDTH};

pub const SIM_FINGER_WIDTH: usize = VFS495_MAIN_WIDTH as usize;
/// main column under aux pixel 0
pub const SIM_AUX_OVER: usize = 68;
pub const SIM_LINE_DISTANCE: f64 = 8.0;

const RIDGE_PERIOD: f64 = 9.0; // pixels, about 0.45 mm at the sensor's resolution
const FRAME: usize = 272;
const HEADER: usize = 8;

// ---- GRand / GByteArray / EVP FFI ------------------------------------------

#[repr(C)]
struct GRand {
    _private: [u8; 0],
}
#[repr(C)]
struct EVP_CIPHER {
    _private: [u8; 0],
}
#[repr(C)]
struct EVP_CIPHER_CTX {
    _private: [u8; 0],
}

extern "C" {
    fn g_rand_new_with_seed(seed: u32) -> *mut GRand;
    fn g_rand_free(rand: *mut GRand);
    fn g_rand_double(rand: *mut GRand) -> f64;
    fn g_rand_double_range(rand: *mut GRand, begin: f64, end: f64) -> f64;
    fn g_rand_int_range(rand: *mut GRand, begin: c_int, end: c_int) -> c_int;

    fn g_byte_array_new() -> *mut GByteArray;
    fn g_byte_array_sized_new(reserved_size: c_uint) -> *mut GByteArray;
    fn g_byte_array_append(array: *mut GByteArray, data: *const u8, len: c_uint)
        -> *mut GByteArray;
    fn g_byte_array_set_size(array: *mut GByteArray, length: c_uint) -> *mut GByteArray;
    fn g_byte_array_unref(array: *mut GByteArray) -> c_int;
    fn g_byte_array_prepend(
        array: *mut GByteArray,
        data: *const u8,
        len: c_uint,
    ) -> *mut GByteArray;

    fn EVP_aes_256_cbc() -> *const EVP_CIPHER;
    fn EVP_CIPHER_CTX_new() -> *mut EVP_CIPHER_CTX;
    fn EVP_CIPHER_CTX_free(ctx: *mut EVP_CIPHER_CTX);
    fn EVP_CIPHER_CTX_set_padding(ctx: *mut EVP_CIPHER_CTX, padding: c_int) -> c_int;
    fn EVP_EncryptInit_ex(
        ctx: *mut EVP_CIPHER_CTX,
        cipher: *const EVP_CIPHER,
        engine: *mut c_void,
        key: *const u8,
        iv: *const u8,
    ) -> c_int;
    fn EVP_EncryptUpdate(
        ctx: *mut EVP_CIPHER_CTX,
        out: *mut u8,
        out_len: *mut c_int,
        in_: *const u8,
        in_len: c_int,
    ) -> c_int;
}

/// Owning wrapper for the GByteArrays the simulator hands to tests.
pub struct ByteArray(pub *mut GByteArray);

impl ByteArray {
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts((*self.0).data, (*self.0).len as usize) }
    }
    pub fn len(&self) -> usize {
        unsafe { (*self.0).len as usize }
    }
    pub fn data(&self) -> *mut u8 {
        unsafe { (*self.0).data }
    }
    pub fn set_size(&mut self, len: usize) {
        unsafe { g_byte_array_set_size(self.0, len as c_uint) };
    }
    pub fn prepend(&mut self, data: &[u8]) {
        unsafe { g_byte_array_prepend(self.0, data.as_ptr(), data.len() as c_uint) };
    }
    pub fn append(&mut self, data: &[u8]) {
        unsafe { g_byte_array_append(self.0, data.as_ptr(), data.len() as c_uint) };
    }
}

impl Drop for ByteArray {
    fn drop(&mut self) {
        unsafe { g_byte_array_unref(self.0) };
    }
}

pub struct Rand(*mut GRand);

impl Rand {
    pub fn new(seed: u32) -> Rand {
        Rand(unsafe { g_rand_new_with_seed(seed) })
    }
    pub fn int_range(&mut self, begin: c_int, end: c_int) -> c_int {
        unsafe { g_rand_int_range(self.0, begin, end) }
    }
}

impl Drop for Rand {
    fn drop(&mut self) {
        unsafe { g_rand_free(self.0) };
    }
}

fn gauss(r: *mut GRand) -> f64 {
    let u = unsafe { g_rand_double_range(r, 1e-12, 1.0) };
    let v = unsafe { g_rand_double(r) };
    (-2.0 * u.ln()).sqrt() * (2.0 * std::f64::consts::PI * v).cos()
}

/// Smooth random field: a sum of waves with wavelengths from min_wl to
/// max_wl pixels.
struct Waves {
    a: [f64; 12],
    fx: [f64; 12],
    fy: [f64; 12],
    p: [f64; 12],
}

impl Waves {
    fn new(r: *mut GRand, amplitude: f64, min_wl: f64, max_wl: f64) -> Waves {
        let mut w = Waves {
            a: [0.0; 12],
            fx: [0.0; 12],
            fy: [0.0; 12],
            p: [0.0; 12],
        };
        for k in 0..12 {
            let wl = unsafe { g_rand_double_range(r, min_wl, max_wl) };
            let angle = unsafe { g_rand_double_range(r, 0.0, std::f64::consts::PI) };
            w.a[k] = amplitude * unsafe { g_rand_double_range(r, 0.5, 1.0) } / 12f64.sqrt();
            w.fx[k] = 2.0 * std::f64::consts::PI / wl * angle.cos();
            w.fy[k] = 2.0 * std::f64::consts::PI / wl * angle.sin();
            w.p[k] = unsafe { g_rand_double_range(r, 0.0, 2.0 * std::f64::consts::PI) };
        }
        w
    }

    fn at(&self, x: f64, y: f64) -> f64 {
        let mut v = 0.0;
        for k in 0..12 {
            v += self.a[k] * (self.fx[k] * x + self.fy[k] * y + self.p[k]).sin();
        }
        v
    }
}

/// A fingertip print, SIM_FINGER_WIDTH x height, 0 = ridge .. 255 =
/// valley; contact[] says how firmly each pixel touches (0 = outside the
/// finger).
pub struct SimFinger {
    pub height: usize,
    pub ridges: Vec<u8>,
    pub contact: Vec<f32>,
}

pub fn sim_finger_new(seed: u32, height: usize) -> SimFinger {
    let r = Rand::new(seed);
    let cx = 100.0 + unsafe { g_rand_double_range(r.0, -15.0, 15.0) };
    let cy = height as f64 * unsafe { g_rand_double_range(r.0, 0.4, 0.55) };
    // real ridges are not evenly spaced: they bend, widen and narrow, and
    // fade in places
    let bend = Waves::new(r.0, 6.0, 40.0, 160.0);
    let spacing = Waves::new(r.0, 0.12, 60.0, 240.0);
    let depth = Waves::new(r.0, 0.35, 15.0, 60.0);
    let mut f = SimFinger {
        height,
        ridges: vec![0; SIM_FINGER_WIDTH * height],
        contact: vec![0.0; SIM_FINGER_WIDTH * height],
    };
    for y in 0..height {
        for x in 0..SIM_FINGER_WIDTH {
            // a whorl around (cx, cy)
            let d = (x as f64 - cx).hypot((y as f64 - cy) * 0.8) + bend.at(x as f64, y as f64);
            let period = RIDGE_PERIOD * (1.0 + spacing.at(x as f64, y as f64));
            let contrast = (1.0 + depth.at(x as f64, y as f64)).clamp(0.2, 1.0);
            let i = y * SIM_FINGER_WIDTH + x;
            f.ridges[i] = (127.5
                + 127.5 * contrast * (2.0 * std::f64::consts::PI * d / period).cos())
            .round() as u8;
            // the fingertip pressed flat: a rounded rectangle wider than
            // the sensor
            let e = ((x as f64 - 100.0) / 150.0).powi(4)
                + ((y as f64 - height as f64 / 2.0) / (height as f64 / 2.0)).powi(4);
            f.contact[i] = ((1.0 - e) * 4.0).clamp(0.0, 1.0) as f32;
        }
    }
    f
}

#[derive(Clone, Copy)]
pub struct SimSwipe {
    pub seed: u32,        // noise
    pub speed_start: f64, // finger travel in pixels per line, at the start and at the end
    pub speed_end: f64,
    pub start_row: f64,    // finger row under the main line at the start
    pub travel: f64,       // pixels of finger that pass the main line
    pub rest_lines: c_int, // lines the finger rests before it moves
    pub tail_lines: c_int, // lines after the finger has left
    pub left: c_int,       // sensor columns the finger covers, [left, right)
    pub right: c_int,
    pub dead_column: c_int, // a column stuck at 0, or -1
    pub noise: f64,         // standard deviation of pixel noise
}

/// A normal swipe of a 600-row finger: 0.3 px per line over 560 pixels,
/// centred, mild noise, and 1200 lines after the finger has left (the
/// sensor streams on for about that long).
pub fn sim_swipe_default() -> SimSwipe {
    SimSwipe {
        seed: 1,
        speed_start: 0.3,
        speed_end: 0.3,
        start_row: 20.0,
        travel: 560.0,
        rest_lines: 0,
        tail_lines: 1200,
        left: 0,
        right: VFS495_MAIN_WIDTH,
        dead_column: -1,
        noise: 4.0,
    }
}

/// The sensor's reading at finger position (column x, row y): ridge
/// levels under the finger, the column's own level without one.
fn sense(f: &SimFinger, s: &SimSwipe, x: c_int, y: f64, base: f64) -> f64 {
    let y0 = y.floor() as c_int;
    let fy = y - y0 as f64;
    let mut ridge = 0.0;
    let mut contact = 0.0;
    if x < s.left || x >= s.right || y0 < 0 || y0 + 1 >= f.height as c_int {
        return base;
    }
    for k in 0..2 {
        let i = (y0 + k) as usize * SIM_FINGER_WIDTH + x as usize;
        let w = if k != 0 { fy } else { 1.0 - fy };
        ridge += w * f.ridges[i] as f64;
        contact += w * f.contact[i] as f64;
    }
    base + contact * (127.0 + 0.55 * (ridge - 127.5) - base)
}

fn pixel(v: f64) -> u8 {
    v.round().clamp(0.0, 255.0) as u8
}

/// The scan lines of a swipe: n_lines x VFS495_LINE_WIDTH pixels in image
/// column order.
pub fn sim_swipe_lines(f: &SimFinger, s: &SimSwipe) -> (Vec<u8>, c_int) {
    let r = Rand::new(s.seed);
    let mut out: Vec<u8> = Vec::new();
    let mut base = [0.0f64; VFS495_LINE_WIDTH as usize];
    let y0 = s.start_row;
    let mut y = y0;
    let mut tail = 0;
    for c in base.iter_mut() {
        *c = 122.0 + 8.0 * gauss(r.0);
    }
    let mut t = 0;
    loop {
        let mut line = [0u8; VFS495_LINE_WIDTH as usize];
        let gone = y - y0 >= s.travel;
        if gone {
            tail += 1;
            if tail > s.tail_lines {
                break;
            }
        }
        for c in 0..VFS495_MAIN_WIDTH {
            line[c as usize] = if c == s.dead_column {
                0
            } else {
                pixel(if gone {
                    base[c as usize] + s.noise * gauss(r.0)
                } else {
                    sense(f, s, c, y, base[c as usize]) + s.noise * gauss(r.0)
                })
            };
        }
        for k in 0..(VFS495_LINE_WIDTH - VFS495_MAIN_WIDTH) as usize {
            let c = VFS495_MAIN_WIDTH as usize + k;
            let v = if gone {
                base[c]
            } else {
                sense(
                    f,
                    s,
                    (SIM_AUX_OVER + k) as c_int,
                    y + SIM_LINE_DISTANCE,
                    base[c],
                )
            };
            line[c] = pixel(255.0 - v + s.noise * gauss(r.0));
        }
        out.extend_from_slice(&line);
        if t >= s.rest_lines && !gone {
            let p = (y - y0) / s.travel;
            y += s.speed_start + p * (s.speed_end - s.speed_start);
        }
        t += 1;
    }
    let n = (out.len() / VFS495_LINE_WIDTH as usize) as c_int;
    (out, n)
}

/// A column table like the sensor's (README finding 25): sensor column i
/// -> image column.
pub fn sim_descramble_table() -> [u16; VFS495_LINE_WIDTH as usize] {
    let mut t = [0u16; VFS495_LINE_WIDTH as usize];
    for (i, slot) in t.iter_mut().enumerate() {
        *slot = match i {
            0..=199 => (199 - i) as u16,
            200..=241 => (262 - (i - 200)) as u16,
            242 => 263,
            _ => (220 - (i - 243)) as u16,
        };
    }
    t
}

/// The decrypted stream the sensor would send for these lines: 272-byte
/// frames (01 fe, u16 sequence number, 4 bytes, 264 pixels in sensor
/// column order) and a final status frame. Frames listed in drop[] (by
/// line index) are left out.
pub fn sim_frames(
    lines: &[u8],
    n_lines: c_int,
    descramble: &[u16; VFS495_LINE_WIDTH as usize],
    drop: &[c_int],
) -> ByteArray {
    let out = ByteArray(unsafe { g_byte_array_new() });
    let mut frame = [0u8; FRAME];
    for t in 0..n_lines {
        if drop.contains(&t) {
            continue;
        }
        frame[..HEADER].fill(0);
        frame[0] = 0x01;
        frame[1] = 0xfe;
        frame[2] = t as u8;
        frame[3] = (t >> 8) as u8;
        for k in 0..VFS495_LINE_WIDTH as usize {
            frame[HEADER + k] =
                lines[t as usize * VFS495_LINE_WIDTH as usize + descramble[k] as usize];
        }
        unsafe { g_byte_array_append(out.0, frame.as_ptr(), FRAME as c_uint) };
    }
    // the status frame that ends every recorded stream
    frame.fill(0);
    frame[0] = 0x01;
    frame[1] = 0x01;
    frame[3] = 0x14;
    unsafe { g_byte_array_append(out.0, frame.as_ptr(), FRAME as c_uint) };
    out
}

/// AES-256-CBC, as the sensor encrypts the stream with the key the host
/// chose when arming.
pub fn sim_encrypt(plain: &ByteArray, key: &[u8; 32], iv: &[u8; 16]) -> ByteArray {
    let out = ByteArray(unsafe { g_byte_array_sized_new(plain.len() as c_uint) });
    let ctx = unsafe { EVP_CIPHER_CTX_new() };
    let mut n: c_int = 0;
    assert_eq!(plain.len() % 16, 0);
    unsafe {
        g_byte_array_set_size(out.0, plain.len() as c_uint);
        assert_ne!(
            EVP_EncryptInit_ex(
                ctx,
                EVP_aes_256_cbc(),
                std::ptr::null_mut(),
                key.as_ptr(),
                iv.as_ptr()
            ),
            0
        );
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        assert!(
            EVP_EncryptUpdate(
                ctx,
                (*out.0).data,
                &mut n,
                (*plain.0).data,
                plain.len() as c_int
            ) != 0
                && n == plain.len() as c_int
        );
        EVP_CIPHER_CTX_free(ctx);
    }
    out
}

/// Normalised cross-correlation of image rows r0..r0+n-1 with finger rows
/// from y0 on.
fn ncc(f: &SimFinger, image: &[u8], r0: usize, n: usize, y0: usize) -> f64 {
    let (mut sa, mut sb, mut saa, mut sbb, mut sab) = (0.0, 0.0, 0.0, 0.0, 0.0);
    let mut count: c_int = 0;
    for r in 0..n {
        for x in 10..SIM_FINGER_WIDTH - 10 {
            let i = (y0 + r) * SIM_FINGER_WIDTH + x;
            let a = image[(r0 + r) * VFS495_MAIN_WIDTH as usize + x] as f64;
            let b = f.ridges[i] as f64;
            if f.contact[i] < 0.5 {
                continue;
            }
            sa += a;
            sb += b;
            saa += a * a;
            sbb += b * b;
            sab += a * b;
            count += 1;
        }
    }
    if count < (n * (SIM_FINGER_WIDTH - 20) / 2) as c_int {
        return -1.0;
    }
    let cov = sab - sa * sb / count as f64;
    let va = saa - sa * sa / count as f64;
    let vb = sbb - sb * sb / count as f64;
    cov / ((va * vb).sqrt() + 1e-9)
}

#[derive(Clone, Copy)]
pub struct SimMatch {
    pub correlation: f64,
    pub scale: f64,
}

/// How well a stitched image (VFS495_MAIN_WIDTH x rows) reproduces the
/// finger: blocks of rows are each placed where they correlate best with
/// the finger's ridges. correlation is their mean normalised
/// cross-correlation, scale the finger rows per image row from a line
/// through the placements (1 when the stitcher measured the speed right).
pub fn sim_match(f: &SimFinger, image: &[u8], rows: c_int) -> SimMatch {
    let block = 48usize;
    let (mut sum, mut sx, mut sy, mut sxx, mut sxy) = (0.0, 0.0, 0.0, 0.0, 0.0);
    let mut blocks = 0;
    let mut m = SimMatch {
        correlation: -1.0,
        scale: 0.0,
    };
    let mut r0 = 0usize;
    while r0 + block <= rows as usize {
        let mut best = -1.0;
        let mut at = 0usize;
        let mut y0 = 0usize;
        while y0 + block <= f.height {
            let c = ncc(f, image, r0, block, y0);
            if c > best {
                best = c;
                at = y0;
            }
            y0 += 1;
        }
        if best >= 0.0 {
            sum += best;
            sx += r0 as f64;
            sy += at as f64;
            sxx += (r0 * r0) as f64;
            sxy += (r0 * at) as f64;
            blocks += 1;
        }
        r0 += block;
    }
    if blocks < 2 {
        return m;
    }
    m.correlation = sum / blocks as f64;
    m.scale = (blocks as f64 * sxy - sx * sy) / (blocks as f64 * sxx - sx * sx);
    m
}
