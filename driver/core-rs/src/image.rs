//! Port of `vfs495-image.c`: swipe stream decoding (AES-256-CBC, 272-byte
//! frames, column descramble), the incremental decoder and finger-off
//! detection.
//!
//! The 8 MB stream cap, the frame scan (stray bytes, sequence gaps), the
//! incremental decoder's resumed scan and the finger-off thresholds are
//! identical to the C code. Decryption is OpenSSL EVP through FFI, and the
//! plain/lines buffers are real `GByteArray`s, so empty-stream behaviour
//! (a NULL data pointer) matches too.
//!
//! One hardening difference: a descramble entry outside the line is ignored
//! instead of writing outside the line buffer (the C parser that produces
//! the table already refuses such tables).

use std::ffi::{c_int, c_void};

use crate::{
    bzero, g_byte_array_append, g_byte_array_free, g_byte_array_new, g_byte_array_set_size,
    g_byte_array_unref, g_free, g_log, g_malloc, g_malloc0, gboolean, gsize, guint, guint16,
    guint8, set_error_literal, GByteArray, GError, FALSE, G_IO_ERROR_FAILED,
    G_IO_ERROR_INVALID_DATA, G_LOG_LEVEL_DEBUG, TRUE, VFS495_LINE_WIDTH, VFS495_MAIN_WIDTH,
    VFS495_OFF_MAX_TAIL, VFS495_OFF_MIN_LINES, VFS495_OFF_MIN_TAIL, VFS495_OFF_SMOOTH,
    VFS495_STREAM_MAX_BYTES,
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Vfs495DecodeInfo {
    pub frames: guint,
    pub gaps: guint,  // breaks in the frame sequence numbers: frames lost on the way
    pub stray: guint, // bytes outside frames
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Vfs495FingerOff {
    pub ring: [f64; VFS495_OFF_SMOOTH as usize],
    pub sum: f64,
    pub lines: c_int,
    pub peak: f64,
    pub floor: f64,
    pub low_since: c_int, // first line of the current run of no-finger lines, or -1
    pub off_at: c_int,    // the line where the finger left, once reported
}

// ---- OpenSSL EVP (libcrypto) ----------------------------------------------

#[repr(C)]
struct EVP_CIPHER {
    _private: [u8; 0],
}
#[repr(C)]
struct EVP_CIPHER_CTX {
    _private: [u8; 0],
}

extern "C" {
    fn EVP_aes_256_cbc() -> *const EVP_CIPHER;
    fn EVP_CIPHER_CTX_new() -> *mut EVP_CIPHER_CTX;
    fn EVP_CIPHER_CTX_free(ctx: *mut EVP_CIPHER_CTX);
    fn EVP_CIPHER_CTX_set_padding(ctx: *mut EVP_CIPHER_CTX, padding: c_int) -> c_int;
    fn EVP_DecryptInit_ex(
        ctx: *mut EVP_CIPHER_CTX,
        cipher: *const EVP_CIPHER,
        engine: *mut c_void,
        key: *const guint8,
        iv: *const guint8,
    ) -> c_int;
    fn EVP_DecryptUpdate(
        ctx: *mut EVP_CIPHER_CTX,
        out: *mut guint8,
        out_len: *mut c_int,
        in_: *const guint8,
        in_len: c_int,
    ) -> c_int;
}

const FRAME: gsize = 272;
const HEADER: gsize = 8;

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_frames_to_lines(
    plain: *const guint8,
    len: gsize,
    descramble: *const guint16,
    n_lines: *mut c_int,
    info: *mut Vfs495DecodeInfo,
) -> *mut guint8 {
    let lines = unsafe { g_byte_array_new() };
    let mut frames: guint = 0;
    let mut gaps: guint = 0;
    let mut stray: guint = 0;
    let mut last_seq: guint16 = 0;
    let mut i: gsize = 0;

    while i + FRAME <= len {
        if unsafe { *plain.add(i) } == 0x01 && unsafe { *plain.add(i + 1) } == 0xfe {
            let mut line = [0 as guint8; VFS495_LINE_WIDTH as usize];
            let seq =
                unsafe { (*plain.add(i + 2) as guint16) | ((*plain.add(i + 3) as guint16) << 8) };
            if frames > 0 && seq != last_seq.wrapping_add(1) {
                gaps += 1;
            }
            frames += 1;
            last_seq = seq;
            for k in 0..VFS495_LINE_WIDTH as usize {
                let col = unsafe { *descramble.add(k) } as usize;
                if col < VFS495_LINE_WIDTH as usize {
                    line[col] = unsafe { *plain.add(i + HEADER + k) };
                }
            }
            unsafe { g_byte_array_append(lines, line.as_ptr(), VFS495_LINE_WIDTH as guint) };
            i += FRAME;
        } else {
            i += 1;
            stray += 1;
        }
    }
    unsafe {
        g_log(
            std::ptr::null(),
            G_LOG_LEVEL_DEBUG, // as g_debug()
            c"decoded %u frames, %u sequence gaps, %u stray bytes".as_ptr(),
            frames,
            gaps,
            stray,
        );
        if !info.is_null() {
            *info = Vfs495DecodeInfo {
                frames,
                gaps,
                stray,
            };
        }
        *n_lines = ((*lines).len / VFS495_LINE_WIDTH as guint) as c_int;
        g_byte_array_free(lines, FALSE)
    }
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_decrypt_stream(
    stream: *const guint8,
    len: gsize,
    key: *const guint8,
    iv: *const guint8,
    plain_len: *mut gsize,
    error: *mut *mut GError,
) -> *mut guint8 {
    let usable = len - len % 16;
    if len > VFS495_STREAM_MAX_BYTES {
        unsafe {
            set_error_literal(error, G_IO_ERROR_INVALID_DATA, b"image stream too long\0");
        }
        return std::ptr::null_mut();
    }
    let plain = unsafe { g_malloc(usable + 16) } as *mut guint8;
    let ctx = unsafe { EVP_CIPHER_CTX_new() };
    let mut out_len: c_int = 0;
    let ok = !ctx.is_null()
        && unsafe { EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), std::ptr::null_mut(), key, iv) }
            != 0
        && unsafe { EVP_CIPHER_CTX_set_padding(ctx, 0) } != 0
        && unsafe { EVP_DecryptUpdate(ctx, plain, &mut out_len, stream, usable as c_int) } != 0;
    unsafe { EVP_CIPHER_CTX_free(ctx) };
    if !ok {
        unsafe {
            g_free(plain as *mut c_void);
            set_error_literal(error, G_IO_ERROR_FAILED, b"image decryption failed\0");
        }
        return std::ptr::null_mut();
    }
    unsafe { *plain_len = out_len as gsize };
    plain
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_decode_stream(
    stream: *const guint8,
    len: gsize,
    key: *const guint8,
    iv: *const guint8,
    descramble: *const guint16,
    n_lines: *mut c_int,
    info: *mut Vfs495DecodeInfo,
    error: *mut *mut GError,
) -> *mut guint8 {
    let mut plain_len: gsize = 0;
    let plain = unsafe { vfs495_decrypt_stream(stream, len, key, iv, &mut plain_len, error) };
    if plain.is_null() {
        return std::ptr::null_mut();
    }
    let lines = unsafe { vfs495_frames_to_lines(plain, plain_len, descramble, n_lines, info) };
    unsafe { g_free(plain as *mut c_void) };
    lines
}

// ---- incremental decoding --------------------------------------------------

/// Opaque in the header (`typedef struct _Vfs495StreamDecoder`).
#[repr(C)]
pub struct Vfs495StreamDecoder {
    ctx: *mut EVP_CIPHER_CTX,
    descramble: [guint16; VFS495_LINE_WIDTH as usize],
    plain: *mut GByteArray,
    lines: *mut GByteArray,
    pos: gsize, // next byte of plain to scan for frames
    frames: guint,
    last_seq: guint16,
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_stream_decoder_new(
    key: *const guint8,
    iv: *const guint8,
    descramble: *const guint16,
) -> *mut Vfs495StreamDecoder {
    let d = unsafe { g_malloc0(std::mem::size_of::<Vfs495StreamDecoder>()) }
        as *mut Vfs495StreamDecoder;
    unsafe {
        (*d).ctx = EVP_CIPHER_CTX_new();
        if (*d).ctx.is_null()
            || EVP_DecryptInit_ex((*d).ctx, EVP_aes_256_cbc(), std::ptr::null_mut(), key, iv) == 0
            || EVP_CIPHER_CTX_set_padding((*d).ctx, 0) == 0
        {
            vfs495_stream_decoder_free(d);
            return std::ptr::null_mut();
        }
        std::ptr::copy_nonoverlapping(
            descramble,
            (*d).descramble.as_mut_ptr(),
            VFS495_LINE_WIDTH as usize,
        );
        (*d).plain = g_byte_array_new();
        (*d).lines = g_byte_array_new();
    }
    d
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_stream_decoder_free(d: *mut Vfs495StreamDecoder) {
    if d.is_null() {
        return;
    }
    unsafe {
        EVP_CIPHER_CTX_free((*d).ctx);
        if !(*d).plain.is_null() {
            bzero(
                (*(*d).plain).data as *mut c_void,
                (*(*d).plain).len as gsize,
            );
            g_byte_array_unref((*d).plain);
        }
        if !(*d).lines.is_null() {
            bzero(
                (*(*d).lines).data as *mut c_void,
                (*(*d).lines).len as gsize,
            );
            g_byte_array_unref((*d).lines);
        }
        g_free(d as *mut c_void);
    }
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_stream_decoder_push(
    d: *mut Vfs495StreamDecoder,
    data: *const guint8,
    len: gsize,
    error: *mut *mut GError,
) -> c_int {
    let old_len: guint = unsafe { (*(*d).plain).len };
    let mut out_len: c_int = 0;
    let mut added: c_int = 0;

    if len > VFS495_STREAM_MAX_BYTES || old_len as gsize + len > VFS495_STREAM_MAX_BYTES {
        unsafe { set_error_literal(error, G_IO_ERROR_INVALID_DATA, b"image stream too long\0") };
        return -1;
    }
    // CBC: the context keeps the chaining block and any partial block between calls
    unsafe { g_byte_array_set_size((*d).plain, old_len + len as guint + 16) };
    if unsafe {
        EVP_DecryptUpdate(
            (*d).ctx,
            (*(*d).plain).data.add(old_len as usize),
            &mut out_len,
            data,
            len as c_int,
        )
    } == 0
    {
        unsafe {
            g_byte_array_set_size((*d).plain, old_len);
            set_error_literal(error, G_IO_ERROR_FAILED, b"image decryption failed\0");
        }
        return -1;
    }
    unsafe { g_byte_array_set_size((*d).plain, old_len + out_len as guint) };

    // the scan of vfs495_frames_to_lines, resumed: a decision at pos needs pos + FRAME bytes
    while unsafe { (*d).pos + FRAME <= (*(*d).plain).len as gsize } {
        let p = unsafe { (*(*d).plain).data.add((*d).pos) };
        if unsafe { *p } == 0x01 && unsafe { *p.add(1) } == 0xfe {
            let mut line = [0 as guint8; VFS495_LINE_WIDTH as usize];
            let seq = unsafe { (*p.add(2) as guint16) | ((*p.add(3) as guint16) << 8) };
            unsafe {
                (*d).frames += 1;
                (*d).last_seq = seq;
                for k in 0..VFS495_LINE_WIDTH as usize {
                    let col = (*d).descramble[k] as usize;
                    if col < VFS495_LINE_WIDTH as usize {
                        line[col] = *p.add(HEADER + k);
                    }
                }
                g_byte_array_append((*d).lines, line.as_ptr(), VFS495_LINE_WIDTH as guint);
                (*d).pos += FRAME;
            }
            added += 1;
        } else {
            unsafe { (*d).pos += 1 };
        }
    }
    added
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_stream_decoder_lines(
    d: *mut Vfs495StreamDecoder,
    n_lines: *mut c_int,
) -> *const guint8 {
    unsafe {
        *n_lines = ((*(*d).lines).len / VFS495_LINE_WIDTH as guint) as c_int;
        (*(*d).lines).data
    }
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_stream_decoder_plain(
    d: *mut Vfs495StreamDecoder,
    len: *mut gsize,
) -> *const guint8 {
    unsafe {
        *len = (*(*d).plain).len as gsize;
        (*(*d).plain).data
    }
}

// ---- finger-off detection --------------------------------------------------

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_finger_off_init(f: *mut Vfs495FingerOff) {
    unsafe {
        std::ptr::write_bytes(f, 0, 1);
        (*f).low_since = -1;
        (*f).off_at = -1;
    }
}

/// how much a line varies: the standard deviation of its main pixels. Without
/// a finger the line is flat apart from the column pattern and noise; under
/// any part of a finger, ridges, valleys and the varying contact spread it
/// far wider. (A high-pass at ridge scale is not enough: patches of weak
/// ridges fall to the no-finger level.)
unsafe fn ridge_energy(line: *const guint8) -> f64 {
    let mut s: guint = 0;
    let mut s2: guint = 0;
    for c in 0..VFS495_MAIN_WIDTH as usize {
        let v = unsafe { *line.add(c) } as guint;
        s += v;
        s2 += v * v;
    }
    let mean = s as f64 / VFS495_MAIN_WIDTH as f64;
    (s2 as f64 / VFS495_MAIN_WIDTH as f64 - mean * mean)
        .max(0.0)
        .sqrt()
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_finger_off_push(
    f: *mut Vfs495FingerOff,
    line: *const guint8,
) -> gboolean {
    let i: c_int = unsafe { (*f).lines };
    unsafe { (*f).lines += 1 };
    let slot = (i % VFS495_OFF_SMOOTH) as usize;
    let e = unsafe { ridge_energy(line) };

    unsafe {
        (*f).sum += e - (*f).ring[slot];
        (*f).ring[slot] = e;
        if (*f).off_at >= 0 {
            return TRUE;
        }
        if (*f).lines < VFS495_OFF_SMOOTH {
            return FALSE;
        }
        let smooth = (*f).sum / VFS495_OFF_SMOOTH as f64;
        if (*f).lines == VFS495_OFF_SMOOTH {
            (*f).peak = smooth;
            (*f).floor = smooth;
        }
        (*f).peak = (*f).peak.max(smooth);
        (*f).floor = (*f).floor.min(smooth);

        // a finger must have been there: ridges well above the level without one
        let thr = (*f).floor + 0.1 * ((*f).peak - (*f).floor);
        /* Do not require the finger energy to be twice the no-finger level. On some VFS495
         * units the fixed column pattern keeps the raw line deviation relatively high even with
         * no finger, so a real swipe can have a clear, sustained drop without a 2:1 ratio.
         * The absolute contrast floor and the long low-energy tail still reject flat/noisy streams. */
        if (*f).peak - (*f).floor < 3.0 || smooth >= thr {
            (*f).low_since = -1;
            return FALSE;
        }
        if (*f).low_since < 0 {
            (*f).low_since = i;
        }
        let tail = ((*f).low_since / 4).clamp(VFS495_OFF_MIN_TAIL, VFS495_OFF_MAX_TAIL);
        if i + 1 - (*f).low_since < tail || (*f).lines < VFS495_OFF_MIN_LINES {
            return FALSE;
        }
        (*f).off_at = (*f).low_since;
        TRUE
    }
}
