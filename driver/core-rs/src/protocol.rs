//! Port of `vfs495-protocol.c`: the Validity SSLv3 record layer and
//! handshake steps, without I/O.
//!
//! Crypto is OpenSSL libcrypto through direct FFI, called in the same order
//! as the C code: EVP digests for the SSLv3 PRF/Finished/record MAC,
//! AES-256-CBC with no padding and the last ciphertext block as the next IV,
//! `RAND_bytes`, and raw RSA (PKCS#1 v1.5 padding built here so the padding
//! bytes come from `vfs495_random`, keeping deterministic replay exact).
//!
//! Preserved exactly: the Finished/MAC checks (a record only moves the IV
//! and sequence number once its MAC verifies; sealing advances the sequence
//! number before encryption, as in C), the ServerHello shape checks, the
//! reply record bounds, the patch cache-slot search (four 40-byte entries at
//! the end of the 4096-byte flash block, nowhere else), and all error
//! messages. The one difference: an RSA message too long for the padding is
//! refused instead of writing past the encoded-message buffer; the only
//! caller passes the 48-byte pre-master secret.

use std::ffi::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{
    bzero, g_byte_array_append, g_byte_array_new, g_byte_array_set_size, g_byte_array_sized_new,
    g_byte_array_unref, g_bytes_get_data, g_free, g_io_error_quark, g_log, g_malloc, g_memdup2,
    g_set_error, gboolean, gsize, guint64, guint8, set_error_literal, GByteArray, GBytes, GError,
    BN_ULONG, FALSE, G_IO_ERROR_FAILED, G_IO_ERROR_INVALID_DATA, G_LOG_LEVEL_DEBUG, TRUE,
    VFS495_REPLY_MAX, VFS495_RSA_LEN,
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Vfs495Direction {
    pub mac_key: [guint8; 20],
    pub key: [guint8; 32],
    pub iv: [guint8; 16],
    pub seq: guint64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Vfs495Crypto {
    pub client: Vfs495Direction,
    pub server: Vfs495Direction,
    // handshake state, cleared once the session is up
    pub client_random: [guint8; 32],
    pub premaster: [guint8; 48],
    pub hello: *mut GByteArray, // ClientHello handshake message, for the Finished hash
}

const RSA_LEN: usize = VFS495_RSA_LEN as usize;

// ---- OpenSSL libcrypto FFI --------------------------------------------------

#[repr(C)]
struct EVP_MD {
    _private: [u8; 0],
}
#[repr(C)]
struct EVP_MD_CTX {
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
#[repr(C)]
struct BIGNUM {
    _private: [u8; 0],
}
#[repr(C)]
struct OSSL_PARAM_BLD {
    _private: [u8; 0],
}
#[repr(C)]
struct OSSL_PARAM {
    _private: [u8; 0],
}
#[repr(C)]
struct EVP_PKEY {
    _private: [u8; 0],
}
#[repr(C)]
struct EVP_PKEY_CTX {
    _private: [u8; 0],
}

// EVP_PKEY_PUBLIC_KEY = OSSL_KEYMGMT_SELECT_ALL_PARAMETERS (0x04 | 0x80)
//                     | OSSL_KEYMGMT_SELECT_PUBLIC_KEY (0x02)
const EVP_PKEY_PUBLIC_KEY: c_int = 0x86;
const RSA_NO_PADDING: c_int = 3;

extern "C" {
    fn EVP_md5() -> *const EVP_MD;
    fn EVP_sha1() -> *const EVP_MD;
    fn EVP_sha256() -> *const EVP_MD;
    fn EVP_MD_CTX_new() -> *mut EVP_MD_CTX;
    fn EVP_MD_CTX_free(ctx: *mut EVP_MD_CTX);
    fn EVP_DigestInit_ex(ctx: *mut EVP_MD_CTX, md: *const EVP_MD, engine: *mut c_void) -> c_int;
    fn EVP_DigestUpdate(ctx: *mut EVP_MD_CTX, data: *const c_void, count: gsize) -> c_int;
    fn EVP_DigestFinal_ex(ctx: *mut EVP_MD_CTX, md: *mut guint8, size: *mut u32) -> c_int;

    fn EVP_aes_256_cbc() -> *const EVP_CIPHER;
    fn EVP_CIPHER_CTX_new() -> *mut EVP_CIPHER_CTX;
    fn EVP_CIPHER_CTX_free(ctx: *mut EVP_CIPHER_CTX);
    fn EVP_CIPHER_CTX_set_padding(ctx: *mut EVP_CIPHER_CTX, padding: c_int) -> c_int;
    fn EVP_CipherInit_ex(
        ctx: *mut EVP_CIPHER_CTX,
        cipher: *const EVP_CIPHER,
        engine: *mut c_void,
        key: *const guint8,
        iv: *const guint8,
        enc: c_int,
    ) -> c_int;
    fn EVP_CipherUpdate(
        ctx: *mut EVP_CIPHER_CTX,
        out: *mut guint8,
        out_len: *mut c_int,
        in_: *const guint8,
        in_len: c_int,
    ) -> c_int;

    fn RAND_bytes(buf: *mut guint8, num: c_int) -> c_int;
    fn CRYPTO_memcmp(a: *const c_void, b: *const c_void, len: gsize) -> c_int;

    fn BN_lebin2bn(s: *const guint8, len: c_int, ret: *mut BIGNUM) -> *mut BIGNUM;
    fn BN_new() -> *mut BIGNUM;
    fn BN_set_word(a: *mut BIGNUM, w: BN_ULONG) -> c_int;
    fn BN_free(a: *mut BIGNUM);
    fn OSSL_PARAM_BLD_new() -> *mut OSSL_PARAM_BLD;
    fn OSSL_PARAM_BLD_free(bld: *mut OSSL_PARAM_BLD);
    fn OSSL_PARAM_BLD_push_BN(
        bld: *mut OSSL_PARAM_BLD,
        key: *const c_char,
        bn: *const BIGNUM,
    ) -> c_int;
    fn OSSL_PARAM_BLD_to_param(bld: *mut OSSL_PARAM_BLD) -> *mut OSSL_PARAM;
    fn OSSL_PARAM_free(params: *mut OSSL_PARAM);
    fn EVP_PKEY_CTX_new_from_name(
        libctx: *mut c_void,
        name: *const c_char,
        propq: *const c_char,
    ) -> *mut EVP_PKEY_CTX;
    fn EVP_PKEY_CTX_new_from_pkey(
        libctx: *mut c_void,
        pkey: *mut EVP_PKEY,
        propq: *const c_char,
    ) -> *mut EVP_PKEY_CTX;
    fn EVP_PKEY_CTX_free(ctx: *mut EVP_PKEY_CTX);
    fn EVP_PKEY_fromdata_init(ctx: *mut EVP_PKEY_CTX) -> c_int;
    fn EVP_PKEY_fromdata(
        ctx: *mut EVP_PKEY_CTX,
        pkey: *mut *mut EVP_PKEY,
        selection: c_int,
        params: *mut OSSL_PARAM,
    ) -> c_int;
    fn EVP_PKEY_free(pkey: *mut EVP_PKEY);
    fn EVP_PKEY_encrypt_init(ctx: *mut EVP_PKEY_CTX) -> c_int;
    fn EVP_PKEY_CTX_set_rsa_padding(ctx: *mut EVP_PKEY_CTX, pad_mode: c_int) -> c_int;
    fn EVP_PKEY_encrypt(
        ctx: *mut EVP_PKEY_CTX,
        out: *mut guint8,
        out_len: *mut gsize,
        in_: *const guint8,
        in_len: gsize,
    ) -> c_int;
}

// ---- crypto primitives (Validity SSLv3 variant) ----------------------------

unsafe fn digest(
    md: *const EVP_MD,
    parts: &[*const guint8],
    lens: &[gsize],
    out: *mut guint8,
) -> gboolean {
    unsafe {
        let ctx = EVP_MD_CTX_new();
        let mut ok = !ctx.is_null() && EVP_DigestInit_ex(ctx, md, std::ptr::null_mut()) == 1;
        for i in 0..parts.len() {
            if !ok {
                break;
            }
            ok = EVP_DigestUpdate(ctx, parts[i] as *const c_void, lens[i]) == 1;
        }
        ok = ok && EVP_DigestFinal_ex(ctx, out, std::ptr::null_mut()) == 1;
        EVP_MD_CTX_free(ctx);
        if ok {
            TRUE
        } else {
            FALSE
        }
    }
}

/// SSLv3 PRF: MD5(secret + SHA1(salt + secret + a + b)) with salts "A", "BB", "CCC", ...
/// Raw pointers throughout, as in C: `out` may be written block by block
/// while `secret` is re-read for each block.
unsafe fn ssl3_prf(
    secret: *const guint8,
    secret_len: gsize,
    a: *const guint8,
    b: *const guint8,
    out: *mut guint8,
    out_len: gsize,
) {
    let mut done: gsize = 0;
    let mut i: c_int = 0;
    while done < out_len {
        let mut salt = [0 as guint8; 16];
        let mut sha = [0 as guint8; 20];
        let mut md5 = [0 as guint8; 16];
        for s in salt.iter_mut().take(i as usize + 1) {
            *s = b'A' + i as u8;
        }
        unsafe {
            digest(
                EVP_sha1(),
                &[salt.as_ptr(), secret, a, b],
                &[(i + 1) as gsize, secret_len, 32, 32],
                sha.as_mut_ptr(),
            );
            digest(
                EVP_md5(),
                &[secret, sha.as_ptr()],
                &[secret_len, 20],
                md5.as_mut_ptr(),
            );
            std::ptr::copy_nonoverlapping(
                md5.as_ptr(),
                out.add(done),
                std::cmp::min(16, out_len - done),
            );
        }
        done += 16;
        i += 1;
    }
}

/// SSLv3 Finished: MD5 and SHA-1 halves over the handshake messages and a 4-byte label
unsafe fn ssl3_finished(
    master: *const guint8,
    hs: *const guint8,
    hs_len: gsize,
    label: *const guint8,
    out: *mut guint8,
) {
    let pad1 = [0x36 as guint8; 48];
    let pad2 = [0x5c as guint8; 48];
    let mut inner = [0 as guint8; 20];
    unsafe {
        digest(
            EVP_md5(),
            &[hs, label, master, pad1.as_ptr()],
            &[hs_len, 4, 48, 48],
            inner.as_mut_ptr(),
        );
        digest(
            EVP_md5(),
            &[master, pad2.as_ptr(), inner.as_ptr()],
            &[48, 48, 16],
            out,
        );
        digest(
            EVP_sha1(),
            &[hs, label, master, pad1.as_ptr()],
            &[hs_len, 4, 48, 40],
            inner.as_mut_ptr(),
        );
        digest(
            EVP_sha1(),
            &[master, pad2.as_ptr(), inner.as_ptr()],
            &[48, 40, 20],
            out.add(16),
        );
    }
}

/// Validity record MAC: SSLv3 SHA-1 MAC over seq + type + data (no length field)
unsafe fn record_mac(
    d: *mut Vfs495Direction,
    type_: guint8,
    data: *const guint8,
    len: gsize,
    out: *mut guint8,
) {
    let pad1 = [0x36 as guint8; 40];
    let pad2 = [0x5c as guint8; 40];
    let mut hdr = [0 as guint8; 9];
    let mut inner = [0 as guint8; 20];
    unsafe {
        for i in 0..8 {
            hdr[i] = ((*d).seq >> (56 - 8 * i)) as guint8;
        }
        hdr[8] = type_;
        digest(
            EVP_sha1(),
            &[(*d).mac_key.as_ptr(), pad1.as_ptr(), hdr.as_ptr(), data],
            &[20, 40, 9, len],
            inner.as_mut_ptr(),
        );
        digest(
            EVP_sha1(),
            &[(*d).mac_key.as_ptr(), pad2.as_ptr(), inner.as_ptr()],
            &[20, 40, 20],
            out,
        );
    }
}

unsafe fn aes_cbc(
    key: *const guint8,
    iv: *mut guint8,
    encrypt: gboolean,
    in_: *const guint8,
    len: gsize,
    out: *mut guint8,
) -> gboolean {
    if len < 16 {
        // Callers only pass whole records (a multiple of 16, at least one
        // block); the C code would read before the buffer for anything else.
        return FALSE;
    }
    unsafe {
        let ctx = EVP_CIPHER_CTX_new();
        let mut n: c_int = 0;
        let ok = !ctx.is_null()
            && EVP_CipherInit_ex(
                ctx,
                EVP_aes_256_cbc(),
                std::ptr::null_mut(),
                key,
                iv,
                encrypt,
            ) != 0
            && EVP_CIPHER_CTX_set_padding(ctx, 0) != 0
            && EVP_CipherUpdate(ctx, out, &mut n, in_, len as c_int) != 0
            && n == len as c_int;
        EVP_CIPHER_CTX_free(ctx);
        if ok {
            // SSLv3 CBC: the last ciphertext block is the next record's IV
            let src = if encrypt != FALSE {
                out.add(len - 16)
            } else {
                in_.add(len - 16)
            };
            std::ptr::copy_nonoverlapping(src, iv, 16);
            TRUE
        } else {
            FALSE
        }
    }
}

/// type 03 00 <len BE16> <AES-CBC(data + MAC + padding)>
unsafe fn record_seal(
    d: *mut Vfs495Direction,
    type_: guint8,
    data: *const guint8,
    len: gsize,
) -> *mut GByteArray {
    if len > 60000 {
        // the record header carries the length in 16 bits
        return std::ptr::null_mut();
    }
    let body_len = len + 20;
    let padlen = 16 - body_len % 16;
    let body = unsafe { g_malloc(body_len + padlen) } as *mut guint8;
    let rec = unsafe { g_byte_array_sized_new((5 + body_len + padlen) as u32) };
    let hdr: [guint8; 5] = [
        type_,
        3,
        0,
        ((body_len + padlen) >> 8) as guint8,
        (body_len + padlen) as guint8,
    ];
    unsafe {
        std::ptr::copy_nonoverlapping(data, body, len);
        record_mac(d, type_, data, len, body.add(len));
        (*d).seq = (*d).seq.wrapping_add(1);
        std::ptr::write_bytes(body.add(body_len), (padlen - 1) as guint8, padlen);
        g_byte_array_append(rec, hdr.as_ptr(), 5);
        g_byte_array_set_size(rec, (5 + body_len + padlen) as u32);
        let ok = aes_cbc(
            (*d).key.as_ptr(),
            (*d).iv.as_mut_ptr(),
            TRUE,
            body,
            body_len + padlen,
            (*rec).data.add(5),
        );
        g_free(body as *mut c_void);
        if ok == FALSE {
            g_byte_array_unref(rec);
            return std::ptr::null_mut();
        }
    }
    rec
}

unsafe fn record_open(
    d: *mut Vfs495Direction,
    type_: guint8,
    ct: *const guint8,
    len: gsize,
    out: *mut GByteArray,
    error: *mut *mut GError,
) -> gboolean {
    let pt = unsafe { g_malloc(len) } as *mut guint8;
    let mut mac = [0 as guint8; 20];
    let mut iv = [0 as guint8; 16];
    let mut ok = FALSE;
    unsafe {
        std::ptr::copy_nonoverlapping((*d).iv.as_ptr(), iv.as_mut_ptr(), 16);
        'bad: {
            if len == 0
                || len % 16 != 0
                || aes_cbc((*d).key.as_ptr(), iv.as_mut_ptr(), FALSE, ct, len, pt) == FALSE
            {
                break 'bad;
            }
            let padlen = *pt.add(len - 1) as gsize + 1;
            if padlen + 20 > len {
                break 'bad;
            }
            for i in 0..padlen {
                if *pt.add(len - padlen + i) as gsize != padlen - 1 {
                    break 'bad;
                }
            }
            let body_len = len - padlen - 20;
            record_mac(d, type_, pt, body_len, mac.as_mut_ptr());
            if CRYPTO_memcmp(
                mac.as_ptr() as *const c_void,
                pt.add(body_len) as *const c_void,
                20,
            ) != 0
            {
                break 'bad;
            }
            std::ptr::copy_nonoverlapping(iv.as_ptr(), (*d).iv.as_mut_ptr(), 16);
            // only a verified record moves the chaining IV
            (*d).seq = (*d).seq.wrapping_add(1);
            g_byte_array_append(out, pt, body_len as u32);
            ok = TRUE;
        }
        if ok == FALSE {
            g_set_error(
                error,
                g_io_error_quark(),
                G_IO_ERROR_INVALID_DATA,
                c"bad record from sensor (seq %lu)".as_ptr(),
                (*d).seq,
            );
        }
        g_free(pt as *mut c_void);
    }
    ok
}

// ---- randomness -------------------------------------------------------------

static DETERMINISTIC: AtomicBool = AtomicBool::new(false);
static DETERMINISTIC_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_random_set_deterministic(on: gboolean) {
    DETERMINISTIC.store(on != FALSE, Ordering::SeqCst);
    DETERMINISTIC_COUNTER.store(0, Ordering::SeqCst);
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_random(buf: *mut guint8, len: gsize) -> gboolean {
    if !DETERMINISTIC.load(Ordering::SeqCst) {
        return if len <= c_int::MAX as gsize && unsafe { RAND_bytes(buf, len as c_int) } == 1 {
            TRUE
        } else {
            FALSE
        };
    }
    // SHA-256 of a label and a counter: the same bytes in every run
    let mut done: gsize = 0;
    while done < len {
        let mut block = [0 as guint8; 32];
        let mut ctr = [0 as guint8; 8];
        let label = b"vfs495 emulation";
        let counter = DETERMINISTIC_COUNTER.fetch_add(1, Ordering::SeqCst);
        for i in 0..8 {
            ctr[i] = (counter >> (56 - 8 * i)) as guint8;
        }
        unsafe {
            digest(
                EVP_sha256(),
                &[label.as_ptr(), ctr.as_ptr()],
                &[label.len(), 8],
                block.as_mut_ptr(),
            );
            std::ptr::copy_nonoverlapping(
                block.as_ptr(),
                buf.add(done),
                std::cmp::min(32, len - done),
            );
        }
        done += 32;
    }
    TRUE
}

/// RSA PKCS#1 v1.5 encryption; the sensor's modulus is stored little-endian.
/// The padding is built here (00 02, non-zero random bytes, 00, message) and
/// the RSA operation done raw, so the padding comes from vfs495_random like
/// every other random value of a session.
unsafe fn rsa_encrypt(
    modulus_le: *const guint8,
    msg: *const guint8,
    msg_len: gsize,
    out: *mut guint8,
    error: *mut *mut GError,
) -> gboolean {
    unsafe {
        let n = BN_lebin2bn(modulus_le, RSA_LEN as c_int, std::ptr::null_mut());
        let e = BN_new();
        let bld = OSSL_PARAM_BLD_new();
        let mut params: *mut OSSL_PARAM = std::ptr::null_mut();
        let kctx =
            EVP_PKEY_CTX_new_from_name(std::ptr::null_mut(), c"RSA".as_ptr(), std::ptr::null());
        let mut pkey: *mut EVP_PKEY = std::ptr::null_mut();
        let mut ectx: *mut EVP_PKEY_CTX = std::ptr::null_mut();
        let mut em = [0 as guint8; RSA_LEN];
        let mut out_len: gsize = RSA_LEN;

        // As in C, the padding draws happen before any OpenSSL key work, in
        // this order: one bulk draw, then a one-byte redraw for each zero.
        let mut ok = msg_len <= RSA_LEN - 11;
        if ok {
            let ps_len = RSA_LEN - 3 - msg_len;
            em[0] = 0x00;
            em[1] = 0x02;
            ok = vfs495_random(em.as_mut_ptr().add(2), ps_len) != FALSE;
            let mut i = 2;
            while ok && i < 2 + ps_len {
                while ok && em[i] == 0 {
                    ok = vfs495_random(em.as_mut_ptr().add(i), 1) != FALSE;
                }
                i += 1;
            }
            em[2 + ps_len] = 0x00;
            if ok {
                std::ptr::copy_nonoverlapping(msg, em.as_mut_ptr().add(3 + ps_len), msg_len);
            }
        }

        if !e.is_null() {
            BN_set_word(e, 65537);
        }
        if ok
            && !n.is_null()
            && !e.is_null()
            && !bld.is_null()
            && !kctx.is_null()
            && OSSL_PARAM_BLD_push_BN(bld, c"n".as_ptr(), n) != 0
            && OSSL_PARAM_BLD_push_BN(bld, c"e".as_ptr(), e) != 0
            && {
                params = OSSL_PARAM_BLD_to_param(bld);
                !params.is_null()
            }
            && EVP_PKEY_fromdata_init(kctx) > 0
            && EVP_PKEY_fromdata(kctx, &mut pkey, EVP_PKEY_PUBLIC_KEY, params) > 0
            && {
                ectx = EVP_PKEY_CTX_new_from_pkey(std::ptr::null_mut(), pkey, std::ptr::null());
                !ectx.is_null()
            }
            && EVP_PKEY_encrypt_init(ectx) > 0
            && EVP_PKEY_CTX_set_rsa_padding(ectx, RSA_NO_PADDING) > 0
            && EVP_PKEY_encrypt(ectx, out, &mut out_len, em.as_ptr(), RSA_LEN) > 0
            && out_len == RSA_LEN
        {
            ok = true;
        } else {
            ok = false;
            set_error_literal(error, G_IO_ERROR_FAILED, b"RSA encryption failed\0");
        }

        bzero(em.as_mut_ptr() as *mut c_void, em.len());
        EVP_PKEY_CTX_free(ectx);
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(kctx);
        OSSL_PARAM_free(params);
        OSSL_PARAM_BLD_free(bld);
        BN_free(e);
        BN_free(n);
        if ok {
            TRUE
        } else {
            FALSE
        }
    }
}

// ---- session setup and records ----------------------------------------------

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_crypto_clear(c: *mut Vfs495Crypto) {
    unsafe {
        if !(*c).hello.is_null() {
            g_byte_array_unref((*c).hello);
            (*c).hello = std::ptr::null_mut();
        }
        bzero(c as *mut c_void, std::mem::size_of::<Vfs495Crypto>());
    }
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_crypto_hello(
    c: *mut Vfs495Crypto,
    hello_template: *mut GBytes,
    error: *mut *mut GError,
) -> *mut GByteArray {
    let mut tpl_len: gsize = 0;
    let tpl = unsafe { g_bytes_get_data(hello_template, &mut tpl_len) } as *const guint8;

    unsafe { vfs495_crypto_clear(c) };
    if tpl_len < 3 + 11 + 32 {
        unsafe {
            set_error_literal(
                error,
                G_IO_ERROR_INVALID_DATA,
                b"ClientHello template too short\0",
            )
        };
        return std::ptr::null_mut();
    }
    if unsafe {
        vfs495_random((*c).client_random.as_mut_ptr(), 32) == FALSE
            || vfs495_random((*c).premaster.as_mut_ptr().add(2), 46) == FALSE
    } {
        unsafe { set_error_literal(error, G_IO_ERROR_FAILED, b"no randomness\0") };
        return std::ptr::null_mut();
    }
    unsafe {
        (*c).premaster[0] = 0x03;
        (*c).premaster[1] = 0x00;
    }

    // command 0x11, u16 LE length, then the ClientHello record with our random
    let ch_len = tpl_len - 3;
    let msg = unsafe { g_byte_array_sized_new(tpl_len as u32) };
    let hdr: [guint8; 3] = [0x11, ch_len as guint8, (ch_len >> 8) as guint8];
    unsafe {
        g_byte_array_append(msg, hdr.as_ptr(), 3);
        g_byte_array_append(msg, tpl.add(3), ch_len as u32);
        std::ptr::copy_nonoverlapping((*c).client_random.as_ptr(), (*msg).data.add(3 + 11), 32);
        (*c).hello = g_byte_array_new();
        // handshake message only
        g_byte_array_append((*c).hello, (*msg).data.add(3 + 5), (ch_len - 5) as u32);
    }
    msg
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_crypto_derive(
    c: *mut Vfs495Crypto,
    premaster: *const guint8,
    client_random: *const guint8,
    server_random: *const guint8,
    master_out: *mut guint8,
    keyblock_out: *mut guint8,
) {
    unsafe {
        ssl3_prf(premaster, 48, client_random, server_random, master_out, 48);
        ssl3_prf(
            master_out,
            48,
            server_random,
            client_random,
            keyblock_out,
            136,
        );
        std::ptr::copy_nonoverlapping(keyblock_out, (*c).client.mac_key.as_mut_ptr(), 20);
        std::ptr::copy_nonoverlapping(keyblock_out.add(20), (*c).server.mac_key.as_mut_ptr(), 20);
        std::ptr::copy_nonoverlapping(keyblock_out.add(40), (*c).client.key.as_mut_ptr(), 32);
        std::ptr::copy_nonoverlapping(keyblock_out.add(72), (*c).server.key.as_mut_ptr(), 32);
        std::ptr::copy_nonoverlapping(keyblock_out.add(104), (*c).client.iv.as_mut_ptr(), 16);
        std::ptr::copy_nonoverlapping(keyblock_out.add(120), (*c).server.iv.as_mut_ptr(), 16);
        (*c).client.seq = 0;
        (*c).server.seq = 0;
    }
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_crypto_finished(
    master: *const guint8,
    handshake: *const guint8,
    len: gsize,
    out: *mut guint8,
) {
    let label: [guint8; 4] = [0x54, 0x4e, 0x4c, 0x43]; // 0x434C4E54 little-endian
    unsafe { ssl3_finished(master, handshake, len, label.as_ptr(), out) }
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_crypto_key_exchange(
    c: *mut Vfs495Crypto,
    sh: *const guint8,
    sh_len: gsize,
    modulus_le: *const guint8,
    error: *mut *mut GError,
) -> *mut GByteArray {
    let mut enc = [0 as guint8; RSA_LEN];
    let mut master = [0 as guint8; 48];
    let mut keyblock = [0 as guint8; 136];
    let mut fin = [0 as guint8; 36];
    let mut cke_hs = [0 as guint8; 4 + RSA_LEN];
    cke_hs[0] = 0x10;
    cke_hs[1] = 0x00;
    cke_hs[2] = 0x01;
    cke_hs[3] = 0x00;
    let mut fin_hs = [0 as guint8; 4 + 36];
    fin_hs[0] = 0x14;
    fin_hs[1] = 0x00;
    fin_hs[2] = 0x00;
    fin_hs[3] = 0x24;
    let ccs: [guint8; 6] = [0x14, 0x03, 0x00, 0x00, 0x01, 0x01];

    if unsafe { (*c).hello.is_null() } {
        unsafe { set_error_literal(error, G_IO_ERROR_FAILED, b"no ClientHello sent\0") };
        return std::ptr::null_mut();
    }
    /* One handshake record holding a ServerHello: 16 03 00 <len> 02 <len24> 03 00
     * <32-byte random> [further fields]. The sensor's reply may carry fields after the
     * random and bytes after the record; the Finished hash covers the record only, as
     * recorded. What is refused is a reply that is not this shape at all. */
    let at = |i: usize| unsafe { *sh.add(i) };
    let rec_len = if sh_len >= 5 {
        ((at(3) as gsize) << 8) | at(4) as gsize
    } else {
        0
    };
    let hs_len = if sh_len >= 9 {
        ((at(6) as gsize) << 16) | ((at(7) as gsize) << 8) | at(8) as gsize
    } else {
        0
    };
    if sh_len < 43
        || at(0) != 0x16
        || at(1) != 0x03
        || at(2) != 0x00
        || rec_len < 38
        || rec_len > sh_len - 5
        || at(5) != 0x02
        /* the sensor's handshake length is smaller than the record payload (seen live:
         * record 53, handshake 45); the hash covers the record, as recorded */
        || hs_len < 34
        || hs_len > rec_len - 4
        || at(9) != 0x03
        || at(10) != 0x00
    {
        unsafe {
            let hex = vfs495_hex_prefix(sh, sh_len, 16);
            g_set_error(
                error,
                g_io_error_quark(),
                G_IO_ERROR_FAILED,
                c"no ServerHello from sensor (%zu bytes: %s)".as_ptr(),
                sh_len,
                hex,
            );
            g_free(hex as *mut c_void);
        }
        return std::ptr::null_mut();
    }
    let sh_hs_len = rec_len;
    let server_random = unsafe { sh.add(11) };
    if unsafe {
        rsa_encrypt(
            modulus_le,
            (*c).premaster.as_ptr(),
            (*c).premaster.len(),
            enc.as_mut_ptr(),
            error,
        )
    } == FALSE
    {
        return std::ptr::null_mut();
    }
    cke_hs[4..].copy_from_slice(&enc);

    unsafe {
        vfs495_crypto_derive(
            c,
            (*c).premaster.as_ptr(),
            (*c).client_random.as_ptr(),
            server_random,
            master.as_mut_ptr(),
            keyblock.as_mut_ptr(),
        );
    }

    let hs = unsafe { g_byte_array_new() };
    unsafe {
        g_byte_array_append(hs, (*(*c).hello).data, (*(*c).hello).len);
        g_byte_array_append(hs, sh.add(5), sh_hs_len as u32);
        g_byte_array_append(hs, cke_hs.as_ptr(), cke_hs.len() as u32);
        vfs495_crypto_finished(
            master.as_ptr(),
            (*hs).data,
            (*hs).len as gsize,
            fin.as_mut_ptr(),
        );
    }
    fin_hs[4..].copy_from_slice(&fin);
    let fin_rec = unsafe {
        record_seal(
            std::ptr::addr_of_mut!((*c).client),
            0x16,
            fin_hs.as_ptr(),
            fin_hs.len(),
        )
    };
    unsafe { g_byte_array_unref(hs) };
    if fin_rec.is_null() {
        unsafe {
            set_error_literal(
                error,
                G_IO_ERROR_FAILED,
                b"cannot seal the Finished record\0",
            )
        };
        return std::ptr::null_mut();
    }

    let flight = unsafe { g_byte_array_new() };
    unsafe {
        let cke_hdr: [guint8; 5] = [
            0x16,
            0x03,
            0x00,
            (cke_hs.len() >> 8) as guint8,
            cke_hs.len() as guint8,
        ];
        let flen = 5 + cke_hs.len() + ccs.len() + (*fin_rec).len as gsize;
        let hdr: [guint8; 3] = [0x11, flen as guint8, (flen >> 8) as guint8];
        g_byte_array_append(flight, hdr.as_ptr(), 3);
        g_byte_array_append(flight, cke_hdr.as_ptr(), 5);
        g_byte_array_append(flight, cke_hs.as_ptr(), cke_hs.len() as u32);
        g_byte_array_append(flight, ccs.as_ptr(), ccs.len() as u32);
        g_byte_array_append(flight, (*fin_rec).data, (*fin_rec).len);
        g_byte_array_unref(fin_rec);
        bzero(
            (*c).premaster.as_mut_ptr() as *mut c_void,
            (*c).premaster.len(),
        );
        bzero(master.as_mut_ptr() as *mut c_void, master.len());
        bzero(keyblock.as_mut_ptr() as *mut c_void, keyblock.len());
    }
    flight
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_crypto_open(
    c: *mut Vfs495Crypto,
    reply: *const guint8,
    len: gsize,
    error: *mut *mut GError,
) -> *mut GByteArray {
    let out = unsafe { g_byte_array_new() };
    let mut pos: gsize = 0;

    macro_rules! fail {
        ($msg:expr) => {{
            unsafe {
                set_error_literal(error, G_IO_ERROR_INVALID_DATA, $msg);
                g_byte_array_unref(out);
            }
            return std::ptr::null_mut();
        }};
    }
    if len == 0 {
        fail!(b"empty reply from sensor\0");
    }
    while pos < len {
        if len - pos < 5 {
            fail!(b"trailing bytes in sensor reply\0");
        }
        let n = unsafe { ((*reply.add(pos + 3) as gsize) << 8) | *reply.add(pos + 4) as gsize };
        // handshake, alert or application data, SSLv3 version, one bounded record
        let type_ = unsafe { *reply.add(pos) };
        if (type_ != 0x15 && type_ != 0x16 && type_ != 0x17)
            || unsafe { *reply.add(pos + 1) } != 0x03
            || unsafe { *reply.add(pos + 2) } != 0x00
            || n == 0
            || n > VFS495_REPLY_MAX as gsize
        {
            fail!(b"bad record header from sensor\0");
        }
        if pos + 5 + n > len {
            fail!(b"truncated record\0");
        }
        if unsafe {
            record_open(
                std::ptr::addr_of_mut!((*c).server),
                type_,
                reply.add(pos + 5),
                n,
                out,
                error,
            )
        } == FALSE
        {
            unsafe { g_byte_array_unref(out) };
            return std::ptr::null_mut();
        }
        pos += 5 + n;
    }
    out
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_crypto_finish(
    c: *mut Vfs495Crypto,
    reply: *const guint8,
    len: gsize,
    error: *mut *mut GError,
) -> gboolean {
    let ccs: [guint8; 6] = [0x14, 0x03, 0x00, 0x00, 0x01, 0x01];
    if len < ccs.len() + 5 || unsafe { std::slice::from_raw_parts(reply, ccs.len()) } != ccs {
        unsafe {
            g_set_error(
                error,
                g_io_error_quark(),
                G_IO_ERROR_FAILED,
                c"sensor rejected the handshake (%02x %02x)".as_ptr(),
                if len > 0 { *reply as c_int } else { 0 },
                if len > 6 {
                    *reply.add(len - 1) as c_int
                } else {
                    0
                },
            )
        }
        return FALSE;
    }
    /* CCS, then the encrypted server Finished (seq 0) and one unsolicited record (seq 1),
     * which must be decrypted to keep the IV and sequence number in step. The Finished record
     * is checked structurally (handshake type, 36-byte body) and every record is MAC-checked
     * by vfs495_crypto_open, which only a sensor holding the private key for the flash RSA
     * key can pass; a reply of CCS alone, or with a first record that is not a Finished, is
     * refused instead of being waved through. */
    let rec_len =
        unsafe { ((*reply.add(ccs.len() + 3) as gsize) << 8) | *reply.add(ccs.len() + 4) as gsize };
    if unsafe { *reply.add(ccs.len()) } != 0x16 || ccs.len() + 5 + rec_len > len {
        unsafe {
            set_error_literal(
                error,
                G_IO_ERROR_FAILED,
                b"sensor sent no Finished record\0",
            )
        };
        return FALSE;
    }
    let extra = unsafe { vfs495_crypto_open(c, reply.add(ccs.len()), len - ccs.len(), error) };
    unsafe {
        if !(*c).hello.is_null() {
            g_byte_array_unref((*c).hello);
            (*c).hello = std::ptr::null_mut();
        }
        bzero(
            (*c).client_random.as_mut_ptr() as *mut c_void,
            (*c).client_random.len(),
        );
    }
    if extra.is_null() {
        return FALSE;
    }
    let wrong_shape = unsafe {
        (*extra).len < 40
            || *(*extra).data != 0x14
            || *(*extra).data.add(1) != 0x00
            || *(*extra).data.add(2) != 0x00
            || *(*extra).data.add(3) != 0x24
    };
    unsafe { g_byte_array_unref(extra) };
    if wrong_shape {
        unsafe {
            set_error_literal(
                error,
                G_IO_ERROR_FAILED,
                b"sensor Finished has the wrong shape\0",
            )
        };
        return FALSE;
    }
    TRUE
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_crypto_seal(
    c: *mut Vfs495Crypto,
    type_: guint8,
    data: *const guint8,
    len: gsize,
) -> *mut GByteArray {
    unsafe { record_seal(std::ptr::addr_of_mut!((*c).client), type_, data, len) }
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_check_status(
    reply: *const guint8,
    len: gsize,
    cmd: guint8,
    error: *mut *mut GError,
) -> gboolean {
    if len < 2 || unsafe { *reply } != 0 || unsafe { *reply.add(1) } != 0 {
        unsafe {
            g_set_error(
                error,
                g_io_error_quark(),
                G_IO_ERROR_FAILED,
                c"sensor refused command %02x (status %02x%02x)".as_ptr(),
                cmd as c_int,
                if len > 1 {
                    *reply.add(1) as c_int
                } else {
                    0xff
                },
                if len > 0 { *reply as c_int } else { 0xff },
            )
        }
        return FALSE;
    }
    TRUE
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_hex_prefix(
    data: *const guint8,
    len: gsize,
    max: gsize,
) -> *mut c_char {
    let n = std::cmp::min(len, max);
    // g_malloc, as the GString buffer the C code returned; callers g_free it
    let out = unsafe { g_malloc(2 * n + 1) } as *mut guint8;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for i in 0..n {
        let byte = unsafe { *data.add(i) };
        unsafe {
            *out.add(2 * i) = HEX[(byte >> 4) as usize];
            *out.add(2 * i + 1) = HEX[(byte & 0x0f) as usize];
        }
    }
    unsafe { *out.add(2 * n) = 0 };
    out as *mut c_char
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_patch_for_sensor(
    payload: *const guint8,
    len: gsize,
    flash: *const guint8,
    flash_len: gsize,
    out_len: *mut gsize,
    error: *mut *mut GError,
) -> *mut guint8 {
    const LABEL_LEN: gsize = 8;
    const HMAC_LEN: gsize = 32;
    const RSA_LEN_PATCH: gsize = 256;
    if len < LABEL_LEN + 5 + RSA_LEN_PATCH {
        unsafe { set_error_literal(error, G_IO_ERROR_INVALID_DATA, b"not a signed patch\0") };
        return std::ptr::null_mut();
    }
    let patch = unsafe { payload.add(LABEL_LEN) };
    let patch_len = len - LABEL_LEN;
    if unsafe { *patch } != 0x06
        || unsafe { *patch.add(1) } != 0x02
        || unsafe { *patch.add(3) } != 0x00
        || unsafe { *patch.add(4) } != 0x01
    {
        unsafe { set_error_literal(error, G_IO_ERROR_INVALID_DATA, b"not a signed patch\0") };
        return std::ptr::null_mut();
    }
    /* the cache is four 40-byte entries at the end of the 4096-byte flash block (README,
     * finding 3); searching every offset could match the label inside unrelated flash data
     * and send the 32 bytes after it as a signature the sensor never cached */
    let mut i: gsize = 3936;
    while !flash.is_null() && flash_len >= 4096 && i + LABEL_LEN + HMAC_LEN <= 4096 {
        if unsafe { std::slice::from_raw_parts(flash.add(i), LABEL_LEN) }
            == unsafe { std::slice::from_raw_parts(payload, LABEL_LEN) }
        {
            // 06 | 02 00 | 20 00 | HMAC | body
            let total = 5 + HMAC_LEN + (patch_len - 5 - RSA_LEN_PATCH);
            let out = unsafe { g_malloc(total) } as *mut guint8;
            unsafe {
                *out_len = total;
                std::ptr::copy_nonoverlapping(patch, out, 3);
                *out.add(3) = HMAC_LEN as guint8;
                *out.add(4) = 0x00;
                std::ptr::copy_nonoverlapping(flash.add(i + LABEL_LEN), out.add(5), HMAC_LEN);
                std::ptr::copy_nonoverlapping(
                    patch.add(5 + RSA_LEN_PATCH),
                    out.add(5 + HMAC_LEN),
                    patch_len - 5 - RSA_LEN_PATCH,
                );
            }
            return out;
        }
        i += 40;
    }
    unsafe {
        g_log(
            std::ptr::null(),
            G_LOG_LEVEL_DEBUG,
            c"no cached signature for patch %02x%02x%02x%02x v%u in flash: sending it RSA-signed"
                .as_ptr(),
            *payload.add(3) as c_int,
            *payload.add(2) as c_int,
            *payload.add(1) as c_int,
            *payload as c_int,
            *payload.add(4) as u32,
        );
        *out_len = patch_len;
        g_memdup2(patch as *const c_void, patch_len) as *mut guint8
    }
}
