//! Fuzz corpus replayer for the code that parses untrusted bytes: data
//! the sensor (or something pretending to be it) sends, and the command
//! file. Rust port of driver/fuzz/*.c (the four LLVMFuzzerTestOneInput
//! targets plus run-corpus.c): built under the four names
//! fuzz-{commands,records,frames,assemble}-replay, the target is taken
//! from argv[0], and saved inputs are replayed:
//!
//! ```text
//! fuzz-commands-replay FILE|DIR...   (exit 77 if none)
//! ```
//!
//! See driver/fuzz/README. (The libFuzzer build of the C targets is not
//! ported; corpus replay is the regression check meson runs.)

#![allow(clippy::missing_safety_doc)]

use std::ffi::{c_int, c_uint, c_void};

use vfs495_core::assemble::{vfs495_assemble, vfs495_swipe_verdict, Vfs495AssembleInfo};
use vfs495_core::commands::{vfs495_commands_free, vfs495_commands_parse};
use vfs495_core::image::{
    vfs495_decode_stream, vfs495_finger_off_init, vfs495_finger_off_push, vfs495_frames_to_lines,
    vfs495_stream_decoder_free, vfs495_stream_decoder_lines, vfs495_stream_decoder_new,
    vfs495_stream_decoder_push, Vfs495DecodeInfo, Vfs495FingerOff,
};
use vfs495_core::protocol::{
    vfs495_crypto_clear, vfs495_crypto_derive, vfs495_crypto_finish, vfs495_crypto_hello,
    vfs495_crypto_key_exchange, vfs495_crypto_open, vfs495_patch_for_sensor, Vfs495Crypto,
};
use vfs495_core::{GByteArray, GBytes, VFS495_LINE_WIDTH, VFS495_RSA_LEN};

extern "C" {
    fn g_free(mem: *mut c_void);
    fn g_byte_array_unref(array: *mut GByteArray) -> c_int;
    fn g_bytes_new_static(data: *const c_void, size: usize) -> *mut GBytes;
    fn g_bytes_unref(bytes: *mut GBytes);
    fn g_bytes_get_data(bytes: *mut GBytes, size: *mut usize) -> *const c_void;
}

/// The command file parser (vfs495_commands_parse).
fn fuzz_commands(data: &[u8]) {
    let cmds = unsafe {
        vfs495_commands_parse(
            data.as_ptr(),
            data.len(),
            c"fuzz".as_ptr(),
            std::ptr::null_mut(),
        )
    };
    if !cmds.is_null() {
        unsafe {
            // what the driver reads from each command
            for i in 0..(*(*cmds).commands).len {
                let c = *(*(*cmds).commands).pdata.add(i as usize)
                    as *const vfs495_core::commands::Vfs495Command;
                let mut len: usize = 0;
                let p = g_bytes_get_data((*c).payload, &mut len) as *const u8;
                let sink = if len != 0 { *p ^ *p.add(len - 1) } else { 0 };
                // keep the reads from being optimised away
                let _ = sink;
            }
            for k in 0..VFS495_LINE_WIDTH as usize {
                assert!((*cmds).descramble[k] < VFS495_LINE_WIDTH as u16);
            }
        }
    }
    unsafe { vfs495_commands_free(cmds) };
}

/// The record layer, which parses whatever arrives on the command
/// endpoint. The first input byte picks the parser, the rest is the data:
///   0  vfs495_crypto_open          records of an established session
///   1  vfs495_crypto_finish        the sensor's ChangeCipherSpec, Finished and extra record
///   2  vfs495_crypto_key_exchange  a ServerHello
///   3  vfs495_patch_for_sensor     a signed patch (first half) against a flash block (second half)
fn fuzz_records(data: &[u8]) {
    // fixed session keys: the parsers run before and around the MAC check
    let mut premaster = [0u8; 48];
    premaster[0] = 3;
    premaster[2] = 1;
    premaster[3] = 2;
    premaster[4] = 3;
    let mut cr = [0u8; 32];
    cr[0] = 1;
    let mut sr = [0u8; 32];
    sr[0] = 2;
    // a ClientHello template like the command file's: 0x11, length, record
    let mut hello_tpl = [0u8; 63];
    hello_tpl[..13].copy_from_slice(&[
        0x11, 0x3c, 0x00, 0x16, 0x03, 0x00, 0x00, 0x37, 0x01, 0x00, 0x00, 0x33, 0x03,
    ]);
    // any odd 2048-bit number serves as a key
    let mut modulus = [0xa5u8; VFS495_RSA_LEN as usize];
    modulus[0] = 0x01;
    let mut c: Vfs495Crypto = unsafe { std::mem::zeroed() };
    let mut master = [0u8; 48];
    let mut keyblock = [0u8; 136];

    if data.is_empty() {
        return;
    }
    unsafe {
        match data[0] % 4 {
            0 => {
                vfs495_crypto_derive(
                    &mut c,
                    premaster.as_ptr(),
                    cr.as_ptr(),
                    sr.as_ptr(),
                    master.as_mut_ptr(),
                    keyblock.as_mut_ptr(),
                );
                let out = vfs495_crypto_open(
                    &mut c,
                    data.as_ptr().add(1),
                    data.len() - 1,
                    std::ptr::null_mut(),
                );
                if !out.is_null() {
                    g_byte_array_unref(out);
                }
            }
            1 => {
                vfs495_crypto_derive(
                    &mut c,
                    premaster.as_ptr(),
                    cr.as_ptr(),
                    sr.as_ptr(),
                    master.as_mut_ptr(),
                    keyblock.as_mut_ptr(),
                );
                vfs495_crypto_finish(
                    &mut c,
                    data.as_ptr().add(1),
                    data.len() - 1,
                    std::ptr::null_mut(),
                );
            }
            2 => {
                let tpl = g_bytes_new_static(hello_tpl.as_ptr() as *const c_void, hello_tpl.len());
                let hello = vfs495_crypto_hello(&mut c, tpl, std::ptr::null_mut());
                let flight = if hello.is_null() {
                    std::ptr::null_mut()
                } else {
                    vfs495_crypto_key_exchange(
                        &mut c,
                        data.as_ptr().add(1),
                        data.len() - 1,
                        modulus.as_ptr(),
                        std::ptr::null_mut(),
                    )
                };
                if !hello.is_null() {
                    g_byte_array_unref(hello);
                }
                if !flight.is_null() {
                    g_byte_array_unref(flight);
                }
                g_bytes_unref(tpl);
            }
            _ => {
                let half = (data.len() - 1) / 2;
                let mut out_len: usize = 0;
                let out = vfs495_patch_for_sensor(
                    data.as_ptr().add(1),
                    half,
                    data.as_ptr().add(1 + half),
                    data.len() - 1 - half,
                    &mut out_len,
                    std::ptr::null_mut(),
                );
                g_free(out as *mut c_void);
            }
        }
        vfs495_crypto_clear(&mut c);
    }
}

/// The swipe frame parser (vfs495_frames_to_lines), on decrypted stream
/// bytes; and the incremental decoder and finger-off detector the driver
/// runs while a swipe streams in, on the same bytes taken as the
/// encrypted stream, pushed in pieces.
fn fuzz_frames(data: &[u8]) {
    let mut key = [0u8; 32];
    key[0] = 1;
    key[1] = 2;
    key[2] = 3;
    let mut iv = [0u8; 16];
    iv[0] = 4;
    iv[1] = 5;
    iv[2] = 6;
    let mut descramble = [0u16; VFS495_LINE_WIDTH as usize];
    for (i, slot) in descramble.iter_mut().enumerate() {
        *slot = (VFS495_LINE_WIDTH as usize - 1 - i) as u16;
    }
    let mut info: Vfs495DecodeInfo = unsafe { std::mem::zeroed() };
    let mut n: c_int = 0;
    let mut m: c_int = 0;
    let mut k: c_int = 0;
    unsafe {
        g_free(vfs495_frames_to_lines(
            data.as_ptr(),
            data.len(),
            descramble.as_ptr(),
            &mut n,
            &mut info,
        ) as *mut c_void);
        assert!(n >= 0 && info.frames == n as c_uint);

        let whole = vfs495_decode_stream(
            data.as_ptr(),
            data.len(),
            key.as_ptr(),
            iv.as_ptr(),
            descramble.as_ptr(),
            &mut m,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        let d = vfs495_stream_decoder_new(key.as_ptr(), iv.as_ptr(), descramble.as_ptr());
        let mut off: Vfs495FingerOff = std::mem::zeroed();
        vfs495_finger_off_init(&mut off);
        let mut pos = 0usize;
        let mut step = if data.is_empty() {
            1
        } else {
            1 + (data[0] as usize % 64) * 17
        };
        while pos < data.len() {
            let len = step.min(data.len() - pos);
            let added =
                vfs495_stream_decoder_push(d, data.as_ptr().add(pos), len, std::ptr::null_mut());
            assert!(added >= 0);
            let lines = vfs495_stream_decoder_lines(d, &mut k);
            for i in (k - added)..k {
                vfs495_finger_off_push(
                    &mut off,
                    lines.add(i as usize * VFS495_LINE_WIDTH as usize),
                );
            }
            pos += len;
            step = step * 5 % 1501 + 1;
        }
        let lines = vfs495_stream_decoder_lines(d, &mut k);
        assert_eq!(k, m);
        assert!(
            m == 0
                || std::slice::from_raw_parts(lines, m as usize * VFS495_LINE_WIDTH as usize)
                    == std::slice::from_raw_parts(whole, m as usize * VFS495_LINE_WIDTH as usize)
        );
        vfs495_stream_decoder_free(d);
        g_free(whole as *mut c_void);
    }
}

/// The stitcher (vfs495_assemble, vfs495_swipe_verdict) on arbitrary scan
/// lines.
fn fuzz_assemble(data: &[u8]) {
    // the stitcher's code paths are the same at any length
    const MAX_LINES: usize = 400;
    let n = (data.len() / VFS495_LINE_WIDTH as usize).min(MAX_LINES) as c_int;
    let mut info: Vfs495AssembleInfo = unsafe { std::mem::zeroed() };
    let img = unsafe { vfs495_assemble(data.as_ptr(), n, &mut info, std::ptr::null_mut()) };
    unsafe { vfs495_swipe_verdict(img, &info) };
    if !img.is_null() {
        assert!(
            info.rows > 0
                && info.first_line >= 0
                && info.last_line <= n
                && info.first_line < info.last_line
        );
    }
    unsafe { g_free(img as *mut c_void) };
}

fn target_one_input(target: &str, data: &[u8]) {
    match target {
        "commands" => fuzz_commands(data),
        "records" => fuzz_records(data),
        "frames" => fuzz_frames(data),
        "assemble" => fuzz_assemble(data),
        _ => {}
    }
}

fn run_file(target: &str, path: &std::path::Path) -> u32 {
    match std::fs::read(path) {
        Ok(data) => {
            target_one_input(target, &data);
            1
        }
        Err(_) => 0,
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let argv0 = argv.first().cloned().unwrap_or_default();
    let base = std::path::Path::new(&argv0)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // fuzz-TARGET-replay, as meson builds and runs them
    let target = ["commands", "records", "frames", "assemble"]
        .into_iter()
        .find(|t| base.contains(t))
        .unwrap_or("");
    let mut n = 0u32;
    for arg in &argv[1..] {
        let path = std::path::Path::new(arg);
        match std::fs::read_dir(path) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    n += run_file(target, &entry.path());
                }
            }
            Err(_) => {
                n += run_file(target, path);
            }
        }
    }
    println!("{n} inputs replayed");
    std::process::exit(if n != 0 { 0 } else { 77 });
}
