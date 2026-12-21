//! Build the driver's command file from HP's driver package and the recipe.
//!
//! Rust port of driver/recipe/build-commands.py + hp_package.py; same CLI,
//! output and exit codes (argparse behaviour included).
//!
//! ```text
//! build-commands HP_SOURCE OUT.bin [--signatures flash|rsa] [--recipe PATH]
//! ```
//!
//! HP_SOURCE is HP's SoftPaq sp84530.tar, the RPM in it, or the
//! validity-sensor program; all are checked against known checksums. No
//! recording of HP's tool and no sensor are needed.
//!
//! Signed firmware patches: by default each is stored as its flash label
//! (u32 id, u8 version, "PS", ff) followed by the patch as HP ships it,
//! RSA-signed, with flag 1 set. The driver sends it the way HP's tool does,
//! with the RSA signature replaced by the HMAC the sensor keeps in its
//! flash under that label, or RSA-signed when the flash has no such entry
//! (the sensor accepts both). With --signatures rsa the patches are always
//! sent RSA-signed.
//!
//! Format of the output: see driver/tools/make-commands.py (VFS495C2);
//! flags bit 0 marks a patch whose signature comes from flash.
//!
//! The default recipe is driver/recipe/vfs495-recipe.json under the repo
//! root, found by walking up from the working directory, then from this
//! executable (the Python original takes it from beside the script; a
//! binary has no fixed place in the tree). No environment override: pass
//! --recipe to use another file.
//!
//! Zero external crates: JSON, tar, RPM and cpio parsing are implemented
//! here; MD5/SHA-256 come from libcrypto (EVP), gzip from zlib and
//! xz/lzma-alone from liblzma, all via FFI.

use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};

// ---- hp_package.py ----------------------------------------------------------

const SOFTPAQ_MD5: &str = "9877c69c4f4b57a00f9e4afbcd9baacc";
const RPM_NAME: &str = "SP84530/Validity-Sensor-Setup-4.5-136.0.x86_64.rpm";
const PROGRAM: &str = "usr/sbin/validity-sensor";
const PROGRAM_SHA256: &str = "089322826391fad7735407c28c986cf016ce5817637589235273ab7bde20d353";
const BASE: u64 = 0x400000; // validity-sensor is not position independent

// libcrypto EVP one-shot digest.
extern "C" {
    fn EVP_md5() -> *const c_void;
    fn EVP_sha256() -> *const c_void;
    fn EVP_Digest(
        data: *const c_void,
        count: usize,
        md: *mut u8,
        size: *mut c_uint,
        ty: *const c_void,
        engine: *mut c_void,
    ) -> c_int;
}

fn digest(data: &[u8], sha256: bool) -> Vec<u8> {
    let mut out = [0u8; 64];
    let mut len: c_uint = 0;
    let ty = unsafe {
        if sha256 {
            EVP_sha256()
        } else {
            EVP_md5()
        }
    };
    let dummy = 0u8;
    let ptr = if data.is_empty() {
        (&dummy as *const u8).cast::<c_void>()
    } else {
        data.as_ptr().cast::<c_void>()
    };
    let ok = unsafe {
        EVP_Digest(
            ptr,
            data.len(),
            out.as_mut_ptr(),
            &mut len,
            ty,
            std::ptr::null_mut(),
        )
    };
    assert!(ok == 1, "EVP_Digest failed");
    out[..len as usize].to_vec()
}

fn hex_lower(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

// zlib inflate (gzip via windowBits 31).
#[repr(C)]
struct ZStream {
    next_in: *const u8,
    avail_in: c_uint,
    total_in: c_ulong,
    next_out: *mut u8,
    avail_out: c_uint,
    total_out: c_ulong,
    msg: *const c_char,
    state: *mut c_void,
    zalloc: Option<extern "C" fn(*mut c_void, c_uint, c_uint) -> *mut c_void>,
    zfree: Option<extern "C" fn(*mut c_void, *mut c_void)>,
    opaque: *mut c_void,
    data_type: c_int,
    adler: c_ulong,
    reserved: c_ulong,
}

extern "C" {
    fn zlibVersion() -> *const c_char;
    fn inflateInit2_(
        strm: *mut ZStream,
        window_bits: c_int,
        version: *const c_char,
        stream_size: c_int,
    ) -> c_int;
    fn inflate(strm: *mut ZStream, flush: c_int) -> c_int;
    fn inflateEnd(strm: *mut ZStream) -> c_int;
}

const Z_OK: c_int = 0;
const Z_STREAM_END: c_int = 1;
const Z_BUF_ERROR: c_int = -5;

/// One gzip member: (decompressed, bytes consumed). Python's
/// gzip.decompress reads concatenated members and ignores trailing
/// zero padding; gzip_decompress below mirrors that.
fn gzip_member(data: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let mut strm: ZStream = unsafe { std::mem::zeroed() };
    let ret = unsafe {
        inflateInit2_(
            &mut strm,
            31,
            zlibVersion(),
            std::mem::size_of::<ZStream>() as c_int,
        )
    };
    if ret != Z_OK {
        return Err(format!("Error {ret} while decompressing data"));
    }
    let mut out: Vec<u8> = Vec::new();
    let mut in_pos = 0usize;
    let result = loop {
        if strm.avail_in == 0 && in_pos < data.len() {
            let chunk = (data.len() - in_pos).min(c_uint::MAX as usize);
            strm.next_in = unsafe { data.as_ptr().add(in_pos) };
            strm.avail_in = chunk as c_uint;
            in_pos += chunk;
        }
        let spare = 65536usize;
        out.reserve(spare);
        strm.next_out = unsafe { out.as_mut_ptr().add(out.len()) };
        strm.avail_out = spare as c_uint;
        let before_in = strm.total_in;
        let before_out = strm.total_out;
        let ret = unsafe { inflate(&mut strm, 0) };
        let produced = (strm.total_out - before_out) as usize;
        unsafe { out.set_len(out.len() + produced) };
        match ret {
            Z_STREAM_END => break Ok((out, strm.total_in as usize)),
            Z_OK | Z_BUF_ERROR => {
                let progressed = strm.total_in != before_in || strm.total_out != before_out;
                if !progressed && in_pos >= data.len() && strm.avail_in == 0 {
                    break Err(
                        "Compressed file ended before the end-of-stream marker was reached"
                            .to_string(),
                    );
                }
            }
            _ => {
                let msg = if strm.msg.is_null() {
                    format!("Error {ret} while decompressing data")
                } else {
                    let cstr = unsafe { std::ffi::CStr::from_ptr(strm.msg) };
                    let text = cstr.to_string_lossy();
                    // Python's gzip raises BadGzipFile("CRC check failed")
                    // where zlib says "incorrect data check".
                    if text.contains("incorrect data check") {
                        "CRC check failed".to_string()
                    } else {
                        format!("Error {ret} while decompressing data: {text}")
                    }
                };
                break Err(msg);
            }
        }
    };
    unsafe { inflateEnd(&mut strm) };
    result
}

fn gzip_decompress(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if rest.iter().all(|&b| b == 0) {
            break; // trailing zero padding, as Python ignores
        }
        if rest.len() < 2 || rest[..2] != [0x1f, 0x8b] {
            let head = &rest[..rest.len().min(2)];
            return Err(format!("Not a gzipped file ({})", py_repr_bytes(head)));
        }
        let (member, used) = gzip_member(rest)?;
        out.extend_from_slice(&member);
        rest = &rest[used..];
    }
    Ok(out)
}

fn py_repr_bytes(data: &[u8]) -> String {
    let mut out = String::from("b'");
    for &b in data {
        match b {
            b'\'' => out.push_str("\\'"),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('\'');
    out
}

// liblzma: lzma_stream layout from /usr/include/lzma/base.h
// (LZMA_STREAM_INIT is all zeros: reserved enums are 0).
#[repr(C)]
struct LzmaStream {
    next_in: *const u8,
    avail_in: usize,
    total_in: u64,
    next_out: *mut u8,
    avail_out: usize,
    total_out: u64,
    allocator: *const c_void,
    internal: *mut c_void,
    reserved_ptr1: *mut c_void,
    reserved_ptr2: *mut c_void,
    reserved_ptr3: *mut c_void,
    reserved_ptr4: *mut c_void,
    seek_pos: u64,
    reserved_int2: u64,
    reserved_int3: usize,
    reserved_int4: usize,
    reserved_enum1: c_int,
    reserved_enum2: c_int,
}

extern "C" {
    fn lzma_auto_decoder(strm: *mut LzmaStream, memlimit: u64, flags: u32) -> c_int;
    fn lzma_alone_decoder(strm: *mut LzmaStream, memlimit: u64) -> c_int;
    fn lzma_code(strm: *mut LzmaStream, action: c_int) -> c_int;
    fn lzma_end(strm: *mut LzmaStream);
}

const LZMA_OK: c_int = 0;
const LZMA_STREAM_END: c_int = 1;
const LZMA_FINISH: c_int = 3;

fn lzma_error(ret: c_int) -> String {
    // Python's LZMAError messages for the common cases.
    match ret {
        4 => "Cannot allocate memory".to_string(), // LZMA_MEM_ERROR
        5 => "Memory limit reached".to_string(),   // LZMA_MEMLIMIT_ERROR
        7 => "Input format not supported by decoder".to_string(), // LZMA_FORMAT_ERROR
        8 => "Unsupported options in input".to_string(), // LZMA_OPTIONS_ERROR
        9 => "Corrupt input data".to_string(),     // LZMA_DATA_ERROR
        _ => format!("Error {ret} while decompressing data"),
    }
}

/// One xz/lzma-alone stream: (decompressed, bytes consumed).
fn lzma_stream(data: &[u8], alone: bool) -> Result<(Vec<u8>, usize), String> {
    let mut strm: LzmaStream = unsafe { std::mem::zeroed() };
    let ret = unsafe {
        if alone {
            lzma_alone_decoder(&mut strm, u64::MAX)
        } else {
            lzma_auto_decoder(&mut strm, u64::MAX, 0)
        }
    };
    if ret != LZMA_OK {
        return Err(lzma_error(ret));
    }
    strm.next_in = data.as_ptr();
    strm.avail_in = data.len();
    let mut out: Vec<u8> = Vec::new();
    let result = loop {
        let spare = 65536usize;
        out.reserve(spare);
        strm.next_out = unsafe { out.as_mut_ptr().add(out.len()) };
        strm.avail_out = spare;
        let before_in = strm.total_in;
        let before_out = strm.total_out;
        let ret = unsafe { lzma_code(&mut strm, LZMA_FINISH) };
        let produced = (strm.total_out - before_out) as usize;
        unsafe { out.set_len(out.len() + produced) };
        match ret {
            LZMA_STREAM_END => break Ok((out, strm.total_in as usize)),
            LZMA_OK => {
                if strm.total_in == before_in && strm.total_out == before_out {
                    break Err(
                        "Compressed data ended before the end-of-stream marker was reached"
                            .to_string(),
                    );
                }
            }
            _ => break Err(lzma_error(ret)),
        }
    };
    unsafe { lzma_end(&mut strm) };
    result
}

/// Python's lzma.decompress: concatenated xz streams are joined; anything
/// after the first stream that does not decode is ignored, as is trailing
/// data after an lzma-alone stream.
fn lzma_decompress(data: &[u8], alone: bool) -> Result<Vec<u8>, String> {
    let (mut out, used) = lzma_stream(data, alone)?;
    if alone {
        return Ok(out);
    }
    let mut rest = &data[used..];
    loop {
        // xz stream padding is zero bytes to a multiple of four.
        let skipped = rest.iter().take_while(|&&b| b == 0).count();
        rest = &rest[skipped..];
        if rest.is_empty() {
            return Ok(out);
        }
        match lzma_stream(rest, false) {
            Ok((more, used)) => {
                out.extend_from_slice(&more);
                rest = &rest[used..];
            }
            Err(_) => return Ok(out),
        }
    }
}

/// The decompressed cpio payload of an RPM.
fn rpm_payload(rpm: &[u8]) -> Result<Vec<u8>, String> {
    if !rpm.starts_with(b"\xed\xab\xee\xdb") {
        return Err("not an RPM".to_string());
    }
    let mut pos = 96usize; // lead
    for pad in [true, false] {
        // signature header (8-aligned), then header
        if rpm.get(pos..pos + 3) != Some(b"\x8e\xad\xe8".as_slice()) {
            return Err("bad RPM header".to_string());
        }
        let field = |off: usize| -> Result<u32, String> {
            rpm.get(pos + off..pos + off + 4)
                .map(|s| u32::from_be_bytes(s.try_into().unwrap()))
                .ok_or_else(|| "bad RPM header".to_string())
        };
        let nindex = field(8)? as usize;
        let hsize = field(12)? as usize;
        pos = pos
            .saturating_add(16)
            .saturating_add(16usize.saturating_mul(nindex))
            .saturating_add(hsize);
        if pad {
            pos = pos.saturating_add(7) & !7;
        }
    }
    let payload = rpm.get(pos..).unwrap_or(&[]);
    if payload.starts_with(b"\xfd7zXZ\0") {
        lzma_decompress(payload, false)
    } else if payload.starts_with(b"\x1f\x8b") {
        gzip_decompress(payload)
    } else {
        lzma_decompress(payload, true)
    }
}

fn py_slice(data: &[u8], start: i128, stop: i128) -> &[u8] {
    let len = data.len() as i128;
    let clamp = |i: i128| {
        if i < 0 {
            (len + i).max(0)
        } else {
            i.min(len)
        }
    };
    let (a, b) = (clamp(start), clamp(stop));
    if a >= b {
        &[]
    } else {
        &data[a as usize..b as usize]
    }
}

/// One file from a cpio archive in newc format.
fn cpio_file(cpio: &[u8], name: &str) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    while pos + 110 <= cpio.len() {
        let hdr = &cpio[pos..pos + 110];
        if &hdr[..6] != b"070701" && &hdr[..6] != b"070702" {
            return Err("unexpected cpio format".to_string());
        }
        let field = |range: std::ops::Range<usize>| -> Result<i128, String> {
            let text = std::str::from_utf8(&hdr[range]).unwrap_or("");
            // int(text, 16): whitespace, sign and digit separators allowed.
            let cleaned: String = text.trim().chars().filter(|c| *c != '_').collect();
            i128::from_str_radix(cleaned.trim_start_matches('+'), 16)
                .or_else(|_| {
                    cleaned
                        .strip_prefix('-')
                        .and_then(|s| i128::from_str_radix(s, 16).ok())
                        .map(|v| -v)
                        .ok_or(())
                })
                .map_err(|_| {
                    format!(
                        "invalid literal for int() with base 16: {}",
                        py_repr_str(text)
                    )
                })
        };
        let size = field(54..62)?;
        let nlen = field(94..102)?;
        let name_start = pos as i128 + 110;
        let fname_bytes = py_slice(cpio, name_start, name_start + nlen - 1);
        let fname = std::str::from_utf8(fname_bytes).map_err(|_| {
            "'utf-8' codec can't decode bytes in position 0: invalid start byte".to_string()
        })?;
        let start = (pos as i128 + 110 + nlen + 3) & !3;
        if fname == "TRAILER!!!" {
            break;
        }
        if fname.trim_start_matches(['.', '/']) == name {
            return Ok(py_slice(cpio, start, start + size).to_vec());
        }
        let next = (start + size + 3) & !3;
        if next <= pos as i128 {
            // Python would loop on this forever; refuse instead.
            return Err("unexpected cpio format".to_string());
        }
        pos = next as usize;
    }
    Err(format!("{name} not in the package"))
}

/// One entry from a tar archive (ustar, with GNU longname and pax path).
fn tar_file(tar: &[u8], name: &str) -> Result<Vec<u8>, String> {
    let not_found = || format!("\"filename '{}' not found\"", name);
    let mut pos = 0usize;
    let mut long_name: Option<String> = None;
    while pos + 512 <= tar.len() {
        let hdr = &tar[pos..pos + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        // Header checksum: sum with the checksum field read as spaces.
        let stored = tar_octal(&hdr[148..156]).unwrap_or(-1);
        let sum: i64 = hdr
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    i64::from(b' ')
                } else {
                    i64::from(b)
                }
            })
            .sum();
        if stored != sum {
            return Err("bad checksum".to_string());
        }
        let field = |range: std::ops::Range<usize>| -> String {
            let raw = &hdr[range];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            String::from_utf8_lossy(&raw[..end]).into_owned()
        };
        let size = tar_size(&hdr[124..136]).unwrap_or(0);
        let typeflag = hdr[156];
        let data_start = pos + 512;
        let data = tar
            .get(data_start..data_start.saturating_add(size))
            .unwrap_or(&[]);
        let mut entry_name = field(0..100);
        if &hdr[257..262] == b"ustar" {
            let prefix = field(345..500);
            if !prefix.is_empty() {
                entry_name = format!("{prefix}/{entry_name}");
            }
        }
        if let Some(long) = long_name.take() {
            entry_name = long;
        }
        match typeflag {
            b'L' => {
                long_name = Some(
                    String::from_utf8_lossy(data)
                        .trim_end_matches('\0')
                        .to_string(),
                );
            }
            b'x' => {
                // pax extended header: "len key=value\n" records.
                if let Some(path) = pax_path(data) {
                    long_name = Some(path);
                }
            }
            b'0' | 0 if entry_name == name => {
                return Ok(data.to_vec());
            }
            _ => {}
        }
        pos = data_start.saturating_add(size).saturating_add(511) & !511;
    }
    Err(not_found())
}

fn tar_octal(field: &[u8]) -> Option<i64> {
    let text: String = field
        .iter()
        .map(|&b| b as char)
        .collect::<String>()
        .trim_matches([' ', '\0'])
        .to_string();
    if text.is_empty() {
        return Some(0);
    }
    i64::from_str_radix(&text, 8).ok()
}

fn tar_size(field: &[u8]) -> Option<usize> {
    if field[0] & 0x80 != 0 {
        // base-256
        let mut value: usize = usize::from(field[0] & 0x7f);
        for &b in &field[1..] {
            value = value.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        Some(value)
    } else {
        tar_octal(field).and_then(|v| usize::try_from(v).ok())
    }
}

fn pax_path(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    let mut rest: &str = &text;
    while !rest.is_empty() {
        let space = rest.find(' ')?;
        let len: usize = rest[..space].parse().ok()?;
        if len == 0 || len > rest.len() {
            return None;
        }
        let record = &rest[space + 1..len];
        if let Some(path) = record.strip_prefix("path=") {
            return Some(path.trim_end_matches('\n').to_string());
        }
        rest = &rest[len..];
    }
    None
}

/// validity-sensor from sp84530.tar, the RPM inside it, or the program itself.
fn load_program(path: &str) -> Result<Vec<u8>, String> {
    let data = read_file(path)?;
    let program = if data.starts_with(b"\x7fELF") {
        data
    } else {
        let rpm = if data.starts_with(b"\xed\xab\xee\xdb") {
            data
        } else {
            if hex_lower(&digest(&data, false)) != SOFTPAQ_MD5 {
                return Err(format!("{path} is not HP's SoftPaq sp84530 (MD5 mismatch)"));
            }
            tar_file(&data, RPM_NAME)?
        };
        cpio_file(&rpm_payload(&rpm)?, PROGRAM)?
    };
    if hex_lower(&digest(&program, true)) != PROGRAM_SHA256 {
        return Err("validity-sensor is not version 4.5-136 as shipped by HP".to_string());
    }
    Ok(program)
}

struct Patch {
    id: u32,
    version: u8,
    data: Vec<u8>,
}

/// HP's firmware patches: entries of 0x60 bytes with version at +0x20, id
/// at +0x2c, size at +0x44 and a pointer at +0x48 to the patch (02 00,
/// signature length u16, signature, body).
fn patch_table(program: &[u8]) -> Result<Vec<Patch>, String> {
    let mut out = Vec::new();
    let mut e = 0usize;
    while e + 0x60 < program.len() {
        let ptr = u64::from_le_bytes(program[e + 0x48..e + 0x50].try_into().unwrap());
        if (BASE..BASE + program.len() as u64).contains(&ptr) {
            let size = u16::from_le_bytes(program[e + 0x44..e + 0x46].try_into().unwrap());
            let start = (ptr - BASE) as usize;
            let d = &program[start..(start + usize::from(size)).min(program.len())];
            if size > 260 && d.starts_with(b"\x02\0") {
                if d.len() < 4 {
                    return Err("unpack_from requires a buffer of at least 4 bytes".to_string());
                }
                if u16::from_le_bytes(d[2..4].try_into().unwrap()) == 0x100 {
                    out.push(Patch {
                        id: u32::from_le_bytes(program[e + 0x2c..e + 0x30].try_into().unwrap()),
                        version: program[e + 0x20],
                        data: d.to_vec(),
                    });
                }
            }
        }
        e += 8;
    }
    Ok(out)
}

fn py_hex(n: i128) -> String {
    if n < 0 {
        format!("-0x{:x}", -n)
    } else {
        format!("0x{n:x}")
    }
}

/// The patch with this id, version and size (ids and versions alone repeat
/// across lists).
fn find_patch(
    table: &[Patch],
    pid: i128,
    version: i128,
    size: i128,
    sha256_prefix: &str,
) -> Result<Vec<u8>, String> {
    for e in table {
        if i128::from(e.id) == pid
            && i128::from(e.version) == version
            && e.data.len() as i128 == size
        {
            if !hex_lower(&digest(&e.data, true)).starts_with(sha256_prefix) {
                return Err(format!(
                    "patch {} v{version} differs from the expected one",
                    py_hex(pid)
                ));
            }
            return Ok(e.data.clone());
        }
    }
    Err(format!(
        "patch {} v{version} ({size} bytes) not in HP's patch table",
        py_hex(pid)
    ))
}

// ---- build-commands.py ------------------------------------------------------

const MAGIC: &[u8] = b"VFS495C2";
const FLAG_FLASH_SIGNATURE: u8 = 1;
const NO_KEY: i128 = 0xFFFF;
const LINE_WIDTH: usize = 264;

fn phase_number(name: &str) -> Option<u8> {
    Some(match name {
        "pre" => 0,
        "hello" => 1,
        "setup" => 2,
        "rearm" => 3,
        "arm" => 4,
        "descramble" => 5,
        "close" => 6,
        _ => return None,
    })
}

fn flash_label(pid: i128, version: i128) -> Result<Vec<u8>, String> {
    let pid = pack_int(&Json::Int(pid), 'I', 0xFFFF_FFFF)? as u32;
    let version = pack_int(&Json::Int(version), 'B', 0xFF)? as u8;
    let mut out = pid.to_le_bytes().to_vec();
    out.push(version);
    out.extend_from_slice(b"PS\xff");
    Ok(out)
}

fn unpack(value: &Json, expected: usize) -> Result<Vec<i128>, String> {
    let Json::Arr(items) = value else {
        return Err(format!(
            "cannot unpack non-iterable {} object",
            value.type_name()
        ));
    };
    if items.len() < expected {
        return Err(format!(
            "not enough values to unpack (expected {expected}, got {})",
            items.len()
        ));
    }
    if items.len() > expected {
        return Err(format!("too many values to unpack (expected {expected})"));
    }
    items
        .iter()
        .map(|v| {
            v.as_int().ok_or_else(|| {
                format!(
                    "'{}' object cannot be interpreted as an integer",
                    v.type_name()
                )
            })
        })
        .collect()
}

fn build_payload(
    parts: &Json,
    program: &[u8],
    table: &[Patch],
    signatures: &str,
) -> Result<(Vec<u8>, u8), String> {
    let Json::Arr(parts) = parts else {
        return Err(format!("'{}' object is not iterable", parts.type_name()));
    };
    let mut out: Vec<u8> = Vec::new();
    let mut flags = 0u8;
    for p in parts {
        if let Some(hex) = p.get("hex") {
            let Json::Str(hex) = hex else {
                return Err(format!(
                    "fromhex() argument must be str, not {}",
                    hex.type_name()
                ));
            };
            out.extend_from_slice(&hex_decode(hex)?);
        } else if let Some(zero) = p.get("zero") {
            let n = zero.as_int().ok_or_else(|| {
                format!(
                    "'{}' object cannot be interpreted as an integer",
                    zero.type_name()
                )
            })?;
            if n < 0 {
                return Err("negative count".to_string());
            }
            let n = usize::try_from(n).map_err(|_| "out of memory".to_string())?;
            out.try_reserve(n)
                .map_err(|_| "out of memory".to_string())?;
            out.resize(out.len() + n, 0);
        } else if let Some(hp) = p.get("hp") {
            let v = unpack(hp, 2)?;
            out.extend_from_slice(py_slice(program, v[0], v[0] + v[1]));
        } else if let Some(patch) = p.get("patch") {
            let v = unpack(patch, 3)?;
            let (pid, version, size) = (v[0], v[1], v[2]);
            let sha = p.get("sha256").ok_or_else(|| py_repr_str("sha256"))?;
            let Json::Str(sha) = sha else {
                return Err(format!(
                    "startswith first arg must be str, not {}",
                    sha.type_name()
                ));
            };
            let data = find_patch(table, pid, version, size, sha)?;
            let signature = p.get("signature").ok_or_else(|| py_repr_str("signature"))?;
            if matches!(signature, Json::Str(s) if s == "flash") && signatures == "flash" {
                if out != [0x06] {
                    return Err("a signed patch must follow the 06 command byte".to_string());
                }
                let mut labelled = flash_label(pid, version)?;
                labelled.extend_from_slice(&out);
                out = labelled;
                flags |= FLAG_FLASH_SIGNATURE;
            }
            out.extend_from_slice(&data);
        } else {
            return Err(format!("unknown recipe part {}", py_repr(p)));
        }
    }
    Ok((out, flags))
}

fn descramble_table(runs: &Json) -> Result<Vec<u8>, String> {
    let Json::Arr(runs) = runs else {
        return Err(format!("'{}' object is not iterable", runs.type_name()));
    };
    let mut table: Vec<Option<i128>> = vec![None; LINE_WIDTH];
    for run in runs {
        let v = unpack(run, 4)?;
        let (lo, hi, to_lo, to_hi) = (v[0], v[1], v[2], v[3]);
        let step: i128 = if to_hi >= to_lo { 1 } else { -1 };
        let mut k: i128 = 0;
        let mut i = lo;
        while i <= hi {
            let idx = if i < 0 { i + LINE_WIDTH as i128 } else { i };
            if !(0..LINE_WIDTH as i128).contains(&idx) {
                return Err("list assignment index out of range".to_string());
            }
            table[idx as usize] = Some(to_lo + step * k);
            k += 1;
            i += 1;
        }
    }
    let mut sorted: Vec<i128> = table.iter().map(|v| v.unwrap_or(-1)).collect();
    sorted.sort_unstable();
    if table.iter().any(Option::is_none) || sorted != (0..LINE_WIDTH as i128).collect::<Vec<_>>() {
        return Err("descramble runs do not form a permutation".to_string());
    }
    let mut out = Vec::with_capacity(LINE_WIDTH * 2);
    for v in table {
        out.extend_from_slice(&(v.unwrap() as u16).to_le_bytes());
    }
    Ok(out)
}

fn build(recipe: &Json, program: &[u8], signatures: &str) -> Result<Vec<u8>, String> {
    let table = patch_table(program)?;
    let commands = recipe
        .get("commands")
        .ok_or_else(|| py_repr_str("commands"))?;
    let Json::Arr(commands) = commands else {
        return Err(format!("'{}' object is not iterable", commands.type_name()));
    };
    let mut entries: Vec<Vec<u8>> = Vec::new();
    for c in commands {
        if c.get("omit").is_some_and(Json::truthy) {
            continue; // HP sends it, the driver does not need it
        }
        let phase_value = c.get("phase").ok_or_else(|| py_repr_str("phase"))?;
        let phase = match phase_value {
            Json::Str(name) => phase_number(name).ok_or_else(|| py_repr(phase_value))?,
            other => return Err(py_repr(other)),
        };
        let (payload, flags) = if let Some(runs) = c.get("descramble") {
            (descramble_table(runs)?, 0)
        } else {
            let parts = c.get("parts").ok_or_else(|| py_repr_str("parts"))?;
            build_payload(parts, program, &table, signatures)?
        };
        let key_offset = match c.get("key_offset") {
            Some(v) => pack_int(v, 'H', 0xFFFF)?,
            None => NO_KEY,
        };
        let data_len = match c.get("data_len") {
            Some(v) => pack_int(v, 'I', 0xFFFF_FFFF)?,
            None => 0,
        };
        let mut entry = Vec::with_capacity(12 + payload.len());
        entry.push(phase);
        entry.push(flags);
        entry.extend_from_slice(&(key_offset as u16).to_le_bytes());
        entry.extend_from_slice(&(data_len as u32).to_le_bytes());
        entry.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        entry.extend_from_slice(&payload);
        entries.push(entry);
    }
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&entry);
    }
    Ok(out)
}

// ---- argparse parity --------------------------------------------------------

struct Args {
    source: String,
    out: String,
    signatures: String,
    recipe: Option<String>,
}

fn usage(prog: &str) -> String {
    let head = format!("usage: {prog} [-h] [--signatures {{flash,rsa}}] [--recipe RECIPE]");
    if head.len() + " source out".len() <= 80 {
        format!("{head} source out\n")
    } else {
        let indent = " ".repeat("usage: ".len() + prog.len() + 1);
        format!("{head}\n{indent}source out\n")
    }
}

fn argparse_error(prog: &str, msg: &str) -> ! {
    eprint!("{}", usage(prog));
    eprintln!("{prog}: error: {msg}");
    std::process::exit(2);
}

fn print_help(prog: &str) -> ! {
    print!("{}", usage(prog));
    print!(
        "\npositional arguments:\n  source\n  out\n\noptions:\n  \
         -h, --help            show this help message and exit\n  \
         --signatures {{flash,rsa}}\n  --recipe RECIPE\n"
    );
    std::process::exit(0);
}

/// argparse treats -1 / -.5 as positionals (no negative-number options).
fn option_like(arg: &str) -> bool {
    if arg.len() < 2 || !arg.starts_with('-') {
        return false;
    }
    let rest = &arg[1..];
    let negative_number = rest
        .strip_prefix('.')
        .map_or(rest, |r| r)
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
        && !rest.starts_with("--");
    !negative_number
}

fn parse_args(prog: &str, argv: &[String]) -> Args {
    let mut positionals: Vec<String> = Vec::new();
    let mut extras: Vec<String> = Vec::new();
    let mut signatures = "flash".to_string();
    let mut recipe: Option<String> = None;
    let mut only_positional = false;
    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        i += 1;
        if only_positional || !option_like(arg) {
            if positionals.len() < 2 {
                positionals.push(arg.clone());
            } else {
                extras.push(arg.clone());
            }
            continue;
        }
        if arg == "--" {
            only_positional = true;
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let matches: Vec<&str> = ["help", "signatures", "recipe"]
                .into_iter()
                .filter(|opt| opt.starts_with(name))
                .collect();
            if name.is_empty() && matches.len() > 1 {
                argparse_error(
                    prog,
                    &format!("ambiguous option: {arg} could match --help, --signatures, --recipe"),
                );
            }
            let Some(opt) = matches.first().filter(|_| matches.len() == 1) else {
                extras.push(arg.clone());
                continue;
            };
            if *opt == "help" {
                if let Some(v) = inline {
                    argparse_error(
                        prog,
                        &format!("argument -h/--help: ignored explicit argument '{v}'"),
                    );
                }
                print_help(prog);
            }
            let value = match inline {
                Some(v) => v,
                None => {
                    if i < argv.len() && !option_like(&argv[i]) {
                        let v = argv[i].clone();
                        i += 1;
                        v
                    } else {
                        argparse_error(prog, &format!("argument --{opt}: expected one argument"));
                    }
                }
            };
            if *opt == "signatures" {
                if value != "flash" && value != "rsa" {
                    argparse_error(
                        prog,
                        &format!(
                            "argument --signatures: invalid choice: '{value}' \
                             (choose from 'flash', 'rsa')"
                        ),
                    );
                }
                signatures = value;
            } else {
                recipe = Some(value);
            }
            continue;
        }
        // Short options: only -h exists; -hx shows help, anything else is
        // collected as unrecognized (argparse reports missing required
        // arguments first).
        let short = &arg[1..];
        if let Some(rest) = short.strip_prefix('h') {
            if let Some(v) = rest.strip_prefix('=') {
                argparse_error(
                    prog,
                    &format!("argument -h/--help: ignored explicit argument '{v}'"),
                );
            }
            print_help(prog);
        }
        extras.push(arg.clone());
    }
    if positionals.len() < 2 {
        let missing: Vec<&str> = ["source", "out"][positionals.len()..].to_vec();
        argparse_error(
            prog,
            &format!(
                "the following arguments are required: {}",
                missing.join(", ")
            ),
        );
    }
    if !extras.is_empty() {
        argparse_error(
            prog,
            &format!("unrecognized arguments: {}", extras.join(" ")),
        );
    }
    Args {
        source: positionals[0].clone(),
        out: positionals[1].clone(),
        signatures,
        recipe,
    }
}

fn main() {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let prog = argv
        .first()
        .map(|a| {
            std::path::Path::new(a)
                .file_name()
                .map_or_else(|| a.clone(), |n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "build-commands".to_string());
    let args = parse_args(&prog, &argv[1.min(argv.len())..]);
    let recipe_path = args.recipe.clone().unwrap_or_else(|| {
        find_repo_root().map_or_else(
            || "driver/recipe/vfs495-recipe.json".to_string(),
            |root| {
                root.join("driver/recipe/vfs495-recipe.json")
                    .to_string_lossy()
                    .into_owned()
            },
        )
    });
    // Python evaluates the recipe before the source; keep that order.
    let result = (|| -> Result<Vec<u8>, String> {
        let recipe = parse_json(&read_text(&recipe_path)?)?;
        let program = load_program(&args.source)?;
        build(&recipe, &program, &args.signatures)
    })();
    let blob = match result {
        Ok(blob) => blob,
        Err(e) => {
            eprintln!("build-commands: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = write_file(&args.out, &blob) {
        eprintln!("build-commands: {e}");
        std::process::exit(1);
    }
    println!(
        "wrote {}: {} bytes ({} signatures)",
        args.out,
        blob.len(),
        args.signatures
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_program() -> Vec<u8> {
        let mut program = vec![0u8; 0x2000];
        program[0..4].copy_from_slice(b"\x7fELF");
        let mut patch = vec![0x02, 0x00, 0x00, 0x01];
        patch.extend((0..300u32).map(|i| (i * 7) as u8));
        program[0x1000..0x1000 + patch.len()].copy_from_slice(&patch);
        let e = 0x800;
        program[e + 0x20] = 7;
        program[e + 0x2c..e + 0x30].copy_from_slice(&1u32.to_le_bytes());
        program[e + 0x44..e + 0x46].copy_from_slice(&(patch.len() as u16).to_le_bytes());
        program[e + 0x48..e + 0x50].copy_from_slice(&(BASE + 0x1000).to_le_bytes());
        for i in 0..16 {
            program[0x900 + i] = 0xa0 + i as u8;
        }
        program
    }

    /// Expected hashes from the Python build() on the same synthetic
    /// program and recipe (flash label, omit, hp/zero/hex parts and the
    /// real recipe's descramble runs).
    #[test]
    fn build_matches_python() {
        let recipe = parse_json(
            r#"{"commands":[
              {"phase":"pre","parts":[{"hex":"01"}]},
              {"phase":"pre","data_len":128,"parts":[{"hex":"06"},
                {"patch":[1,7,304],"sha256":"b99d2fce3749c8f5","signature":"flash"}]},
              {"phase":"setup","key_offset":20,"parts":[{"hp":[2304,16]},{"zero":3},{"hex":"ff"}]},
              {"phase":"setup","parts":[{"hex":"1a"}],"omit":"reason"},
              {"phase":"descramble","descramble":[[0,199,199,0],[200,241,262,221],
                                                  [242,242,263,263],[243,263,220,200]]}
            ]}"#,
        )
        .unwrap();
        let program = synthetic_program();
        let flash = build(&recipe, &program, "flash").unwrap();
        assert_eq!(flash.len(), 922);
        assert_eq!(
            hex_lower(&digest(&flash, true)),
            "cc7fb4aaa53a7f66464b4699b9c49dbeaa7f67b68509faa4de1a21d849800667"
        );
        let rsa = build(&recipe, &program, "rsa").unwrap();
        assert_eq!(rsa.len(), 914);
        assert_eq!(
            hex_lower(&digest(&rsa, true)),
            "735797863c399963354047fa608f40e3f7c364797df8a57396669045fd7e68c0"
        );
    }

    /// Fixtures produced by Python gzip/lzma of
    /// b"hello cpio world, hello validity-sensor! " * 20.
    #[test]
    fn decompressors_match_python_fixtures() {
        let want = "44ab72ad2a33e0eac31443564e5649fead7e2c641bf08b444f4f0785c020ef3b";
        let gzip = hex_decode(
            "1f8b0800000000000203cb48cdc9c957482ec8cc5728cf2fca49d151c8008b9425e664a6649654ea16a7e615e71729428547158e2a1cf10a011a5415a634030000",
        )
        .unwrap();
        let xz = hex_decode(
            "fd377a585a000004e6d6b4460200210116000000742fe5a3e00333002f5d00341949ee8de9121433c728148dd002906d8032ff1f78c5a6da41abd23e88a5bd655d3d462419c8016d61270caf80000000461d634d63869b7300014bb4060000007adfe666b1c467fb020000000004595a",
        )
        .unwrap();
        let alone = hex_decode(
            "5d00008000ffffffffffffffff00341949ee8de9121433c728148dd002906d8032ff1f78c5a6da41abd23e88a5bd655d3d462419c8016d6127150893fffffc170000",
        )
        .unwrap();
        for out in [
            gzip_decompress(&gzip).unwrap(),
            gzip_decompress(&[gzip.clone(), gzip.clone()].concat()).unwrap()[..820].to_vec(),
            lzma_decompress(&xz, false).unwrap(),
            lzma_decompress(&[xz.clone(), xz.clone()].concat(), false).unwrap()[..820].to_vec(),
            lzma_decompress(&alone, true).unwrap(),
        ] {
            assert_eq!(out.len(), 820);
            assert_eq!(hex_lower(&digest(&out, true)), want);
        }
        assert!(gzip_decompress(&gzip[..20]).is_err());
        assert!(lzma_decompress(&xz[..20], false).is_err());
        assert!(lzma_decompress(b"junkjunkjunkjunk", true).is_err());
    }

    /// Error strings match the Python build() (PackageError/KeyError/
    /// ValueError/struct.error messages; the CLI prefixes them).
    #[test]
    fn build_errors_match_python() {
        let program = vec![0u8; 0x2000];
        for (recipe, want) in [
            (r#"{"commands":[{"phase":"nope","parts":[]}]}"#, "'nope'"),
            (r#"{"commands":[{"parts":[]}]}"#, "'phase'"),
            (
                r#"{"commands":[{"phase":"pre","parts":[{"wat":1}]}]}"#,
                "unknown recipe part {'wat': 1}",
            ),
            (
                r#"{"commands":[{"phase":"pre","parts":[{"hex":"zz"}]}]}"#,
                "non-hexadecimal number found in fromhex() arg at position 0",
            ),
            (
                r#"{"commands":[{"phase":"pre","parts":[{"zero":-1}]}]}"#,
                "negative count",
            ),
            ("{}", "'commands'"),
            (
                r#"{"commands":[{"phase":"pre","key_offset":65536,"parts":[{"hex":"01"}]}]}"#,
                "'H' format requires 0 <= number <= 65535",
            ),
            (
                r#"{"commands":[{"phase":"pre","parts":[{"hex":"06"},{"patch":[1,7,1524],"sha256":"7585","signature":"flash"}]}]}"#,
                "patch 0x1 v7 (1524 bytes) not in HP's patch table",
            ),
        ] {
            let recipe = parse_json(recipe).unwrap();
            assert_eq!(build(&recipe, &program, "flash").unwrap_err(), want);
        }
    }

    fn tar_entry(name: &str, prefix: &str, typeflag: u8, data: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        for b in &mut hdr[148..156] {
            *b = b' ';
        }
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut out = hdr.to_vec();
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
        out
    }

    #[test]
    fn tar_reader() {
        // ustar prefix split, as GNU tar writes long names.
        let mut tar = tar_entry("other.txt", "", b'0', b"nope");
        tar.extend(tar_entry(
            "Validity-Sensor-Setup-4.5-136.0.x86_64.rpm",
            "SP84530",
            b'0',
            b"rpm-bytes",
        ));
        tar.extend([0u8; 1024]);
        assert_eq!(tar_file(&tar, RPM_NAME).unwrap(), b"rpm-bytes");
        assert_eq!(
            tar_file(&tar, "missing").unwrap_err(),
            "\"filename 'missing' not found\""
        );
        // GNU longname entry.
        let mut tar = tar_entry("././@LongLink", "", b'L', b"a/very/long/name\0");
        tar.extend(tar_entry("short", "", b'0', b"data"));
        assert_eq!(tar_file(&tar, "a/very/long/name").unwrap(), b"data");
        // Corrupt header checksum.
        tar[10] ^= 0xff;
        assert_eq!(
            tar_file(&tar, "a/very/long/name").unwrap_err(),
            "bad checksum"
        );
    }

    #[test]
    fn json_and_hex_edges() {
        let v = parse_json(r#"{"a":[1,true,null,"x\né",1.5],"a":2}"#).unwrap();
        assert_eq!(py_repr(&v), "{'a': 2}");
        assert!(parse_json("[1,]").is_err());
        assert_eq!(
            parse_json("{").unwrap_err(),
            "Expecting property name enclosed in double quotes: line 1 column 2 (char 1)"
        );
        assert_eq!(hex_decode(" 01 02 ").unwrap(), [1, 2]);
        assert_eq!(
            hex_decode("0 1").unwrap_err(),
            "non-hexadecimal number found in fromhex() arg at position 1"
        );
    }
}
// ---- Minimal JSON (objects/arrays/strings/numbers/bool/null) --------------
// Zero external crates, so the subset of Python's json module these tools
// need is implemented here: insertion-ordered objects (duplicate keys keep
// the first position and the last value, like Python), string escapes
// including \u surrogate pairs, NaN/Infinity, and Python-style error
// messages with line/column/char. Lone surrogates become U+FFFD (a Rust
// String cannot hold them; Python can).

#[derive(Clone, Debug)]
enum Json {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    #[allow(dead_code)] // used by build-commands (omit), not make-commands
    fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(b) => *b,
            Json::Int(i) => *i != 0,
            Json::Float(f) => *f != 0.0,
            Json::Str(s) => !s.is_empty(),
            Json::Arr(a) => !a.is_empty(),
            Json::Obj(o) => !o.is_empty(),
        }
    }

    /// Python int semantics: bool is an int subclass, float is not an int.
    fn as_int(&self) -> Option<i128> {
        match self {
            Json::Int(i) => Some(*i),
            Json::Bool(b) => Some(i128::from(*b)),
            _ => None,
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Json::Null => "NoneType",
            Json::Bool(_) => "bool",
            Json::Int(_) => "int",
            Json::Float(_) => "float",
            Json::Str(_) => "str",
            Json::Arr(_) => "list",
            Json::Obj(_) => "dict",
        }
    }
}

fn py_repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn py_repr(v: &Json) -> String {
    match v {
        Json::Null => "None".to_string(),
        Json::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        Json::Int(i) => i.to_string(),
        Json::Float(f) => {
            if f.is_nan() {
                "nan".to_string()
            } else if f.is_infinite() {
                if *f > 0.0 { "inf" } else { "-inf" }.to_string()
            } else if f.fract() == 0.0 && f.abs() < 1e16 {
                format!("{f:.1}")
            } else {
                format!("{f}")
            }
        }
        Json::Str(s) => py_repr_str(s),
        Json::Arr(a) => {
            let items: Vec<String> = a.iter().map(py_repr).collect();
            format!("[{}]", items.join(", "))
        }
        Json::Obj(o) => {
            let items: Vec<String> = o
                .iter()
                .map(|(k, v)| format!("{}: {}", py_repr_str(k), py_repr(v)))
                .collect();
            format!("{{{}}}", items.join(", "))
        }
    }
}

struct JsonParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn error(&self, msg: &str, pos: usize) -> String {
        let prefix = &self.text[..pos.min(self.text.len())];
        let line = prefix.matches('\n').count() + 1;
        let col = prefix.rsplit('\n').next().map_or(0, |s| s.chars().count()) + 1;
        let ch = prefix.chars().count();
        format!("{msg}: line {line} column {col} (char {ch})")
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse(&mut self) -> Result<Json, String> {
        let v = self.value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.error("Extra data", self.pos));
        }
        Ok(v)
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 1000 {
            return Err("maximum recursion depth exceeded while decoding a JSON object".into());
        }
        self.skip_ws();
        let start = self.pos;
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') if self.literal("true") => Ok(Json::Bool(true)),
            Some(b'f') if self.literal("false") => Ok(Json::Bool(false)),
            Some(b'n') if self.literal("null") => Ok(Json::Null),
            Some(b'N') if self.literal("NaN") => Ok(Json::Float(f64::NAN)),
            Some(b'I') if self.literal("Infinity") => Ok(Json::Float(f64::INFINITY)),
            Some(b'-') if self.text[self.pos..].starts_with("-Infinity") => {
                self.pos += "-Infinity".len();
                Ok(Json::Float(f64::NEG_INFINITY))
            }
            Some(b'-' | b'0'..=b'9') => self.number(start),
            _ => Err(self.error("Expecting value", start)),
        }
    }

    fn literal(&mut self, lit: &str) -> bool {
        if self.text[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn number(&mut self, start: usize) -> Result<Json, String> {
        let b = self.bytes;
        let mut i = self.pos;
        if b[i] == b'-' {
            i += 1;
        }
        // int part: 0 | [1-9][0-9]*
        match b.get(i) {
            Some(b'0') => i += 1,
            Some(b'1'..=b'9') => {
                while matches!(b.get(i), Some(b'0'..=b'9')) {
                    i += 1;
                }
            }
            _ => return Err(self.error("Expecting value", start)),
        }
        let mut is_float = false;
        if b.get(i) == Some(&b'.') && matches!(b.get(i + 1), Some(b'0'..=b'9')) {
            is_float = true;
            i += 1;
            while matches!(b.get(i), Some(b'0'..=b'9')) {
                i += 1;
            }
        }
        if matches!(b.get(i), Some(b'e' | b'E')) {
            let mut j = i + 1;
            if matches!(b.get(j), Some(b'+' | b'-')) {
                j += 1;
            }
            if matches!(b.get(j), Some(b'0'..=b'9')) {
                is_float = true;
                i = j;
                while matches!(b.get(i), Some(b'0'..=b'9')) {
                    i += 1;
                }
            }
        }
        let s = &self.text[start..i];
        self.pos = i;
        if is_float {
            Ok(Json::Float(s.parse::<f64>().unwrap_or(f64::NAN)))
        } else if let Ok(v) = s.parse::<i128>() {
            Ok(Json::Int(v))
        } else {
            // Beyond i128: Python keeps an exact big int; a float is the
            // closest stand-in (any later range check rejects it anyway).
            Ok(Json::Float(s.parse::<f64>().unwrap_or(f64::INFINITY)))
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let s = self.text.get(self.pos..self.pos + 4)?;
        if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        self.pos += 4;
        u32::from_str_radix(s, 16).ok()
    }

    fn string(&mut self) -> Result<String, String> {
        let start = self.pos;
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err(self.error("Unterminated string starting at", start));
            };
            match c {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let esc_pos = self.pos;
                    self.pos += 1;
                    let Some(e) = self.peek() else {
                        return Err(self.error("Unterminated string starting at", start));
                    };
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let Some(mut cp) = self.hex4() else {
                                return Err(self.error("Invalid \\uXXXX escape", esc_pos));
                            };
                            if (0xD800..0xDC00).contains(&cp) {
                                // High surrogate: combine with a following
                                // \uDC00-\uDFFF if present.
                                let save = self.pos;
                                if self.text[self.pos..].starts_with("\\u") {
                                    self.pos += 2;
                                    if let Some(lo) = self.hex4() {
                                        if (0xDC00..0xE000).contains(&lo) {
                                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                        } else {
                                            self.pos = save;
                                            cp = 0xFFFD;
                                        }
                                    } else {
                                        self.pos = save;
                                        cp = 0xFFFD;
                                    }
                                } else {
                                    cp = 0xFFFD;
                                }
                            } else if (0xDC00..0xE000).contains(&cp) {
                                cp = 0xFFFD;
                            }
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                        _ => return Err(self.error("Invalid \\escape", esc_pos)),
                    }
                }
                0x00..=0x1F => {
                    return Err(self.error("Invalid control character at", self.pos));
                }
                _ => {
                    // Copy one UTF-8 char.
                    let rest = &self.text[self.pos..];
                    let ch_len = rest.chars().next().map_or(1, char::len_utf8);
                    out.push_str(&rest[..ch_len]);
                    self.pos += ch_len;
                }
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, String> {
        self.pos += 1; // {
        let mut pairs: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.error(
                    "Expecting property name enclosed in double quotes",
                    self.pos,
                ));
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.error("Expecting ':' delimiter", self.pos));
            }
            self.pos += 1;
            let val = self.value(depth + 1)?;
            if let Some(slot) = pairs.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = val;
            } else {
                pairs.push((key, val));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                _ => return Err(self.error("Expecting ',' delimiter", self.pos)),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, String> {
        self.pos += 1; // [
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(self.error("Expecting ',' delimiter", self.pos)),
            }
        }
    }
}

fn parse_json(text: &str) -> Result<Json, String> {
    JsonParser {
        text,
        bytes: text.as_bytes(),
        pos: 0,
    }
    .parse()
}

// ---- Python-flavoured helpers ----------------------------------------------

/// bytes.fromhex: ASCII whitespace is ignored between byte pairs only.
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::with_capacity(chars.len() / 2);
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let hi = chars[i].to_digit(16).ok_or_else(|| {
            format!("non-hexadecimal number found in fromhex() arg at position {i}")
        })?;
        let lo = chars
            .get(i + 1)
            .and_then(|c| c.to_digit(16))
            .ok_or_else(|| {
                format!(
                    "non-hexadecimal number found in fromhex() arg at position {}",
                    i + 1
                )
            })?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Ok(out)
}

/// str(OSError) as Python prints it: "[Errno 2] No such file or directory: 'x'".
fn os_error(e: &std::io::Error, path: &str) -> String {
    let msg = e.to_string();
    let msg = match e.raw_os_error() {
        Some(code) => msg
            .strip_suffix(&format!(" (os error {code})"))
            .unwrap_or(&msg)
            .to_string(),
        None => msg,
    };
    match e.raw_os_error() {
        Some(code) => format!("[Errno {code}] {msg}: {}", py_repr_str(path)),
        None => format!("{msg}: {}", py_repr_str(path)),
    }
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| os_error(&e, path))
}

fn read_text(path: &str) -> Result<String, String> {
    let data = read_file(path)?;
    String::from_utf8(data).map_err(|e| {
        let upto = e.utf8_error().valid_up_to();
        format!(
            "'utf-8' codec can't decode byte {:#04x} in position {upto}: invalid start byte",
            e.as_bytes().get(upto).copied().unwrap_or(0)
        )
    })
}

fn write_file(path: &str, data: &[u8]) -> Result<(), String> {
    std::fs::write(path, data).map_err(|e| os_error(&e, path))
}

/// struct.pack range check with Python's message, e.g.
/// "'H' format requires 0 <= number <= 65535".
fn pack_int(v: &Json, fmt: char, max: i128) -> Result<i128, String> {
    let n = v
        .as_int()
        .ok_or_else(|| "required argument is not an integer".to_string())?;
    if !(0..=max).contains(&n) {
        return Err(format!("'{fmt}' format requires 0 <= number <= {max}"));
    }
    Ok(n)
}

/// The repo root: the nearest ancestor of the working directory (then of
/// this executable) that contains driver/recipe/vfs495-recipe.json. The
/// Python tools derive their data paths from their own file location;
/// a compiled binary has no fixed place in the tree, so it walks up.
fn find_repo_root() -> Option<std::path::PathBuf> {
    let marker = std::path::Path::new("driver/recipe/vfs495-recipe.json");
    let mut starts: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            starts.push(dir.to_path_buf());
        }
    }
    for start in starts {
        let mut dir: Option<&std::path::Path> = Some(&start);
        while let Some(d) = dir {
            if d.join(marker).is_file() {
                return Some(d.to_path_buf());
            }
            dir = d.parent();
        }
    }
    None
}
