//! Extract test vectors for vfs495-test from recordings of HP's tool.
//!
//! Rust port of `driver/tests/make-vectors.py`, including the `Direction`
//! record layer, `records` and `load_wire` it imports from
//! `research/session/decrypt.py` (AES-256-CBC + SHA-1 MAC via OpenSSL
//! libcrypto EVP FFI; research/ itself is untouched). Same CLI, output
//! files, printed summary and exit codes: no NAME prints the usage doc
//! to stderr and exits 1, a failed client-record MAC is an error exit,
//! and names are processed in order, earlier ones already written when
//! a later one fails.
//!
//! For each session (captures/session.NAME.jsonl + captures/wire.NAME.log)
//! writes captures/test-vectors/NAME.vec, a text file of hex fields, one
//! per line:
//!
//!   premaster P / client_random R / server_random R / master M / keyblock K
//!   handshake H          ClientHello .. ClientKeyExchange handshake messages, for Finished
//!   finished F           the 36-byte client Finished HP computed
//!   out TYPE PLAIN WIRE  a client record: its plaintext and the record HP sent (header included)
//!   in TRANSFER          a server transfer on the command endpoint, records as received; the
//!                        first one starts with ChangeCipherSpec and the server Finished
//!
//! For a recording with a swipe (arming command followed by an image
//! stream) it also writes NAME.stream (the encrypted stream as received)
//! and NAME.key (image key and IV, 48 bytes), and NAME.flash, the
//! pre-session flash block (RSA key, cached patch signatures). Stale
//! .flash/.key/.stream files from an earlier run are left in place,
//! as in the script.
//!
//! These files hold session secrets and fingerprint data: they stay in
//! the git-ignored captures/.
//!
//! Usage: make-vectors NAME [NAME ...]      e.g. make-vectors nocal run4 swipe1
//!
//! Repository root: the Python script uses its own location
//! (`Path(__file__).resolve().parents[2]`). A compiled binary has no
//! script location, so this port walks up from the executable first
//! (canonicalized, so a binary under driver/tool-rs/target/ finds the
//! checkout it was built in, wherever it is run from), then from the
//! current directory (for a copied/installed binary run inside a
//! checkout). An ancestor counts as the root when it holds a captures/
//! directory or driver/tool-rs/Cargo.toml.

use std::env;
use std::ffi::{c_int, c_void, OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

type Res<T> = Result<T, String>;

/// The script's module docstring, printed to stderr (sys.exit(__doc__),
/// which adds one more newline) when no NAME is given.
const DOC: &str = "\
Extract test vectors for vfs495-test from recordings of HP's tool.

For each session (captures/session.NAME.jsonl + captures/wire.NAME.log) writes
captures/test-vectors/NAME.vec, a text file of hex fields, one per line:

  premaster P / client_random R / server_random R / master M / keyblock K
  handshake H          ClientHello .. ClientKeyExchange handshake messages, for Finished
  finished F           the 36-byte client Finished HP computed
  out TYPE PLAIN WIRE  a client record: its plaintext and the record HP sent (header included)
  in TRANSFER          a server transfer on the command endpoint, records as received; the
                       first one starts with ChangeCipherSpec and the server Finished

For a recording with a swipe (arming command followed by an image stream) it also writes
NAME.stream (the encrypted stream as received) and NAME.key (image key and IV, 48 bytes), and
NAME.flash, the pre-session flash block (RSA key, cached patch signatures).

These files hold session secrets and fingerprint data: they stay in the git-ignored captures/.

Usage: make-vectors.py NAME [NAME ...]      e.g. make-vectors.py nocal run4 swipe1
";

fn io_err(path: &Path, e: &std::io::Error) -> String {
    format!("{}: {e}", path.display())
}

fn repo_root() -> Res<PathBuf> {
    let mut starts = Vec::new();
    if let Ok(exe) = env::current_exe() {
        starts.push(fs::canonicalize(&exe).unwrap_or(exe));
    }
    if let Ok(cwd) = env::current_dir() {
        starts.push(cwd);
    }
    for start in &starts {
        for anc in start.ancestors() {
            if anc.join("captures").is_dir() || anc.join("driver/tool-rs/Cargo.toml").is_file() {
                return Ok(anc.to_path_buf());
            }
        }
    }
    Err(
        "make-vectors: cannot find the repository root (no captures/ or \
         driver/tool-rs/Cargo.toml in any parent of the executable or the \
         working directory)"
            .to_string(),
    )
}

/// bytes.fromhex(): ASCII whitespace is ignored, hex digits either case.
fn hex_decode(s: &str) -> Res<Vec<u8>> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.len() % 2 != 0 {
        return Err(format!("ValueError: Odd-length string: {s:?}"));
    }
    let val = |b: u8| -> Res<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!(
                "ValueError: non-hexadecimal number found in fromhex() arg: {s:?}"
            )),
        }
    };
    digits
        .chunks_exact(2)
        .map(|pair| Ok(val(pair[0])? << 4 | val(pair[1])?))
        .collect()
}

/// bytes.hex(): lowercase.
fn hex_encode(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for &b in data {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0xf) as usize] as char);
    }
    s
}

// ---- minimal JSON for the session log ---------------------------------------
//
// One object per line; only string fields are read (kind, premaster,
// rand_0x38, rand_0x40, master, keyblock, data, out). Other values --
// numbers, booleans, null, nested objects/arrays, and Python json's
// NaN/Infinity constants -- are parsed and skipped. Duplicate keys keep
// the last value, as in Python. A field the script reads that is
// present but not a string is an error here (Python would render some
// of them into the .vec with str(); the recorded logs hold strings).

enum Json {
    Str(String),
    Other,
}

type Event = Vec<(String, Json)>;

struct Parser {
    chars: Vec<char>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, want: char) -> Res<()> {
        self.skip_ws();
        if self.bump() == Some(want) {
            Ok(())
        } else {
            Err(format!("ValueError: Expecting {want:?} in JSON"))
        }
    }

    fn literal(&mut self, word: &str) -> Res<()> {
        for want in word.chars() {
            if self.bump() != Some(want) {
                return Err("ValueError: Expecting value in JSON".to_string());
            }
        }
        Ok(())
    }

    fn hex4(&mut self) -> Res<u32> {
        let mut value = 0u32;
        for _ in 0..4 {
            let digit = self
                .bump()
                .and_then(|c| c.to_digit(16))
                .ok_or_else(|| "ValueError: Invalid \\uXXXX escape in JSON".to_string())?;
            value = value << 4 | digit;
        }
        Ok(value)
    }

    fn string(&mut self) -> Res<String> {
        if self.bump() != Some('"') {
            return Err("ValueError: Expecting property name in JSON".to_string());
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err("ValueError: Unterminated string in JSON".to_string()),
                Some('"') => return Ok(out),
                Some('\\') => match self.bump() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some('b') => out.push('\u{0008}'),
                    Some('f') => out.push('\u{000c}'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('u') => {
                        let unit = self.hex4()?;
                        if (0xd800..0xdc00).contains(&unit) {
                            // High surrogate: a \uDC00-\uDFFF must follow.
                            if self.bump() != Some('\\') || self.bump() != Some('u') {
                                return Err("ValueError: lone surrogate in JSON string".to_string());
                            }
                            let low = self.hex4()?;
                            if !(0xdc00..0xe000).contains(&low) {
                                return Err("ValueError: lone surrogate in JSON string".to_string());
                            }
                            let c = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                            out.push(
                                char::from_u32(c)
                                    .ok_or_else(|| "ValueError: bad JSON escape".to_string())?,
                            );
                        } else if (0xdc00..0xe000).contains(&unit) {
                            return Err("ValueError: lone surrogate in JSON string".to_string());
                        } else {
                            out.push(
                                char::from_u32(unit)
                                    .ok_or_else(|| "ValueError: bad JSON escape".to_string())?,
                            );
                        }
                    }
                    _ => return Err("ValueError: Invalid \\escape in JSON".to_string()),
                },
                Some(c) if (c as u32) < 0x20 => {
                    return Err("ValueError: Invalid control character in JSON".to_string())
                }
                Some(c) => out.push(c),
            }
        }
    }

    fn object(&mut self) -> Res<Event> {
        self.expect('{')?;
        let mut event = Vec::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.pos += 1;
            return Ok(event);
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.expect(':')?;
            let value = self.value()?;
            event.push((key, value));
            self.skip_ws();
            match self.bump() {
                Some(',') => {}
                Some('}') => return Ok(event),
                _ => return Err("ValueError: Expecting ',' delimiter in JSON".to_string()),
            }
        }
    }

    fn value(&mut self) -> Res<Json> {
        self.skip_ws();
        match self.peek() {
            Some('"') => Ok(Json::Str(self.string()?)),
            Some('{') => {
                self.object()?;
                Ok(Json::Other)
            }
            Some('[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(']') {
                    self.pos += 1;
                    return Ok(Json::Other);
                }
                loop {
                    self.value()?;
                    self.skip_ws();
                    match self.bump() {
                        Some(',') => {}
                        Some(']') => return Ok(Json::Other),
                        _ => return Err("ValueError: Expecting ',' delimiter in JSON".to_string()),
                    }
                }
            }
            Some('t') => {
                self.literal("true")?;
                Ok(Json::Other)
            }
            Some('f') => {
                self.literal("false")?;
                Ok(Json::Other)
            }
            Some('n') => {
                self.literal("null")?;
                Ok(Json::Other)
            }
            Some('N') => {
                self.literal("NaN")?;
                Ok(Json::Other)
            }
            Some('I') => {
                self.literal("Infinity")?;
                Ok(Json::Other)
            }
            Some('-') if self.chars[self.pos..].starts_with(&['-', 'I']) => {
                self.literal("-Infinity")?;
                Ok(Json::Other)
            }
            Some(c) if c == '-' || c.is_ascii_digit() => {
                // Numbers are skipped, not read: consume the JSON number
                // alphabet (Python validates the exact grammar).
                while matches!(self.peek(), Some(c) if c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E'))
                {
                    self.pos += 1;
                }
                Ok(Json::Other)
            }
            _ => Err("ValueError: Expecting value in JSON".to_string()),
        }
    }
}

fn parse_event(line: &str) -> Res<Event> {
    let mut parser = Parser {
        chars: line.chars().collect(),
        pos: 0,
    };
    parser.skip_ws();
    if parser.peek() != Some('{') {
        return Err("ValueError: session line is not a JSON object".to_string());
    }
    let event = parser.object()?;
    parser.skip_ws();
    if parser.pos != parser.chars.len() {
        return Err("ValueError: Extra data in JSON".to_string());
    }
    Ok(event)
}

fn field<'a>(event: &'a Event, key: &str) -> Option<&'a Json> {
    // Last duplicate wins, as in Python's json.
    event.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn kind(event: &Event) -> Option<&str> {
    match field(event, "kind") {
        Some(Json::Str(s)) => Some(s),
        _ => None,
    }
}

/// e[key] for a string field: KeyError when absent.
fn str_field<'a>(event: &'a Event, key: &str) -> Res<&'a str> {
    match field(event, key) {
        Some(Json::Str(s)) => Ok(s),
        Some(Json::Other) => Err(format!("TypeError: {key:?} is not a string")),
        None => Err(format!("KeyError: {key:?}")),
    }
}

// ---- OpenSSL libcrypto FFI (EVP) --------------------------------------------

#[repr(C)]
struct EvpMd {
    _private: [u8; 0],
}
#[repr(C)]
struct EvpMdCtx {
    _private: [u8; 0],
}
#[repr(C)]
struct EvpCipher {
    _private: [u8; 0],
}
#[repr(C)]
struct EvpCipherCtx {
    _private: [u8; 0],
}

extern "C" {
    fn EVP_sha1() -> *const EvpMd;
    fn EVP_MD_CTX_new() -> *mut EvpMdCtx;
    fn EVP_MD_CTX_free(ctx: *mut EvpMdCtx);
    fn EVP_DigestInit_ex(ctx: *mut EvpMdCtx, md: *const EvpMd, engine: *mut c_void) -> c_int;
    fn EVP_DigestUpdate(ctx: *mut EvpMdCtx, data: *const c_void, count: usize) -> c_int;
    fn EVP_DigestFinal_ex(ctx: *mut EvpMdCtx, md: *mut u8, size: *mut u32) -> c_int;

    fn EVP_aes_256_cbc() -> *const EvpCipher;
    fn EVP_CIPHER_CTX_new() -> *mut EvpCipherCtx;
    fn EVP_CIPHER_CTX_free(ctx: *mut EvpCipherCtx);
    fn EVP_CIPHER_CTX_set_padding(ctx: *mut EvpCipherCtx, padding: c_int) -> c_int;
    fn EVP_CipherInit_ex(
        ctx: *mut EvpCipherCtx,
        cipher: *const EvpCipher,
        engine: *mut c_void,
        key: *const u8,
        iv: *const u8,
        enc: c_int,
    ) -> c_int;
    fn EVP_CipherUpdate(
        ctx: *mut EvpCipherCtx,
        out: *mut u8,
        out_len: *mut c_int,
        in_: *const u8,
        in_len: c_int,
    ) -> c_int;
}

fn sha1(parts: &[&[u8]]) -> Res<[u8; 20]> {
    let mut out = [0u8; 20];
    unsafe {
        let ctx = EVP_MD_CTX_new();
        let mut ok =
            !ctx.is_null() && EVP_DigestInit_ex(ctx, EVP_sha1(), std::ptr::null_mut()) == 1;
        for part in parts {
            if !ok {
                break;
            }
            ok = EVP_DigestUpdate(ctx, part.as_ptr() as *const c_void, part.len()) == 1;
        }
        ok = ok && EVP_DigestFinal_ex(ctx, out.as_mut_ptr(), std::ptr::null_mut()) == 1;
        EVP_MD_CTX_free(ctx);
        if ok {
            Ok(out)
        } else {
            Err("SHA-1 digest failed".to_string())
        }
    }
}

/// AES-256-CBC decryption with no padding (the record layer strips its
/// own padding after the MAC, as in decrypt.py).
fn aes_256_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Res<Vec<u8>> {
    let mut pt = vec![0u8; ct.len()];
    let in_len =
        c_int::try_from(ct.len()).map_err(|_| "ValueError: record too long".to_string())?;
    let mut out_len: c_int = 0;
    let ok = unsafe {
        let ctx = EVP_CIPHER_CTX_new();
        let ok = !ctx.is_null()
            && EVP_CipherInit_ex(
                ctx,
                EVP_aes_256_cbc(),
                std::ptr::null_mut(),
                key.as_ptr(),
                iv.as_ptr(),
                0,
            ) == 1
            && EVP_CIPHER_CTX_set_padding(ctx, 0) == 1
            && EVP_CipherUpdate(ctx, pt.as_mut_ptr(), &mut out_len, ct.as_ptr(), in_len) == 1;
        EVP_CIPHER_CTX_free(ctx);
        ok
    };
    if ok && out_len == in_len {
        Ok(pt)
    } else {
        Err("AES-256-CBC decryption failed".to_string())
    }
}

/// One direction of the Validity SSLv3 record layer (AES-256-CBC, SHA-1
/// MAC without length): research/session/decrypt.py's Direction.
struct Direction {
    mac_key: Vec<u8>,
    key: Vec<u8>,
    iv: Vec<u8>,
    seq: u64,
}

impl Direction {
    fn new(mac_key: &[u8], key: &[u8], iv: &[u8]) -> Self {
        Direction {
            mac_key: mac_key.to_vec(),
            key: key.to_vec(),
            iv: iv.to_vec(),
            seq: 0,
        }
    }

    /// Decrypt one record, returning (plaintext, MAC ok). The IV moves
    /// to the last ciphertext block and the sequence number advances
    /// whether or not the MAC checks, as in the Python.
    fn open(&mut self, rtype: u8, ct: &[u8]) -> Res<(Vec<u8>, bool)> {
        if self.key.len() != 32 {
            return Err(format!(
                "ValueError: Invalid key size ({}) for AES",
                self.key.len()
            ));
        }
        if self.iv.len() != 16 {
            return Err(format!(
                "ValueError: Invalid IV size ({}) for CBC",
                self.iv.len()
            ));
        }
        if ct.is_empty() {
            // Python: pt[-1] on an empty plaintext.
            return Err("IndexError: index out of range".to_string());
        }
        if ct.len() % 16 != 0 {
            return Err(
                "ValueError: The length of the provided data is not a multiple of the block length"
                    .to_string(),
            );
        }
        let pt = aes_256_cbc_decrypt(&self.key, &self.iv, ct)?;
        self.iv = ct[ct.len() - 16..].to_vec();
        // pad = pt[-1] + 1; body, mac = pt[:-pad][:-20], pt[:-pad][-20:]
        // with Python's clamping when pad or the remainder is short.
        let pad = pt[pt.len() - 1] as usize + 1;
        let rem_len = pt.len().saturating_sub(pad);
        let rem = &pt[..rem_len];
        let body = if rem_len > 20 {
            &rem[..rem_len - 20]
        } else {
            &[]
        };
        let mac = &rem[rem_len.saturating_sub(20)..];
        let mut hdr = [0u8; 9];
        hdr[..8].copy_from_slice(&self.seq.to_be_bytes());
        hdr[8] = rtype;
        let inner = sha1(&[&self.mac_key, &[0x36; 40], &hdr, body])?;
        let expected = sha1(&[&self.mac_key, &[0x5c; 40], &inner])?;
        let ok = expected[..] == mac[..];
        self.seq = self.seq.wrapping_add(1);
        Ok((body.to_vec(), ok))
    }
}

/// Split a buffer of SSL records into (type, payload) pairs. A trailing
/// partial header is dropped and a payload is clamped to the buffer,
/// as in decrypt.py's records().
fn records(buf: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut buf = buf;
    while buf.len() >= 5 {
        let n = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        let payload = &buf[5..(5 + n).min(buf.len())];
        out.push((buf[0], payload));
        buf = &buf[(5 + n).min(buf.len())..];
    }
    out
}

/// (direction, endpoint, bytes) per transfer of a wire log.
fn load_wire(path: &Path) -> Res<Vec<(String, String, Vec<u8>)>> {
    let text = fs::read_to_string(path).map_err(|e| io_err(path, &e))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.len() > 5 && (w[1] == "OUT" || w[1] == "IN") && w[5].starts_with("data=") {
            // Python: w[2].split("=")[1] -- the second segment, and an
            // IndexError when there is no '=' at all.
            let endpoint = w[2]
                .split('=')
                .nth(1)
                .ok_or_else(|| "IndexError: list index out of range".to_string())?;
            out.push((
                w[1].to_string(),
                endpoint.to_string(),
                hex_decode(&w[5][5..])?,
            ));
        }
    }
    Ok(out)
}

fn record_bytes(rtype: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![rtype, 3, 0];
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The 48-byte image key and IV from an arming command's type 0x0006
/// field (clamped to the plaintext, as Python's slice is).
fn tlv_key(plain: &[u8]) -> Option<&[u8]> {
    let mut i = 5usize;
    while i + 4 <= plain.len() {
        let t = u16::from_le_bytes([plain[i], plain[i + 1]]);
        let n = u16::from_le_bytes([plain[i + 2], plain[i + 3]]) as usize;
        if t == 0x0006 && n >= 64 {
            return Some(&plain[i + 4..(i + 4 + 48).min(plain.len())]);
        }
        i += 4 + n;
    }
    None
}

/// b[start:end] with Python's clamping.
fn clamped(b: &[u8], start: usize, end: usize) -> &[u8] {
    if start >= b.len() {
        &[]
    } else {
        &b[start..end.min(b.len())]
    }
}

fn named(name: &OsStr, prefix: &str, suffix: &str) -> OsString {
    let mut out = OsString::from(prefix);
    out.push(name);
    out.push(suffix);
    out
}

fn vectors(root: &Path, name: &OsStr) -> Res<()> {
    let captures = root.join("captures");
    let out_dir = captures.join("test-vectors");

    let session_path = captures.join(named(name, "session.", ".jsonl"));
    let text = fs::read_to_string(&session_path).map_err(|e| io_err(&session_path, &e))?;
    let events: Vec<Event> = text.lines().map(parse_event).collect::<Res<Vec<_>>>()?;
    let find = |want: &str| -> Res<&Event> {
        events
            .iter()
            .find(|e| kind(e) == Some(want))
            .ok_or_else(|| format!("StopIteration: no {want} event"))
    };
    let pm = find("premaster")?;
    let keys = find("keys")?;
    let fin = find("finished")?;
    let mut hs = String::new();
    for e in events.iter().filter(|e| kind(e) == Some("hs_update")) {
        hs.push_str(str_field(e, "data")?);
    }
    let kb = hex_decode(str_field(keys, "keyblock")?)?;
    let mut client = Direction::new(
        clamped(&kb, 0, 20),
        clamped(&kb, 40, 72),
        clamped(&kb, 104, 120),
    );

    // finished is fin['out'][8:]: a character slice, as in Python.
    let finished: String = str_field(fin, "out")?.chars().skip(8).collect();
    let mut lines = vec![
        format!("premaster {}", str_field(pm, "premaster")?),
        format!("client_random {}", str_field(pm, "rand_0x38")?),
        format!("server_random {}", str_field(pm, "rand_0x40")?),
        format!("master {}", str_field(keys, "master")?),
        format!("keyblock {}", str_field(keys, "keyblock")?),
        format!("handshake {hs}"),
        format!("finished {finished}"),
    ];

    let wire = load_wire(&captures.join(named(name, "wire.", ".log")))?;
    let flash: Option<Vec<u8>> = wire
        .iter()
        .find(|(d, ep, data)| d == "IN" && ep == "02" && data.len() == 4096)
        .map(|(_, _, data)| data.clone());

    let mut in_session = false;
    let mut arm_key: Option<Vec<u8>> = None;
    let mut stream: Vec<u8> = Vec::new();
    let mut polling = false;
    let mut swipe: Option<(Vec<u8>, Vec<u8>)> = None;
    for (d, ep, data) in &wire {
        if d == "OUT" && data.starts_with(&[0x11, 0x54, 0x01]) {
            let recs = records(&data[3..]);
            let (rtype, ct) = recs
                .get(2)
                .ok_or_else(|| "IndexError: list index out of range".to_string())?;
            let (plain, ok) = client.open(*rtype, ct)?;
            if !ok {
                return Err("AssertionError: client Finished MAC".to_string());
            }
            lines.push(format!(
                "out {rtype:02x} {} {}",
                hex_encode(&plain),
                hex_encode(&record_bytes(*rtype, ct))
            ));
            in_session = true;
        } else if !in_session || (ep != "01" && ep != "02") {
            continue;
        } else if d == "IN" && ep == "01" {
            lines.push(format!("in {}", hex_encode(data)));
        } else if d == "OUT" && matches!(data.first(), Some(0x17) | Some(0x15)) {
            for (rtype, ct) in records(data) {
                let (plain, ok) = client.open(rtype, ct)?;
                if !ok {
                    return Err("AssertionError: client record MAC".to_string());
                }
                lines.push(format!(
                    "out {rtype:02x} {} {}",
                    hex_encode(&plain),
                    hex_encode(&record_bytes(rtype, ct))
                ));
                // plain[:1] == b"\x02" and tlv_key(plain) and
                // any(tlv_key(plain)): a nonempty, not-all-zero key.
                let arm = if plain.first() == Some(&0x02) {
                    tlv_key(&plain).filter(|k| !k.is_empty() && k.iter().any(|&b| b != 0))
                } else {
                    None
                };
                if let Some(key) = arm {
                    arm_key = Some(key.to_vec());
                    stream.clear();
                    polling = false;
                } else if plain == [0x17] {
                    polling = true;
                } else if plain == [0x04] {
                    polling = false;
                    if !stream.is_empty() && swipe.is_none() {
                        // The first complete swipe. stream only grows
                        // while an arm key is set, so it is present.
                        swipe = Some((arm_key.clone().unwrap_or_default(), stream.clone()));
                    }
                }
            }
        } else if d == "IN" && ep == "02" && polling && arm_key.is_some() {
            stream.extend_from_slice(data);
        }
    }

    // OUT.mkdir(exist_ok=True): no parents, and an existing file is an
    // error rather than a directory.
    match fs::create_dir(&out_dir) {
        Ok(()) => {}
        Err(_) if out_dir.is_dir() => {}
        Err(e) => return Err(io_err(&out_dir, &e)),
    }
    let vec_path = out_dir.join(named(name, "", ".vec"));
    fs::write(&vec_path, lines.join("\n") + "\n").map_err(|e| io_err(&vec_path, &e))?;
    if let Some(flash) = &flash {
        if !flash.is_empty() {
            let path = out_dir.join(named(name, "", ".flash"));
            fs::write(&path, flash).map_err(|e| io_err(&path, &e))?;
        }
    }
    let mut msg = format!(
        "{}: {} client records, {} server transfers",
        name.to_string_lossy(),
        lines.iter().filter(|l| l.starts_with("out")).count(),
        lines.iter().filter(|l| l.starts_with("in")).count()
    );
    if let Some((key, stream)) = &swipe {
        let key_path = out_dir.join(named(name, "", ".key"));
        fs::write(&key_path, key).map_err(|e| io_err(&key_path, &e))?;
        let stream_path = out_dir.join(named(name, "", ".stream"));
        fs::write(&stream_path, stream).map_err(|e| io_err(&stream_path, &e))?;
        msg += &format!(", swipe stream {} bytes", stream.len());
    }
    println!("{msg}");
    Ok(())
}

fn run() -> i32 {
    let names: Vec<OsString> = env::args_os().skip(1).collect();
    if names.is_empty() {
        // sys.exit(__doc__): the doc to stderr, plus a newline, exit 1.
        eprintln!("{DOC}");
        return 1;
    }
    let root = match repo_root() {
        Ok(root) => root,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    for name in &names {
        if let Err(e) = vectors(&root, name) {
            eprintln!("{e}");
            return 1;
        }
    }
    0
}

fn main() {
    std::process::exit(run());
}
