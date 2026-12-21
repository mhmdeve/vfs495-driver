//! Generate the driver's command data file from a decrypted recording of
//! this sensor.
//!
//! Rust port of driver/tools/make-commands.py; same CLI, output bytes,
//! summary line and exit codes. Where Python dies with a traceback
//! (KeyError, ValueError, AssertionError, ...), this prints
//! "make-commands: <ExceptionClass>: <message>" and exits 1 instead.
//!
//! The driver replays the uncalibrated session recorded from HP's tool on
//! this machine. This writes the commands it needs, in order, to a small
//! binary file the driver loads at startup. The file is specific to this
//! sensor and stays local (captures/ is git-ignored).
//!
//! Format (little-endian):
//!   magic "VFS495C2", u32 entry count, then per entry:
//!   u8 phase, u8 reserved, u16 key offset, u32 data length, u32 length,
//!   payload
//!     phase: 0 pre-session (plaintext), 1 ClientHello template, 2 setup,
//!            3 re-arm, 4 arm, 5 column descramble table (264 u16:
//!            out[table[i]] = pixel[i]), 6 close (sent after the final
//!            abort, before close_notify)
//!     key offset: offset of the 64-byte image-key field in the payload,
//!                 0xFFFF if none
//!     data length: bytes the sensor sends on endpoint 0x82 after this
//!                  command. The driver reads exactly this much: the
//!                  sensor sends these blocks in whole 64-byte packets
//!                  with no terminating short packet, so a read of
//!                  unknown length only ends by timing out.
//! Setup and re-arm commands get their image-key field zeroed; the driver
//! fills the arming command's field with a fresh key and IV for every
//! capture.
//!
//! The descramble table is read from the upstream clone
//! (../vfs495-linux/driver/vfs495_descramble.inc relative to the repo
//! root, found by walking up from the working directory, then from this
//! executable; the Python original derives it from its own file location),
//! so HP-derived data stays in this local file only.
//!
//! Usage: make-commands RECORDING.decrypted.json OUT.bin
//!
//! Zero external crates: the JSON parser below is implemented here.

const LINE_WIDTH: usize = 264;
const MAGIC: &[u8] = b"VFS495C2";
const PRE: u8 = 0;
const HELLO: u8 = 1;
const SETUP: u8 = 2;
const REARM: u8 = 3;
const ARM: u8 = 4;
const DESCRAMBLE: u8 = 5;
const CLOSE: u8 = 6;
const NO_KEY: u16 = 0xFFFF;
const CMD_FINGER_STATE: &[u8] = b"\x17";
const CMD_ABORT: &[u8] = b"\x04";

/// Python's data lengths are ints, but a float "len" in the transcript
/// stays a float until struct.pack rejects it; keep both.
#[derive(Clone, Copy)]
enum DataLen {
    Int(i128),
    Float(f64),
}

impl DataLen {
    fn add(self, other: &Json) -> Result<DataLen, String> {
        match (self, other) {
            (DataLen::Int(a), Json::Int(b)) => Ok(DataLen::Int(a + b)),
            (DataLen::Int(a), Json::Bool(b)) => Ok(DataLen::Int(a + i128::from(*b))),
            (DataLen::Int(a), Json::Float(b)) => Ok(DataLen::Float(a as f64 + b)),
            (DataLen::Float(a), Json::Int(b)) => Ok(DataLen::Float(a + *b as f64)),
            (DataLen::Float(a), Json::Bool(b)) => Ok(DataLen::Float(a + f64::from(u8::from(*b)))),
            (DataLen::Float(a), Json::Float(b)) => Ok(DataLen::Float(a + b)),
            (_, other) => Err(format!(
                "TypeError: unsupported operand type(s) for +=: 'int' and '{}'",
                other.type_name()
            )),
        }
    }

    fn pack(self) -> Result<u32, String> {
        match self {
            DataLen::Int(n) => Ok(pack_int(&Json::Int(n), 'I', 0xFFFF_FFFF)
                .map_err(|e| format!("struct.error: {e}"))?
                as u32),
            DataLen::Float(_) => {
                Err("struct.error: required argument is not an integer".to_string())
            }
        }
    }
}

fn req<'a>(entry: &'a Json, key: &str) -> Result<&'a Json, String> {
    entry
        .get(key)
        .ok_or_else(|| format!("KeyError: {}", py_repr_str(key)))
}

fn req_str<'a>(entry: &'a Json, key: &str) -> Result<&'a str, String> {
    match req(entry, key)? {
        Json::Str(s) => Ok(s),
        // A non-string never equals "OUT"/"appdata"/"02" in Python, and
        // fromhex() rejects it; callers compare, so hand back a sentinel
        // only where equality is the whole story. "plain" is decoded by
        // the caller through req_plain.
        _ => Ok("\0not-a-string"),
    }
}

fn req_plain(entry: &Json) -> Result<Vec<u8>, String> {
    match req(entry, "plain")? {
        Json::Str(s) => hex_decode(s).map_err(|e| format!("ValueError: {e}")),
        other => Err(format!(
            "TypeError: fromhex() argument must be str, not {}",
            other.type_name()
        )),
    }
}

/// Offset of the value of the type 0x0006 field in a configuration
/// command, if any.
fn key_offset(payload: &[u8]) -> u16 {
    if payload.first() != Some(&0x02) {
        return NO_KEY;
    }
    let mut i = 5usize;
    while i + 4 <= payload.len() {
        let t = u16::from_le_bytes(payload[i..i + 2].try_into().unwrap());
        let n = usize::from(u16::from_le_bytes(
            payload[i + 2..i + 4].try_into().unwrap(),
        ));
        if t == 0x0006 && n >= 64 {
            return (i + 4) as u16;
        }
        i += 4 + n;
    }
    NO_KEY
}

struct Command {
    kind: String,
    payload: Vec<u8>,
    data: DataLen,
}

/// (phase-less) list of (kind, payload, data length) from the recording,
/// up to the first poll.
fn commands(transcript: &[Json]) -> Result<Vec<Command>, String> {
    let mut out = Vec::new();
    for (k, e) in transcript.iter().enumerate() {
        if req_str(e, "dir")? != "OUT" || e.get("plain").is_none() {
            continue;
        }
        let payload = req_plain(e)?;
        let mut data = DataLen::Int(0);
        for later in &transcript[k + 1..] {
            if req_str(later, "dir")? == "OUT" {
                break;
            }
            if req_str(later, "ep")? == "02" {
                data = data.add(req(later, "len")?)?;
            }
        }
        let kind = match req(e, "kind")? {
            Json::Str(s) => s.clone(),
            other => py_repr(other),
        };
        let stop = kind == "appdata" && payload == CMD_FINGER_STATE;
        out.push(Command {
            kind,
            payload,
            data,
        });
        if stop {
            break;
        }
    }
    Ok(out)
}

/// Commands HP sends after its final abort: unload the session patch and
/// reload the one that was active before the handshake. Without them the
/// next session's first patch load fails and the sensor resets itself.
fn closing(transcript: &[Json]) -> Result<Vec<(Vec<u8>, DataLen)>, String> {
    let mut outs: Vec<Vec<u8>> = Vec::new();
    for e in transcript {
        if req_str(e, "dir")? == "OUT"
            && req_str(e, "kind")? == "appdata"
            && e.get("plain").is_some()
        {
            outs.push(req_plain(e)?);
        }
    }
    let last_abort = outs
        .iter()
        .rposition(|p| p == CMD_ABORT)
        .ok_or_else(|| "ValueError: max() iterable argument is empty".to_string())?;
    Ok(outs[last_abort + 1..]
        .iter()
        .map(|p| (p.clone(), DataLen::Int(0)))
        .collect())
}

struct Entry {
    phase: u8,
    payload: Vec<u8>,
    data: DataLen,
}

fn plan(transcript: &[Json]) -> Result<Vec<Entry>, String> {
    let cmds = commands(transcript)?;
    let pre: Vec<&Command> = cmds
        .iter()
        .filter(|c| c.kind == "plain" && c.payload.first() != Some(&0x11))
        .collect();
    let hello = cmds
        .iter()
        .find(|c| c.kind == "plain" && c.payload.first() == Some(&0x11))
        .ok_or_else(|| "StopIteration".to_string())?;
    let session: Vec<&Command> = cmds
        .iter()
        .filter(|c| c.kind == "appdata" && c.payload != CMD_FINGER_STATE)
        .collect();
    let arm = session.len() as i128 - 1;
    let payloads: Vec<&[u8]> = session.iter().map(|c| c.payload.as_slice()).collect();
    let rearm = (0..arm - 1)
        .rev()
        .find(|&i| {
            let i = i as usize;
            payloads[i].first() == Some(&0x1a)
                && payloads[i + 1].first() == Some(&0x06)
                && payloads[i + 2].first() == Some(&0x02)
        })
        .ok_or_else(|| "ValueError: max() iterable argument is empty".to_string())?
        as usize;
    let arm = arm as usize;
    let mut entries: Vec<Entry> = pre
        .iter()
        .map(|c| Entry {
            phase: PRE,
            payload: c.payload.clone(),
            data: c.data,
        })
        .collect();
    entries.push(Entry {
        phase: HELLO,
        payload: hello.payload.clone(),
        data: DataLen::Int(0),
    });
    for c in &session[..arm] {
        entries.push(Entry {
            phase: SETUP,
            payload: c.payload.clone(),
            data: c.data,
        });
    }
    for c in &session[rearm..arm] {
        entries.push(Entry {
            phase: REARM,
            payload: c.payload.clone(),
            data: c.data,
        });
    }
    entries.push(Entry {
        phase: ARM,
        payload: session[arm].payload.clone(),
        data: session[arm].data,
    });
    for (payload, data) in closing(transcript)? {
        entries.push(Entry {
            phase: CLOSE,
            payload,
            data,
        });
    }
    entries.push(Entry {
        phase: DESCRAMBLE,
        payload: descramble_table()?,
        data: DataLen::Int(0),
    });
    Ok(entries)
}

fn descramble_inc_path() -> String {
    match find_repo_root() {
        Some(root) => {
            let parent = root.parent().unwrap_or(std::path::Path::new("/"));
            parent
                .join("vfs495-linux/driver/vfs495_descramble.inc")
                .to_string_lossy()
                .into_owned()
        }
        None => "../vfs495-linux/driver/vfs495_descramble.inc".to_string(),
    }
}

fn parse_descramble(src: &str) -> Result<Vec<u8>, String> {
    let open = src
        .find('{')
        .ok_or_else(|| "ValueError: substring not found".to_string())?;
    let close = src
        .rfind('}')
        .ok_or_else(|| "ValueError: substring not found".to_string())?;
    let body = if open < close {
        &src[open + 1..close]
    } else {
        ""
    };
    // re.findall(r"\d+", body)
    let mut perm: Vec<i128> = Vec::new();
    let mut current: Option<i128> = None;
    for c in body.chars() {
        if let Some(d) = c.to_digit(10) {
            current = Some(
                current
                    .unwrap_or(0)
                    .saturating_mul(10)
                    .saturating_add(i128::from(d)),
            );
        } else if let Some(v) = current.take() {
            perm.push(v);
        }
    }
    if let Some(v) = current {
        perm.push(v);
    }
    let mut sorted = perm.clone();
    sorted.sort_unstable();
    if sorted != (0..LINE_WIDTH as i128).collect::<Vec<_>>() {
        return Err("AssertionError: descramble table is not a permutation".to_string());
    }
    let mut out = Vec::with_capacity(LINE_WIDTH * 2);
    for v in perm {
        out.extend_from_slice(&(v as u16).to_le_bytes());
    }
    Ok(out)
}

fn descramble_table() -> Result<Vec<u8>, String> {
    let path = descramble_inc_path();
    let src = read_text(&path).map_err(|e| {
        // Python's traceback ends "FileNotFoundError: [Errno 2] ...".
        let class = if e.starts_with("[Errno 2]") {
            "FileNotFoundError"
        } else if e.starts_with("[Errno 13]") {
            "PermissionError"
        } else if e.starts_with("[Errno 21]") {
            "IsADirectoryError"
        } else {
            "OSError"
        };
        format!("{class}: {e}")
    })?;
    parse_descramble(&src)
}

fn pack(entries: &[Entry]) -> Result<Vec<u8>, String> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        let off = if [SETUP, REARM, ARM].contains(&entry.phase) {
            key_offset(&entry.payload)
        } else {
            NO_KEY
        };
        let mut payload = entry.payload.clone();
        if off != NO_KEY {
            let off = usize::from(off);
            let mut zeroed = payload[..off.min(payload.len())].to_vec();
            zeroed.resize(off, 0);
            zeroed.extend_from_slice(&[0u8; 64]);
            if payload.len() > off + 64 {
                zeroed.extend_from_slice(&payload[off + 64..]);
            }
            payload = zeroed;
        }
        out.push(entry.phase);
        out.push(0);
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&entry.data.pack()?.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
    }
    Ok(out)
}

fn run(argv: &[String]) -> Result<String, String> {
    // Python indexes sys.argv[1] and sys.argv[2]; extra arguments are
    // ignored.
    let (Some(input), Some(output)) = (argv.get(1), argv.get(2)) else {
        return Err("IndexError: list index out of range".to_string());
    };
    let text = read_text(input).map_err(|e| {
        let class = if e.starts_with("[Errno 2]") {
            "FileNotFoundError"
        } else if e.starts_with("[Errno 13]") {
            "PermissionError"
        } else if e.starts_with("[Errno 21]") {
            "IsADirectoryError"
        } else if e.starts_with("[Errno") {
            "OSError"
        } else {
            "UnicodeDecodeError"
        };
        format!("{class}: {e}")
    })?;
    let transcript = parse_json(&text).map_err(|e| format!("json.decoder.JSONDecodeError: {e}"))?;
    // Python iterates a dict's keys / a string's characters, then
    // e["dir"] fails on the string; an empty one reaches the hello search.
    let empty: &[Json] = &[];
    let transcript: &[Json] = match &transcript {
        Json::Arr(items) => items,
        Json::Obj(pairs) if pairs.is_empty() => empty,
        Json::Str(s) if s.is_empty() => empty,
        Json::Obj(_) | Json::Str(_) => {
            return Err("TypeError: string indices must be integers, not 'str'".to_string());
        }
        other => {
            return Err(format!(
                "TypeError: '{}' object is not iterable",
                other.type_name()
            ));
        }
    };
    let entries = plan(transcript)?;
    let blob = pack(&entries)?;
    write_file(output, &blob).map_err(|e| {
        let class = if e.starts_with("[Errno 2]") {
            "FileNotFoundError"
        } else if e.starts_with("[Errno 13]") {
            "PermissionError"
        } else if e.starts_with("[Errno 21]") {
            "IsADirectoryError"
        } else {
            "OSError"
        };
        format!("{class}: {e}")
    })?;
    let names = [
        "pre-session",
        "hello",
        "setup",
        "re-arm",
        "arm",
        "descramble",
        "close",
    ];
    let counts: Vec<String> = names
        .iter()
        .enumerate()
        .map(|(phase, name)| {
            let n = entries
                .iter()
                .filter(|e| usize::from(e.phase) == phase)
                .count();
            format!("'{name}': {n}")
        })
        .collect();
    Ok(format!(
        "wrote {output}: {} commands {{{}}}, {} bytes",
        entries.len(),
        counts.join(", "),
        blob.len()
    ))
}

fn main() {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    match run(&argv) {
        Ok(line) => println!("{line}"),
        Err(e) => {
            eprintln!("make-commands: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_offset_and_descramble() {
        let mut payload = vec![0x02, 0, 0, 0, 0, 0x06, 0x00, 0x40, 0x00];
        payload.extend_from_slice(&[0xaa; 64]);
        assert_eq!(key_offset(&payload), 9);
        assert_eq!(key_offset(b"\x1a"), NO_KEY);
        assert_eq!(key_offset(b"\x02\x00"), NO_KEY);
        let perm: Vec<String> = (0..LINE_WIDTH).rev().map(|i| i.to_string()).collect();
        let src = format!(
            "// 12345\nstatic const int t[] = {{{}}}; // 999",
            perm.join(",")
        );
        let table = parse_descramble(&src).unwrap();
        assert_eq!(table.len(), LINE_WIDTH * 2);
        assert_eq!(&table[..2], &263u16.to_le_bytes());
        assert!(parse_descramble("{1,2,3}").is_err());
        assert!(parse_descramble("no braces").is_err());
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
