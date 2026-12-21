//! Seed inputs for the fuzz targets, from the private data in captures/.
//!
//! Rust port of `driver/fuzz/make-corpus.py`; same inputs, outputs and
//! printed summary. Writes captures/fuzz/TARGET/ (git-ignored: the seeds
//! hold session data and fingerprint scans):
//!   commands  the command files
//!   records   recorded server transfers (selector 0 and 1), ServerHellos
//!             (2), signed patches against the recorded flash block (3)
//!   frames    the start of decrypted swipe streams
//!   assemble  scan lines of normal and rejected swipes
//!
//! Usage: make-corpus
//!
//! Repository root: the Python script uses its own location
//! (`Path(__file__).resolve().parents[2]`). A compiled binary has no
//! script location, so this port walks up from the executable first
//! (canonicalized, so a binary under driver/tool-rs/target/ finds the
//! checkout it was built in, wherever it is run from), then from the
//! current directory (for a copied/installed binary run inside a
//! checkout). An ancestor counts as the root when it holds a captures/
//! directory or driver/tool-rs/Cargo.toml. Like the script, arguments
//! are ignored, stale seeds are left in place (and counted), and a
//! missing captures/fuzz/ at the end is an error with a nonzero exit
//! (the script crashes on `OUT.iterdir()`; this prints the OS error
//! instead of a traceback).

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

type Res<T> = Result<T, String>;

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
        "make-corpus: cannot find the repository root (no captures/ or \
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

/// (direction, endpoint, bytes) per transfer of a wire log (as
/// research/session/decrypt.py's load_wire).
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

/// Wildcard match for the fixed glob patterns below ('*' only, as in the
/// script). Like glob.glob, a leading dot in the name is only matched by
/// a pattern that also starts with a dot.
fn wildcard_match(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    // Greedy '*' matching with backtracking to the last star.
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut retry) = (usize::MAX, 0usize);
    while ni < n.len() {
        if pi < p.len() && p[pi] == '*' {
            star = pi;
            retry = ni;
            pi += 1;
        } else if pi < p.len() && p[pi] == n[ni] {
            pi += 1;
            ni += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            retry += 1;
            ni = retry;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// sorted(glob.glob(str(dir / pattern))): a missing or unreadable
/// directory matches nothing, as in Python; sorting is by file name
/// (the shared directory prefix makes that the full-path order).
fn glob(dir: &Path, pattern: &str) -> Vec<PathBuf> {
    let mut hits: Vec<PathBuf> = match fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .is_some_and(|name| wildcard_match(pattern, &name.to_string_lossy()))
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    hits.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    hits
}

const LINE: usize = 264;

fn write(out: &Path, target: &str, name: &OsStr, data: &[u8]) -> Res<()> {
    let dir = out.join(target);
    fs::create_dir_all(&dir).map_err(|e| io_err(&dir, &e))?;
    let path = dir.join(name);
    fs::write(&path, data).map_err(|e| io_err(&path, &e))
}

/// Path.stem + a suffix, as an output file name.
fn stem_with(path: &Path, suffix: &str) -> OsString {
    let mut name = path
        .file_stem()
        .map(OsStr::to_os_string)
        .unwrap_or_default();
    name.push(suffix);
    name
}

fn read(path: &Path) -> Res<Vec<u8>> {
    fs::read(path).map_err(|e| io_err(path, &e))
}

/// b[start:end] with Python's clamping, and int.from_bytes(.., "little")
/// of the (possibly short) slice.
fn le_int(b: &[u8], start: usize, end: usize) -> u32 {
    if start >= b.len() {
        return 0;
    }
    b[start..end.min(b.len())]
        .iter()
        .enumerate()
        .fold(0u32, |acc, (i, &byte)| acc | (byte as u32) << (8 * i))
}

fn clamped(b: &[u8], start: usize, end: usize) -> &[u8] {
    if start >= b.len() {
        &[]
    } else {
        &b[start..end.min(b.len())]
    }
}

fn commands(captures: &Path, out: &Path) -> Res<()> {
    for p in [
        captures.join("vfs495-commands.bin"),
        captures.join("recipe/built.bin"),
    ] {
        if p.exists() {
            write(out, "commands", &stem_with(&p, ""), &read(&p)?)?;
        }
    }
    Ok(())
}

fn records(captures: &Path, out: &Path) -> Res<()> {
    for vec in glob(&captures.join("test-vectors"), "*.vec") {
        let text = fs::read_to_string(&vec).map_err(|e| io_err(&vec, &e))?;
        let mut ins = Vec::new();
        for line in text.lines() {
            if line.starts_with("in ") {
                // Python: bytes.fromhex(l.split()[1])
                let token = line
                    .split_whitespace()
                    .nth(1)
                    .ok_or_else(|| "IndexError: list index out of range".to_string())?;
                ins.push(hex_decode(token)?);
            }
        }
        if !ins.is_empty() {
            let mut finish = vec![0x01];
            finish.extend_from_slice(&ins[0]);
            write(out, "records", &stem_with(&vec, ".finish"), &finish)?;
            for (k, t) in ins.iter().skip(1).take(5).enumerate() {
                let mut seed = vec![0x00];
                seed.extend_from_slice(t);
                write(
                    out,
                    "records",
                    &stem_with(&vec, &format!(".open{k}")),
                    &seed,
                )?;
            }
        }
    }
    for log in glob(captures, "wire.*.log").iter().take(3) {
        let sh = load_wire(log)?
            .into_iter()
            .find(|(dr, ep, d)| dr == "IN" && ep == "01" && d.first() == Some(&0x16))
            .map(|(_, _, d)| d);
        if let Some(sh) = sh {
            if !sh.is_empty() {
                let mut seed = vec![0x02];
                seed.extend_from_slice(&sh);
                write(out, "records", &stem_with(log, ".serverhello"), &seed)?;
            }
        }
    }
    let built = captures.join("recipe/built.bin");
    let flash = captures.join("test-vectors/nocal.flash");
    if built.exists() && flash.exists() {
        let b = read(&built)?;
        let f = read(&flash)?;
        let n = le_int(&b, 8, 12);
        let (mut pos, mut k) = (12usize, 0usize);
        for _ in 0..n {
            // Python: flags = b[pos + 1] -- IndexError past the end.
            let flags = *b
                .get(pos + 1)
                .ok_or_else(|| "IndexError: index out of range".to_string())?;
            let ln = le_int(&b, pos + 8, pos + 12) as usize;
            let payload = clamped(&b, pos + 12, pos + 12 + ln);
            pos += 12 + ln;
            if flags & 1 != 0 {
                // The flash half: the end of the block, where the
                // signature cache sits. Python f[-len(payload):] is the
                // whole block when the payload is empty.
                let tail = if payload.is_empty() {
                    &f[..]
                } else {
                    &f[f.len() - payload.len().min(f.len())..]
                };
                let mut seed = vec![0x03];
                seed.extend_from_slice(payload);
                seed.extend_from_slice(tail);
                write(out, "records", OsStr::new(&format!("patch{k}")), &seed)?;
                k += 1;
            }
        }
    }
    Ok(())
}

fn frames(captures: &Path, out: &Path) -> Res<()> {
    for p in glob(captures, "*.dec").iter().take(6) {
        let data = read(p)?;
        write(
            out,
            "frames",
            &stem_with(p, ""),
            clamped(&data, 0, 64 * 1024),
        )?;
    }
    Ok(())
}

fn assemble(captures: &Path, out: &Path) -> Res<()> {
    let mut picks = glob(&captures.join("diag"), "*.lines.raw");
    picks.extend(glob(&captures.join("ctool"), "rest.*.lines.raw"));
    for p in &picks {
        let raw = read(p)?;
        let mut data = Vec::new();
        let mut pos = 0usize;
        while pos + 2 + LINE <= raw.len() && data.len() < 1500 * LINE {
            data.extend_from_slice(&raw[pos + 2..pos + 2 + LINE]);
            pos += 2 + LINE;
        }
        // Python: Path(p).name.replace(".lines.raw", "") -- every
        // occurrence, not just the suffix.
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().replace(".lines.raw", ""))
            .unwrap_or_default();
        write(out, "assemble", OsStr::new(&name), &data)?;
    }
    Ok(())
}

fn run() -> Res<()> {
    let root = repo_root()?;
    let captures = root.join("captures");
    let out = captures.join("fuzz");
    commands(&captures, &out)?;
    records(&captures, &out)?;
    frames(&captures, &out)?;
    assemble(&captures, &out)?;
    // for d in sorted(OUT.iterdir()): print(f"{d.name}: {len(...)} seeds")
    // A missing OUT is the script's crash; here it is a plain error.
    let mut dirs: Vec<PathBuf> = fs::read_dir(&out)
        .map_err(|e| io_err(&out, &e))?
        .map(|e| e.map(|e| e.path()).map_err(|e| io_err(&out, &e)))
        .collect::<Res<Vec<_>>>()?;
    dirs.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for d in &dirs {
        let count = fs::read_dir(d)
            .map_err(|e| io_err(d, &e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io_err(d, &e))?
            .len();
        let name = d
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        println!("{name}: {count} seeds");
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
