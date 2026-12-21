//! Port of `vfs495-assemble.c`: swipe assembly (descrambled scan lines to a
//! fingerprint image) and the swipe verdict.
//!
//! The filters reproduce SciPy's defaults (uniform_filter1d /
//! gaussian_filter1d in "reflect" mode, median_filter in "nearest" mode), as
//! the C port of `research/quality/assemble.py` did. Arithmetic is `f64`
//! throughout, in the same order as the C code, so results match bit for
//! bit on the same libm. The lag search keeps the C threading model:
//! column offsets are taken from an atomic counter by a pool of workers and
//! merged in offset order with a strict comparison, so the first maximum in
//! (offset, lag) order wins exactly as one loop would choose.
//!
//! One difference: the line-count bounds are checked before allocating (the
//! C code allocated first, so a negative or absurd count aborted in
//! `g_malloc`); `info` is still zeroed first, as in C.

use std::ffi::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicI32, Ordering};

use crate::{
    g_free, g_get_num_processors, g_malloc, gsize, guint8, set_error_literal, GError,
    G_IO_ERROR_FAILED, VFS495_LINE_WIDTH, VFS495_MAIN_WIDTH,
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Vfs495AssembleInfo {
    pub first_line: c_int, // span of input lines that form the print
    pub last_line: c_int,
    pub rows: c_int,         // output height
    pub bad_columns: c_int,  // repaired dead or hot columns
    pub still_fraction: f64, // share of finger lines where the finger rested

    // measurements of the finger region, filled also when assembly fails
    pub region_lines: c_int,  // lines where the finger is on the sensor
    pub trusted: c_int,       // lines with a trusted speed estimate
    pub confident: f64,       // share of region lines with a confident lag
    pub fast: f64,            // share of confident lags below the trusted minimum (too fast)
    pub median_lag: f64,      // median trusted lag in lines (small: fast swipe)
    pub coverage: f64,        // share of columns carrying ridges (low: finger off to a side)
    pub detail_fraction: f64, // share of output pixels with non-clipped ridge detail
}

/// `Vfs495SwipeVerdict` (vfs495-assemble.h); a C enum, so `c_int` at the ABI
/// (an out-of-range value must reach the `?` default, not be UB).
pub type Vfs495SwipeVerdict = c_int;
pub const VFS495_SWIPE_OK: Vfs495SwipeVerdict = 0;
pub const VFS495_SWIPE_TOO_SHORT: Vfs495SwipeVerdict = 1;
pub const VFS495_SWIPE_RESTING: Vfs495SwipeVerdict = 2;
pub const VFS495_SWIPE_OFF_CENTRE: Vfs495SwipeVerdict = 3;
pub const VFS495_SWIPE_TOO_FAST: Vfs495SwipeVerdict = 4;

const AUX_START: usize = 200;
const AUX_WIDTH: usize = 64;
const C0_FIRST: c_int = 58;
const C0_LAST: c_int = 79; // inclusive: aux over main columns c0 .. c0 + 63
const MAX_LAG: c_int = 250;
const WINDOW: c_int = 24; // lines per lag-correlation window
const MIN_TRUSTED_LAG: c_int = 8; // shorter: crosstalk between the two lines
const MAX_TRUSTED_LAG: c_int = 245; // longer: edge of the search range
const RUN_GAP: c_int = 120; // trusted readings closer than this are one swipe
const CONF_MIN: f64 = 0.3;
const LINE_DISTANCE: f64 = 8.0; // aux-to-main distance in pixels, calibrated
const STILL_LAG: usize = 20; // a resting finger repeats the line this many earlier
const STILL_THRESHOLD: f64 = 0.8;
const HIGHPASS_BOX: c_int = 9;
const ENERGY_SIGMA: f64 = 15.0;
const EPS: f64 = 1e-6;

const W: usize = VFS495_MAIN_WIDTH as usize;
const LW: usize = VFS495_LINE_WIDTH as usize;

// ---- SciPy-compatible 1-D filters ------------------------------------------

/// index into [0, n) with SciPy "reflect" (half-sample symmetric) boundaries
fn reflect(mut i: c_int, n: c_int) -> usize {
    if n == 1 {
        return 0;
    }
    while i < 0 || i >= n {
        if i < 0 {
            i = -i - 1;
        }
        if i >= n {
            i = 2 * n - i - 1;
        }
    }
    i as usize
}

/// uniform_filter1d(x, size) with origin 0: window [i - size/2, i + size - 1 - size/2]
fn box_filter(x: &[f64], out: &mut [f64], n: c_int, size: c_int) {
    let left = size / 2;
    let right = size - 1 - left;
    for i in 0..n {
        let mut s = 0.0;
        for k in -left..=right {
            s += x[reflect(i + k, n)];
        }
        out[i as usize] = s / size as f64;
    }
}

/// box_filter, computing only out[lo..hi], with running sums over a reflected copy
fn box_filter_range(x: &[f64], out: &mut [f64], n: c_int, size: c_int, lo: c_int, hi: c_int) {
    let left = size / 2;
    let right = size - 1 - left;
    let len = hi - lo + size;
    let mut prefix = vec![0.0; len as usize + 1];
    for j in 0..len {
        prefix[j as usize + 1] = prefix[j as usize] + x[reflect(lo - left + j, n)];
    }
    for i in lo..hi {
        out[i as usize] = (prefix[(i - lo + left + right + 1) as usize]
            - prefix[(i - lo) as usize])
            / size as f64;
    }
}

fn gaussian_filter(x: &[f64], out: &mut [f64], n: c_int, sigma: f64) {
    let radius = (4.0 * sigma + 0.5) as c_int;
    let mut w = vec![0.0; (2 * radius + 1) as usize];
    let mut sum = 0.0;
    for k in -radius..=radius {
        let v = (-0.5 * k as f64 * k as f64 / (sigma * sigma)).exp();
        w[(k + radius) as usize] = v;
        sum += v;
    }
    for i in 0..n {
        let mut s = 0.0;
        for k in -radius..=radius {
            s += w[(k + radius) as usize] * x[reflect(i + k, n)];
        }
        out[i as usize] = s / sum;
    }
}

fn sort_doubles(s: &mut [f64]) {
    // C qsort with cmp_double ((x > y) - (x < y)); inputs are finite here
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
}

/// numpy.median
fn median(x: &[f64]) -> f64 {
    let n = x.len();
    let mut s = x.to_vec();
    sort_doubles(&mut s);
    if n % 2 != 0 {
        s[n / 2]
    } else {
        0.5 * (s[n / 2 - 1] + s[n / 2])
    }
}

/// numpy.percentile, linear interpolation
fn percentile(x: &[f64], q: f64) -> f64 {
    let n = x.len();
    let mut s = x.to_vec();
    let pos = q / 100.0 * (n - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = std::cmp::min(lo + 1, n - 1);
    sort_doubles(&mut s);
    s[lo] + (s[hi] - s[lo]) * (pos - lo as f64)
}

/// median_filter(x, size) with "nearest" boundaries
fn median_filter(x: &[f64], out: &mut [f64], n: c_int, size: c_int) {
    let mut win = vec![0.0; size as usize];
    let half = size / 2;
    for i in 0..n {
        for k in -half..size - half {
            win[(k + half) as usize] = x[(i + k).clamp(0, n - 1) as usize];
        }
        sort_doubles(&mut win);
        out[i as usize] = win[half as usize];
    }
}

/// numpy.interp for sorted xp, holding the end values outside
fn interp(x: f64, xp: &[f64], fp: &[f64]) -> f64 {
    let n = xp.len();
    if x <= xp[0] {
        return fp[0];
    }
    if x >= xp[n - 1] {
        return fp[n - 1];
    }
    let (mut lo, mut hi) = (0usize, n - 1);
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if xp[mid] <= x {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    fp[lo] + (fp[hi] - fp[lo]) * (x - xp[lo]) / (xp[hi] - xp[lo])
}

// ---- image helpers (row-major, n rows x w columns, double) -----------------

/// x - column mean, then minus a HIGHPASS_BOX-wide horizontal moving average
fn highpass(x: &[f64], n: usize, w: usize) -> Vec<f64> {
    let mut out = vec![0.0; n * w];
    let mut mean = vec![0.0; w];
    let mut row = vec![0.0; w];
    let mut smooth = vec![0.0; w];
    for r in 0..n {
        for c in 0..w {
            mean[c] += x[r * w + c];
        }
    }
    for m in mean.iter_mut() {
        *m /= n as f64;
    }
    for r in 0..n {
        for c in 0..w {
            row[c] = x[r * w + c] - mean[c];
        }
        box_filter(&row, &mut smooth, w as c_int, HIGHPASS_BOX);
        for c in 0..w {
            out[r * w + c] = row[c] - smooth[c];
        }
    }
    out
}

/// each row minus its mean, scaled to unit length
fn unit_row(x: &[f64], out: &mut [f64], w: usize) {
    let mut mean = 0.0;
    let mut norm = 0.0;
    for c in 0..w {
        mean += x[c];
    }
    mean /= w as f64;
    for c in 0..w {
        out[c] = x[c] - mean;
        norm += out[c] * out[c];
    }
    norm = norm.sqrt() + EPS;
    for o in out.iter_mut().take(w) {
        *o /= norm;
    }
}

fn column(x: &[f64], n: usize, w: usize, c: usize) -> Vec<f64> {
    (0..n).map(|r| x[r * w + c]).collect()
}

fn stddev(x: &[f64]) -> f64 {
    let n = x.len();
    let mut m = 0.0;
    let mut v = 0.0;
    for &v_ in x {
        m += v_;
    }
    m /= n as f64;
    for &v_ in x {
        v += (v_ - m) * (v_ - m);
    }
    (v / n as f64).sqrt()
}

/// Columns whose response differs strongly from their neighbours (dead or hot pixels).
fn bad_columns(hp: &[f64], n: usize, w: usize, bad: &mut [bool]) -> c_int {
    let mut col_std = vec![0.0; w];
    let mut ref_ = vec![0.0; w];
    let mut absdev = vec![0.0; w];
    let mut nb = vec![0.0; w];
    let mut count: c_int = 0;

    for c in 0..w {
        let col = column(hp, n, w, c);
        col_std[c] = stddev(&col);
    }
    median_filter(&col_std, &mut ref_, w as c_int, 7);
    for c in 0..w {
        absdev[c] = (col_std[c] - ref_[c]).abs();
    }
    let mad = median(&absdev) * 1.4826 + EPS;

    for c in 1..w - 1 {
        let (mut ma, mut mb, mut dot, mut na, mut nbn) = (0.0, 0.0, 0.0, 0.0, 0.0);
        for r in 0..n {
            ma += hp[r * w + c];
            mb += (hp[r * w + c - 1] + hp[r * w + c + 1]) / 2.0;
        }
        ma /= n as f64;
        mb /= n as f64;
        for r in 0..n {
            let a = hp[r * w + c] - ma;
            let b = (hp[r * w + c - 1] + hp[r * w + c + 1]) / 2.0 - mb;
            dot += a * b;
            na += a * a;
            nbn += b * b;
        }
        nb[c] = dot / (na.sqrt() * nbn.sqrt() + EPS);
    }
    nb[0] = nb[1];
    nb[w - 1] = nb[w - 2];
    let nb_med = median(&nb);

    for c in 0..w {
        bad[c] = absdev[c] / mad > 6.0 || nb[c] < nb_med - 0.6;
        count += bad[c] as c_int;
    }
    count
}

/// Replace bad columns by interpolating from the nearest good ones, row by row.
fn repair_columns(x: &mut [f64], n: usize, w: usize, bad: &[bool]) {
    let mut xp = vec![0.0; w];
    let mut fp = vec![0.0; w];
    let mut ngood = 0usize;
    for c in 0..w {
        if !bad[c] {
            xp[ngood] = c as f64;
            ngood += 1;
        }
    }
    if ngood == w || ngood < 2 {
        return;
    }
    for r in 0..n {
        for k in 0..ngood {
            fp[k] = x[r * w + xp[k] as usize];
        }
        for c in 0..w {
            if bad[c] {
                x[r * w + c] = interp(c as f64, &xp[..ngood], &fp[..ngood]);
            }
        }
    }
}

/// Rows where the finger is on the sensor, from the high-passed ridge energy.
fn finger_region(hp: &[f64], n: usize, w: usize) -> (c_int, c_int) {
    let mut e = vec![0.0; n];
    let mut energy = vec![0.0; n];
    for r in 0..n {
        let mut s = 0.0;
        for c in 0..w {
            s += hp[r * w + c].abs();
        }
        e[r] = s / w as f64;
    }
    gaussian_filter(&e, &mut energy, n as c_int, ENERGY_SIGMA);
    let base = if n > 400 {
        let q = n.div_ceil(4); // Python: energy[-len(energy) // 4:], i.e. the last ceil(n / 4)
        median(&energy[n - q..])
    } else {
        energy.iter().fold(energy[0], |a, &b| a.min(b))
    };
    let peak = energy.iter().fold(energy[0], |a, &b| a.max(b));
    let thr = base + 0.12 * (peak - base);

    let mut lo: c_int = -1;
    let mut hi: c_int = n as c_int;
    for r in 0..n {
        if energy[r] > thr {
            if lo < 0 {
                lo = r as c_int;
            }
            hi = r as c_int + 1;
        }
    }
    if lo < 0 {
        lo = 0;
        hi = n as c_int;
    }
    (lo, hi)
}

struct LagJob<'a> {
    aux: &'a [f64], // unit aux rows
    hp: &'a [f64],  // high-passed main rows
    n: c_int,
    lo: c_int,
    hi: c_int,
    a: c_int,
    b: c_int,
}

/// the best lag of every line for one column offset c0 of the aux line over the main line
fn lag_for_offset(
    j: &LagJob,
    c0: c_int,
    best: &mut [f64],
    best_lag: &mut [c_int],
    m: &mut [f64],
    p: &mut [f64],
    c: &mut [f64],
) {
    let rows_end = std::cmp::min(j.n, j.b + MAX_LAG);
    // line t is compared with main row t + tau, so rows up to b - 1 + MAX_LAG are needed
    for r in j.a..rows_end {
        let src = &j.hp[r as usize * W + c0 as usize..r as usize * W + c0 as usize + AUX_WIDTH];
        let dst =
            &mut m[(r - j.a) as usize * AUX_WIDTH..(r - j.a) as usize * AUX_WIDTH + AUX_WIDTH];
        unit_row(src, dst, AUX_WIDTH);
    }
    for t in j.lo..j.hi {
        best[(t - j.lo) as usize] = -1.0;
        best_lag[(t - j.lo) as usize] = 0;
    }
    for tau in 1..=MAX_LAG {
        for t in j.a..j.b {
            if t + tau >= j.n {
                p[t as usize] = -1.0;
                continue;
            }
            let x = &j.aux[t as usize * AUX_WIDTH..t as usize * AUX_WIDTH + AUX_WIDTH];
            let y = &m[(t + tau - j.a) as usize * AUX_WIDTH
                ..(t + tau - j.a) as usize * AUX_WIDTH + AUX_WIDTH];
            let (mut s0, mut s1, mut s2, mut s3) = (0.0, 0.0, 0.0, 0.0);
            let mut k = 0;
            while k < AUX_WIDTH {
                s0 += x[k] * y[k];
                s1 += x[k + 1] * y[k + 1];
                s2 += x[k + 2] * y[k + 2];
                s3 += x[k + 3] * y[k + 3];
                k += 4;
            }
            p[t as usize] = (s0 + s1) + (s2 + s3);
        }
        box_filter_range(p, c, j.n, WINDOW, j.lo, j.hi);
        for t in j.lo..j.hi {
            if c[t as usize] > best[(t - j.lo) as usize] {
                best[(t - j.lo) as usize] = c[t as usize];
                best_lag[(t - j.lo) as usize] = tau;
            }
        }
    }
}

/// Per-line lag between aux and main lines, with a correlation confidence, for
/// lines lo..hi. Correlations are computed on [lo - WINDOW/2, hi + WINDOW/2)
/// only, which is all the moving average needs for those lines (reflected
/// indices near 0 or n fall inside that span too).
fn estimate_lag(
    lines: &[f64],
    n: c_int,
    lo: c_int,
    hi: c_int,
    lag: &mut [c_int],
    conf: &mut [f64],
) {
    let half = WINDOW / 2;
    let a = std::cmp::max(0, lo - half);
    let b = std::cmp::min(n, hi + half);
    let nu = n as usize;
    let mut main_part = vec![0.0; nu * W];
    let mut aux_part = vec![0.0; nu * AUX_WIDTH];
    let mut aux = vec![0.0; nu * AUX_WIDTH];

    for r in 0..nu {
        main_part[r * W..r * W + W].copy_from_slice(&lines[r * LW..r * LW + W]);
        for k in 0..AUX_WIDTH {
            aux_part[r * AUX_WIDTH + k] = -lines[r * LW + AUX_START + k];
        }
    }
    let hp = highpass(&main_part, nu, W);
    let aux_hp = highpass(&aux_part, nu, AUX_WIDTH);
    for r in 0..nu {
        unit_row(
            &aux_hp[r * AUX_WIDTH..r * AUX_WIDTH + AUX_WIDTH],
            &mut aux[r * AUX_WIDTH..r * AUX_WIDTH + AUX_WIDTH],
            AUX_WIDTH,
        );
    }

    let job = LagJob {
        aux: &aux,
        hp: &hp,
        n,
        lo,
        hi,
        a,
        b,
    };
    let n_offsets = (C0_LAST - C0_FIRST + 1) as usize;
    let span = std::cmp::max(1, hi - lo) as usize;
    let n_threads = (unsafe { g_get_num_processors() } as c_int).clamp(1, n_offsets as c_int);
    let next = AtomicI32::new(0);
    // Per-offset results, filled by whichever worker takes the offset.
    let results: Vec<std::sync::Mutex<Option<(Vec<f64>, Vec<c_int>)>>> = (0..n_offsets)
        .map(|_| std::sync::Mutex::new(None))
        .collect();

    std::thread::scope(|scope| {
        for _ in 0..n_threads {
            scope.spawn(|| {
                let m_len = std::cmp::max(1, std::cmp::min(n, b + MAX_LAG) - a) as usize;
                let mut m = vec![0.0; m_len * AUX_WIDTH];
                let mut p = vec![0.0; nu];
                let mut c = vec![0.0; nu];
                loop {
                    // takes column offsets until none are left; the offsets are independent
                    let k = next.fetch_add(1, Ordering::SeqCst);
                    if k > C0_LAST - C0_FIRST {
                        break;
                    }
                    let mut best = vec![0.0; span];
                    let mut best_lag = vec![0; span];
                    lag_for_offset(
                        &job,
                        C0_FIRST + k,
                        &mut best,
                        &mut best_lag,
                        &mut m,
                        &mut p,
                        &mut c,
                    );
                    *results[k as usize].lock().unwrap() = Some((best, best_lag));
                }
            });
        }
    });

    // merge in offset order with a strict comparison: the first maximum in (offset, lag)
    // order wins, exactly as one loop over offsets and lags would choose
    for r in 0..nu {
        conf[r] = -1.0;
        lag[r] = 0;
    }
    for k in 0..n_offsets {
        let (best, best_lag) = results[k].lock().unwrap().take().unwrap();
        for t in lo..hi {
            let i = (t - lo) as usize;
            if best[i] > conf[t as usize] {
                conf[t as usize] = best[i];
                lag[t as usize] = best_lag[i];
            }
        }
    }
}

/// True where a line nearly repeats the line STILL_LAG earlier: the finger is not moving.
fn stationary(hp: &[f64], n: usize, w: usize, still: &mut [bool]) {
    let mut u = vec![0.0; n * w];
    let mut sim = vec![0.0; n];
    let mut smooth = vec![0.0; n];
    for r in 0..n {
        unit_row(&hp[r * w..r * w + w], &mut u[r * w..r * w + w], w);
    }
    for r in 0..n {
        if r < STILL_LAG {
            sim[r] = 1.0;
            continue;
        }
        let mut s = 0.0;
        for c in 0..w {
            s += u[r * w + c] * u[(r - STILL_LAG) * w + c];
        }
        sim[r] = s;
    }
    box_filter(&sim, &mut smooth, n as c_int, 15);
    for r in 0..n {
        still[r] = smooth[r] > STILL_THRESHOLD;
    }
}

/// Positions of lines first..last in output pixels. A lag is trusted when it
/// is confident, plausible, the finger is moving, and it points at a main
/// line where the finger also moves. The print is the longest run of trusted
/// lags, extended by one lag at each end.
fn positions(
    lag: &[c_int],
    conf: &[f64],
    still: &[bool],
    n: c_int,
    lo: c_int,
    hi: c_int,
    error: *mut *mut GError,
) -> Option<(Vec<f64>, c_int, c_int)> {
    let mut ok: Vec<c_int> = Vec::with_capacity(n as usize);
    for t in lo..hi {
        let target = (t + lag[t as usize]).clamp(0, n - 1);
        if conf[t as usize] >= CONF_MIN
            && !still[t as usize]
            && !still[target as usize]
            && lag[t as usize] >= MIN_TRUSTED_LAG
            && lag[t as usize] <= MAX_TRUSTED_LAG
        {
            ok.push(t);
        }
    }
    let nok = ok.len() as c_int;
    if nok < 10 {
        unsafe {
            set_error_literal(
                error,
                G_IO_ERROR_FAILED,
                b"no usable motion in this swipe\0",
            )
        };
        return None;
    }
    // longest run allowing gaps up to RUN_GAP (ties: first run, like numpy.argmax)
    let (mut best_start, mut best_len, mut run_start) = (0 as c_int, 0 as c_int, 0 as c_int);
    for i in 1..=nok {
        if i == nok || ok[i as usize] - ok[(i - 1) as usize] > RUN_GAP {
            if i - run_start - 1 > best_len - 1 {
                best_start = run_start;
                best_len = i - run_start;
            }
            run_start = i;
        }
    }

    let mut okx = vec![0.0; best_len as usize];
    let mut lagv = vec![0.0; best_len as usize];
    let mut smooth = vec![0.0; best_len as usize];
    for i in 0..best_len as usize {
        okx[i] = ok[best_start as usize + i] as f64;
        lagv[i] = lag[ok[best_start as usize + i] as usize] as f64;
    }
    median_filter(&lagv, &mut smooth, best_len, 61);

    let first = std::cmp::max(lo, (okx[0] - smooth[0]) as c_int);
    let last = std::cmp::min(
        hi,
        (okx[best_len as usize - 1] + smooth[best_len as usize - 1]) as c_int + 1,
    );
    let mut y = vec![0.0; (last - first) as usize];
    y[0] = 0.0;
    for t in first..last - 1 {
        let speed = if still[t as usize] {
            0.0
        } else {
            LINE_DISTANCE / interp(t as f64, &okx, &smooth)
        };
        y[(t - first + 1) as usize] = y[(t - first) as usize] + speed;
    }
    Some((y, first, last))
}

/// Evenly spaced rows: lines are averaged into their nearest row, empty rows interpolated.
fn resample(img: &[f64], n: usize, w: usize, y: &[f64]) -> (Vec<f64>, c_int) {
    let rows = (y[n - 1] + 0.5).floor() as c_int + 1;
    let ru = rows as usize;
    let mut out = vec![0.0; ru * w];
    let mut cnt = vec![0.0; ru];
    let mut xp = vec![0.0; ru];
    let mut fp = vec![0.0; ru];
    let mut nfilled = 0usize;

    for t in 0..n {
        let b = ((y[t] + 0.5).floor() as c_int).clamp(0, rows - 1) as usize;
        for c in 0..w {
            out[b * w + c] += img[t * w + c];
        }
        cnt[b] += 1.0;
    }
    for r in 0..ru {
        if cnt[r] > 0.0 {
            for c in 0..w {
                out[r * w + c] /= cnt[r];
            }
            xp[nfilled] = r as f64;
            nfilled += 1;
        }
    }
    for c in 0..w {
        for k in 0..nfilled {
            fp[k] = out[xp[k] as usize * w + c];
        }
        for r in 0..ru {
            if cnt[r] == 0.0 {
                out[r * w + c] = interp(r as f64, &xp[..nfilled], &fp[..nfilled]);
            }
        }
    }
    (out, rows)
}

/// Region measurements for diagnosing rejected swipes. gain holds each
/// column's ridge contrast inside the region, before equalisation.
fn measure_region(
    lag: &[c_int],
    conf: &[f64],
    still: &[bool],
    gain: &[f64],
    n: c_int,
    w: usize,
    lo: c_int,
    hi: c_int,
    info: *mut Vfs495AssembleInfo,
) {
    let mut lags: Vec<f64> = Vec::with_capacity(std::cmp::max(1, hi - lo) as usize);
    let mut sorted = gain.to_vec();
    let (mut nconf, mut nfast, mut nstill, mut ncov) =
        (0 as c_int, 0 as c_int, 0 as c_int, 0 as c_int);

    for t in lo..hi {
        let target = (t + lag[t as usize]).clamp(0, n - 1);
        nstill += still[t as usize] as c_int;
        if conf[t as usize] < CONF_MIN {
            continue;
        }
        nconf += 1;
        if lag[t as usize] < MIN_TRUSTED_LAG {
            nfast += 1;
        }
        if !still[t as usize]
            && !still[target as usize]
            && lag[t as usize] >= MIN_TRUSTED_LAG
            && lag[t as usize] <= MAX_TRUSTED_LAG
        {
            lags.push(lag[t as usize] as f64);
        }
    }
    sort_doubles(&mut sorted);
    let p90 = sorted[(0.9 * (w - 1) as f64) as usize];
    for c in 0..w {
        ncov += (gain[c] > 0.35 * p90) as c_int;
    }

    unsafe {
        (*info).region_lines = hi - lo;
        (*info).trusted = lags.len() as c_int;
        (*info).still_fraction = nstill as f64 / std::cmp::max(1, hi - lo) as f64;
        (*info).confident = nconf as f64 / std::cmp::max(1, hi - lo) as f64;
        (*info).fast = nfast as f64 / std::cmp::max(1, nconf) as f64;
        (*info).median_lag = if lags.is_empty() { 0.0 } else { median(&lags) };
        (*info).coverage = ncov as f64 / w as f64;
    }
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_assemble(
    lines8: *const guint8,
    n: c_int,
    info: *mut Vfs495AssembleInfo,
    error: *mut *mut GError,
) -> *mut guint8 {
    let w = W;
    if !info.is_null() {
        unsafe { std::ptr::write_bytes(info, 0, 1) };
    }
    if n > 32768 {
        // far beyond a real swipe; keeps the double arrays bounded
        unsafe { set_error_literal(error, G_IO_ERROR_FAILED, b"swipe too long\0") };
        return std::ptr::null_mut();
    }
    if n < 100 {
        unsafe { set_error_literal(error, G_IO_ERROR_FAILED, b"swipe too short\0") };
        return std::ptr::null_mut();
    }
    if info.is_null() || lines8.is_null() {
        unsafe {
            set_error_literal(
                error,
                G_IO_ERROR_FAILED,
                b"no usable motion in this swipe\0",
            )
        };
        return std::ptr::null_mut();
    }
    let nu = n as usize;
    let mut lines = vec![0.0; nu * LW];
    let mut main_raw = vec![0.0; nu * w];
    let mut bad = vec![false; w];
    let mut lag = vec![0 as c_int; nu];
    let mut conf = vec![0.0; nu];
    let mut still = vec![false; nu];
    let mut gain = vec![0.0; w];

    for i in 0..nu * LW {
        lines[i] = unsafe { *lines8.add(i) } as f64;
    }
    for r in 0..nu {
        main_raw[r * w..r * w + w].copy_from_slice(&lines[r * LW..r * LW + w]);
    }

    // column defects, then the filtered main lines used for region and stillness
    let hp0 = highpass(&main_raw, nu, w);
    let nbad = bad_columns(&hp0, nu, w, &mut bad);
    repair_columns(&mut main_raw, nu, w, &bad);
    let mut hp = highpass(&main_raw, nu, w);
    let (lo, hi) = finger_region(&hp, nu, w);
    let mut nseg = (hi - lo) as usize;
    for c in 0..w {
        let mut col = vec![0.0; nseg];
        for r in 0..nseg {
            col[r] = hp[(lo as usize + r) * w + c];
        }
        gain[c] = stddev(&col);
    }
    let gain_med = median(&gain);
    for r in 0..nu {
        for c in 0..w {
            hp[r * w + c] /= gain[c] / gain_med + 1e-3;
        }
    }

    estimate_lag(&lines, n, lo, hi, &mut lag, &mut conf);
    stationary(&hp, nu, w, &mut still);
    measure_region(&lag, &conf, &still, &gain, n, w, lo, hi, info);
    let (y, first, last) = match positions(&lag, &conf, &still, n, lo, hi, error) {
        Some(v) => v,
        None => return std::ptr::null_mut(),
    };

    // output from near-raw pixels: per-column offset and spread from the print area only
    nseg = (last - first) as usize;
    let mut img = vec![0.0; nseg * w];
    let mut absdev = vec![0.0; nseg];
    {
        let mut spread = vec![0.0; w];
        for c in 0..w {
            let mut col = vec![0.0; nseg];
            for r in 0..nseg {
                col[r] = main_raw[(first as usize + r) * w + c];
            }
            let med = median(&col);
            for r in 0..nseg {
                img[r * w + c] = col[r] - med;
                absdev[r] = (col[r] - med).abs();
            }
            spread[c] = median(&absdev) + 1e-3;
        }
        let spread_med = median(&spread);
        for r in 0..nseg {
            for c in 0..w {
                img[r * w + c] /= spread[c] / spread_med;
            }
        }
    }
    let (out, rows) = resample(&img, nseg, w, &y);

    let lo_p = percentile(&out, 1.0);
    let hi_p = percentile(&out, 99.0);
    let total = rows as usize * w;
    // g_malloc, as the C g_new buffer; callers g_free it
    let u8 = unsafe { g_malloc(total as gsize) } as *mut guint8;
    for i in 0..total {
        let v = ((out[i] - lo_p) / (hi_p - lo_p + EPS) * 255.0).clamp(0.0, 255.0);
        unsafe { *u8.add(i) = v as guint8 };
    }

    unsafe {
        (*info).first_line = first;
        (*info).last_line = last;
        (*info).rows = rows;
        (*info).bad_columns = nbad;
    }

    /*
     * A plausible lag track is not sufficient evidence of a fingerprint: weak sensor structure
     * can still produce a geometrically plausible stitch. Reject images that collapse to mostly
     * clipped black/white pixels after normalisation. The 2026-12-05 live bundle showed 0.1-2.5%
     * non-clipped pixels in three unusable captures, versus 96.6% in its recognisable capture.
     */
    {
        let mut detailed: gsize = 0;
        for i in 0..total {
            let v = unsafe { *u8.add(i) };
            detailed += (v >= 8 && v <= 247) as gsize;
        }
        unsafe { (*info).detail_fraction = detailed as f64 / total as f64 };
        if unsafe { (*info).detail_fraction } < 0.05 {
            unsafe {
                g_free(u8 as *mut c_void);
                set_error_literal(
                    error,
                    G_IO_ERROR_FAILED,
                    b"fingerprint image has insufficient ridge detail\0",
                );
            }
            return std::ptr::null_mut();
        }
    }
    u8
}

/* A usable swipe stitches to ~200-500 rows. In daily use (September-October 2026) the prints of
 * 155, 160, 179 and 183 rows failed to match and one of 173 matched, against 1 in 6 failures
 * above 185 rows; asking for another swipe costs no attempt. 185 keeps the recorded test swipes
 * of 195-198 rows. */
const MIN_ROWS: c_int = 185;
const RESTING_STILL: f64 = 0.9;
const RESTING_TRUSTED: c_int = 10;
const MIN_COVERAGE: f64 = 0.6;
const MAX_FAST: f64 = 0.25;

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_swipe_verdict(
    image: *const guint8,
    info: *const Vfs495AssembleInfo,
) -> Vfs495SwipeVerdict {
    unsafe {
        if (*info).region_lines == 0 {
            return VFS495_SWIPE_TOO_SHORT;
        }
        if (*info).still_fraction >= RESTING_STILL && (*info).trusted < RESTING_TRUSTED {
            return VFS495_SWIPE_RESTING;
        }
        if (*info).coverage < MIN_COVERAGE {
            return VFS495_SWIPE_OFF_CENTRE;
        }
        if (*info).fast >= MAX_FAST {
            return VFS495_SWIPE_TOO_FAST;
        }
        if image.is_null() || (*info).rows < MIN_ROWS {
            return VFS495_SWIPE_TOO_SHORT;
        }
    }
    VFS495_SWIPE_OK
}

#[cfg_attr(feature = "c-abi", no_mangle)]
pub unsafe extern "C" fn vfs495_swipe_verdict_name(verdict: Vfs495SwipeVerdict) -> *const c_char {
    match verdict {
        VFS495_SWIPE_OK => c"ok".as_ptr(),
        VFS495_SWIPE_TOO_SHORT => c"too short".as_ptr(),
        VFS495_SWIPE_RESTING => c"finger resting".as_ptr(),
        VFS495_SWIPE_OFF_CENTRE => c"off centre".as_ptr(),
        VFS495_SWIPE_TOO_FAST => c"too fast".as_ptr(),
        _ => c"?".as_ptr(),
    }
}
