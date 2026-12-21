# Changelog

All notable changes to vfs495-driver. Versions follow the package version in
`driver/meson.build`.

## Unreleased

### Changed
- **No Python left in the driver.** `vfs495-check`, `fp-test`,
  `build-commands` (with the SoftPaq/RPM/cpio reader), `make-commands`,
  `make-corpus`, `make-vectors` and the umockdev capture helper are Rust
  binaries in `driver/tool-rs/`, with the same CLI, output and exit
  codes; the package no longer depends on python3. Building the command
  file needs zlib/liblzma development libraries for the FFI.
- **The driver is Rust now.** The whole C driver was ported: the core
  (stitcher, session crypto, command file, stream decoder, diagnostics,
  blocking session) in `driver/core-rs/`, the TOD module in
  `driver/tod-rs/` (manual GType registration through the GObject FFI,
  exporting exactly `fpi_tod_shared_driver_get_type` and
  `g_module_check_init`, as the C module did), and `vfs495-tool` in
  `driver/tool-rs/` with the same CLI and output. Meson drives cargo and
  compiles no C; the crates have no dependencies (GLib/GIO, GUsb,
  libfprint's TOD API and libcrypto through FFI), so the build is
  offline. Building now needs Rust 1.77+ (rustup) in addition to the
  packages in the README. The core keeps the exact C ABI of the former
  headers behind an opt-in `c-abi` cargo feature (the variadic
  `vfs495_diag_event` needs Rust 1.99 to define).
- Tests ported with the code: the 23 unit tests (`cargo test`, also run
  by `meson test`, which checks the count), the regression harness and
  the fuzz corpus replayers, all with the same CLI, output and exit
  codes. The libFuzzer build of the fuzz targets was not ported
  (`-Dfuzz=true` errors; see `driver/fuzz/README`), and the
  ASan/UBSan hardening build is gone with the C code it instrumented.

## 0.9.0 — 2026-12-20

### Added
- **Fingerprint Setup GUI** (`vfs495-setup`, also in applications as *Fingerprint Setup*):
  enroll the maximum fprintd supports — all 10 fingers (left/right thumb, index, middle,
  ring, little), one print each, any enrolled finger unlocks.
- Enroll one finger or **all remaining fingers in a row**, delete (with confirmation), and
  **test unlock** with any finger, all through fprintd so prints land exactly where login,
  the lock screen and sudo look.
- Phone-style guided enrollment: an animated fingerprint fills in swipe by swipe
  (8 good swipes per finger plus fprintd's duplicate check) with per-swipe guidance
  (centre, edges, tip, slower), retry reasons, and stage dots.
- **Preview a swipe**: captures one swipe directly through libfprint and shows the real
  image the sensor saw (with ridge-point count), revealed top to bottom. The image exists
  only in memory, is never saved, and is cleared when you leave the preview. Capture runs
  in a subprocess, so a stalled capture can never hang or crash the setup window.
- Setup claims the reader from fprintd as soon as it opens and holds it for the session
  (preview releases and re-claims automatically), so login/lock prompts cannot steal it
  mid-enrollment.
- Developer credit and About dialog (Muhammad Hamza Mushtaq, mhmdeve).
- `vfs495-setup --demo` simulated reader, to see the flow without hardware.

### Faster
- Enrollment is lightning fast: the swipe stream now aborts as soon as the early result
  is delivered instead of draining blank lines until the swipe limit, and that limit
  dropped from 10 s to 4 s as a worst-case cap.

### Hardened (audit fixes, with unit tests)
- Command-file parser refuses empty/oversized payloads, unknown flags, trailing garbage,
  duplicate descramble tables, out-of-order/missing phases, absurd data lengths, and key
  fields that overflow the payload — while accepting the real file's phase order
  (descramble table last) and the sensor's real ServerHello length fields.
- Secure session: strict ServerHello shape, a Finished record is required (CCS alone or a
  non-Finished first record is refused), record type/version/trailing-byte checks,
  padding-byte verification, constant-time MAC comparison, chaining IV only advances for
  verified records, seal/digest failures are checked.
- 8 MB cap on swipe streams in the driver, blocking session, decoder and stitcher.
- Diagnostics pruning deletes only its own swipe folders and known files, never through
  symlinks; diagnostics paths refuse symlinks; log permissions tightened.
- Firmware-patch HMAC lookup only in the four flash cache slots.
- Package depends on `python3-gi-cairo` for the animation; the GUI still opens (without
  animation) if the cairo bridge is missing. A udev `uaccess` rule grants the locally
  logged-in user reader access for preview, like a scanner.
- Install no longer needs `build-deb.sh` to keep its executable bit.
- GitHub workflows are manual-only (`workflow_dispatch`); nothing runs by default.

## 0.8.0 — 2026-12-20

- First release with the setup GUI and the audit hardening above (superseded same day by
  0.9.0 after real-sensor testing).

## 0.7.0 and earlier

- Native libfprint TOD driver for the Validity VFS495 (`138a:003f`): secure session,
  swipe capture/decoding/stitching, enrollment and verification through fprintd, login /
  lock screen / sudo, suspend/resume and replug handling, upgrade checks, optional beta
  diagnostics. See the README's Status and findings sections for the full history.
