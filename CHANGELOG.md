# Changelog

All notable changes to vfs495-driver. Versions follow the package version in
`driver/meson.build`.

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
