project('vfs495-driver',
  version: '0.9.0',
  default_options: ['buildtype=release'])

# The driver, tools, tests and fuzz replayers are all Rust (core-rs/,
# tod-rs/, tool-rs/); meson only drives cargo and installs the module.
# No C or Python is compiled or run. The crates have no dependencies
# (GLib/GIO, GUsb, libfprint, libcrypto, zlib and liblzma are FFI), so cargo
# builds offline, into the build directory. The pkg-config dependencies
# below locate the TOD drivers directory, the library search paths and
# the libfprint version.
glib = dependency('glib-2.0')
gio = dependency('gio-2.0')
gmodule = dependency('gmodule-2.0')
gusb = dependency('gusb')
libcrypto = dependency('libcrypto')
libfprint_tod = dependency('libfprint-2-tod-1')
libfprint = dependency('libfprint-2')

# FP_DEVICE_RETRY_TOO_FAST arrived in libfprint 1.94.8 (Ubuntu 24.04 has
# 1.94.7); without it a swipe that was too fast is reported as too short.
retry_too_fast = libfprint.version().version_compare('>=1.94.8') ? '1' : '0'

# The libFuzzer build of the old C fuzz harnesses was not ported; the
# corpus replayers below are the regression check (fuzz/README).
if get_option('fuzz')
  error('-Dfuzz=true is no longer supported: the fuzz targets are Rust ' +
        'corpus replayers now (see fuzz/README)')
endif

fs = import('fs')
cargo = find_program('cargo', required: false)
if not cargo.found()
  cargo = find_program(fs.expanduser('~/.cargo/bin/cargo'))
endif
sh = find_program('sh')

# -Dnative=true tunes for the build machine; packages are built for
# generic x86-64.
rustflags = get_option('native') ? '-C target-cpu=native' : ''
# Library search paths for the FFI link lines in the crates' build.rs.
foreach dep : [glib, gio, gmodule, gusb, libcrypto, libfprint_tod, libfprint]
  libdir = dep.get_variable(pkgconfig: 'libdir', default_value: '')
  if libdir != ''
    rustflags += ' -L native=' + libdir
  endif
endforeach
# Sanitizer builds resolve their runtime symbols at load time, so the
# module cannot link with -z defs there (as with the C module).
no_z_defs = get_option('b_sanitize') == 'none' ? '' : '1'

core_sources = files(
  'core-rs/Cargo.toml', 'core-rs/Cargo.lock', 'core-rs/build.rs',
  'core-rs/src/lib.rs', 'core-rs/src/assemble.rs', 'core-rs/src/protocol.rs',
  'core-rs/src/commands.rs', 'core-rs/src/image.rs', 'core-rs/src/diag.rs',
  'core-rs/src/proto.rs')

# One cargo invocation per crate, copying the artifact(s) into the build
# directory only when they changed.
cargo_build = '''
  set -eu
  manifest="$1"; target_dir="$2"; extra="$3"; shift 3
  export CARGO_TARGET_DIR="$target_dir"
  export VFS495_VERSION="@0@"
  export VFS495_HAVE_RETRY_TOO_FAST="@1@"
  export VFS495_NO_Z_DEFS="@2@"
  export VFS495_SOURCE_DIR="$(dirname "@5@")"
  if [ -n "@3@" ]; then
    RUSTFLAGS="${RUSTFLAGS:-} @3@" "@4@" build --release --offline --manifest-path "$manifest" $extra
  else
    "@4@" build --release --offline --manifest-path "$manifest" $extra
  fi
  while [ $# -ge 2 ]; do
    if ! cmp -s "$1" "$2"; then cp "$1" "$2"; fi
    shift 2
  done
'''.format(meson.project_version(), retry_too_fast, no_z_defs,
           rustflags, cargo.full_path(),
           meson.project_source_root())

# The libfprint driver, loaded by libfprint's TOD loader from
# libfprint_tod.get_variable('tod_driversdir') (or $FP_TOD_DRIVERS_DIR).
# tod-rs registers the FpImageDevice subclass manually through the GObject
# FFI and exports exactly fpi_tod_shared_driver_get_type and
# g_module_check_init (the core's C-ABI symbols are feature-gated off in
# the rlib it links). Linked against libfprint-2 too (fp_image_new and
# the image device type are public API), so the module resolves every
# symbol through its own dependencies, whatever the host process; -z defs
# (in tod-rs/build.rs) turns a symbol the libraries do not export into a
# build error.
module = custom_target('fprint-tod-vfs495',
  input: core_sources + files(
    'tod-rs/Cargo.toml', 'tod-rs/Cargo.lock', 'tod-rs/build.rs',
    'tod-rs/exports.map', 'tod-rs/src/lib.rs'),
  output: 'libfprint-tod-vfs495.so',
  command: [sh, '-c', cargo_build, 'vfs495-tod-rs',
    meson.current_source_dir() / 'tod-rs' / 'Cargo.toml',
    '@OUTDIR@' / 'tod-rs-target', '',
    '@OUTDIR@' / 'tod-rs-target' / 'release' / 'libfprint_tod_vfs495.so',
    '@OUTPUT@'],
  install: true,
  install_dir: libfprint_tod.get_variable(pkgconfig: 'tod_driversdir'))

tool_bins = ['vfs495-tool', 'vfs495-check', 'fp-test', 'build-commands',
             'make-commands', 'make-corpus', 'make-vectors',
             'umockdev-capture']
tool = custom_target('vfs495-tool',
  input: core_sources + files(
    'tool-rs/Cargo.toml', 'tool-rs/Cargo.lock', 'tool-rs/build.rs',
    'tool-rs/src/main.rs', 'tool-rs/src/bin/vfs495-check.rs',
    'tool-rs/src/bin/fp-test.rs', 'tool-rs/src/bin/build-commands.rs',
    'tool-rs/src/bin/make-commands.rs', 'tool-rs/src/bin/make-corpus.rs',
    'tool-rs/src/bin/make-vectors.rs', 'tool-rs/src/bin/umockdev-capture.rs'),
  output: tool_bins,
  build_by_default: true,
  command: [sh, '-c', cargo_build, 'vfs495-tool-rs',
    meson.current_source_dir() / 'tool-rs' / 'Cargo.toml',
    '@OUTDIR@' / 'tool-rs-target', '--bins',
    '@OUTDIR@' / 'tool-rs-target' / 'release' / 'vfs495-tool', '@OUTPUT0@',
    '@OUTDIR@' / 'tool-rs-target' / 'release' / 'vfs495-check', '@OUTPUT1@',
    '@OUTDIR@' / 'tool-rs-target' / 'release' / 'fp-test', '@OUTPUT2@',
    '@OUTDIR@' / 'tool-rs-target' / 'release' / 'build-commands', '@OUTPUT3@',
    '@OUTDIR@' / 'tool-rs-target' / 'release' / 'make-commands', '@OUTPUT4@',
    '@OUTDIR@' / 'tool-rs-target' / 'release' / 'make-corpus', '@OUTPUT5@',
    '@OUTDIR@' / 'tool-rs-target' / 'release' / 'make-vectors', '@OUTPUT6@',
    '@OUTDIR@' / 'tool-rs-target' / 'release' / 'umockdev-capture', '@OUTPUT7@'])

# The regression harness and the fuzz corpus replayers are core-rs
# binaries (src/bin/).
core_bins = custom_target('vfs495-core-bins',
  input: core_sources + files(
    'core-rs/src/bin/vfs495-test.rs', 'core-rs/src/bin/fuzz-replay.rs'),
  output: ['vfs495-test', 'fuzz-commands-replay', 'fuzz-records-replay',
           'fuzz-frames-replay', 'fuzz-assemble-replay'],
  command: [sh, '-c', cargo_build, 'vfs495-core-bins',
    meson.current_source_dir() / 'core-rs' / 'Cargo.toml',
    '@OUTDIR@' / 'core-rs-target', '--bins',
    '@OUTDIR@' / 'core-rs-target' / 'release' / 'vfs495-test', '@OUTPUT0@',
    '@OUTDIR@' / 'core-rs-target' / 'release' / 'fuzz-commands-replay', '@OUTPUT1@',
    '@OUTDIR@' / 'core-rs-target' / 'release' / 'fuzz-records-replay', '@OUTPUT2@',
    '@OUTDIR@' / 'core-rs-target' / 'release' / 'fuzz-frames-replay', '@OUTPUT3@',
    '@OUTDIR@' / 'core-rs-target' / 'release' / 'fuzz-assemble-replay', '@OUTPUT4@'])

# Tests without recorded data: the stitcher on simulated swipes, the
# stream decoder, the command parser, the session crypto, signed patches
# and the beta diagnostics (core-rs/tests/, 23 cases). Run anywhere,
# including CI. The count is checked so a case cannot silently vanish.
test('unit', find_program('bash'),
  args: ['-c', '''
    set -euo pipefail
    export CARGO_TARGET_DIR="$1/core-rs-target"
    export VFS495_VERSION="@0@"
    if [ -n "@1@" ]; then export RUSTFLAGS="${RUSTFLAGS:-} @1@"; fi
    "@2@" test --release --offline --manifest-path "@3@" --test unit 2>&1 |
      tee "$1/unit-test.log"
    grep -q "23 passed" "$1/unit-test.log"
    '''.format(meson.project_version(), rustflags, cargo.full_path(),
               meson.current_source_dir() / 'core-rs' / 'Cargo.toml'),
    'vfs495-unit', meson.current_build_dir()],
  timeout: 600)

# Regression tests. Their data (recordings, scans) is private and lives in
# the git-ignored captures/ folder; tests without data are skipped.
# Update expectations after an intended change with:
# build/driver/vfs495-test --update driver/tests/golden.txt captures
test('regression', sh,
  args: ['-c', 'exec "$@"', 'vfs495-test',
         meson.current_build_dir() / 'vfs495-test',
         meson.project_source_root() / 'tests' / 'golden.txt',
         meson.project_source_root() / '..' / 'captures'],
  depends: core_bins,
  timeout: 600)

# The whole driver inside libfprint, replayed from USB recordings made
# with tests/umockdev/record.sh (private: they hold a fingerprint scan);
# skipped without them. Not in sanitizer builds, whose module cannot load
# uninstrumented.
if get_option('b_sanitize') == 'none'
  test('umockdev', find_program('tests/umockdev/replay.sh'),
    args: [meson.current_build_dir(),
           meson.project_source_root() / '..' / 'captures' / 'umockdev'],
    depends: module,
    timeout: 120)
endif

# Fuzz targets for the code that parses untrusted bytes (fuzz/README).
# Each is a replayer of saved inputs, run by meson test against the
# private corpus in captures/fuzz/TARGET (skipped without it).
fuzz_corpus = meson.project_source_root() / '..' / 'captures' / 'fuzz'
foreach t : ['commands', 'records', 'frames', 'assemble']
  test('fuzz-corpus-' + t, sh,
    args: ['-c', 'exec "$@"', 'fuzz-' + t + '-replay',
           meson.current_build_dir() / ('fuzz-' + t + '-replay'),
           fuzz_corpus / t],
    depends: core_bins,
    timeout: 600)
endforeach
