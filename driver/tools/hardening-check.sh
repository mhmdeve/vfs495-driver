#!/bin/bash
# Run the regression tests, including the replay of the fuzz corpus
# (driver/fuzz/README), in a debugoptimized build.
#   driver/tools/hardening-check.sh
#
# The driver is Rust now, so the AddressSanitizer/UndefinedBehaviorSanitizer
# build of the C driver is gone: the parsers are memory-safe by
# construction, and what remains to check is that they refuse malformed
# input without panicking, which the corpus replay does. The FFI
# boundaries (GLib/GUsb/libfprint/libcrypto) are the part to review.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
B="$ROOT/build/sanitize"
[ -d "$B" ] || meson setup "$B" "$ROOT/driver" -Dbuildtype=debugoptimized >/dev/null
ninja -C "$B" >/dev/null
meson test -C "$B" --print-errorlogs
