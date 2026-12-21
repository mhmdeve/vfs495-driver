#!/bin/bash
# Build the vfs495-driver package from this tree and install it (first install or update).
#
#   sudo driver/tools/install-driver.sh
#
# The package replaces vfs495-fprint if present, turns on Ubuntu's fingerprint login on first
# install, has fprintd log match results (vfs495-scores) and restarts fprintd. Enrolled prints
# are kept. See driver/packaging/build-deb.sh.
set -euo pipefail

TOTAL=4; STEP=0
progress() {
	STEP=$((STEP + 1))
	local pct=$((STEP * 100 / TOTAL)) filled=$((STEP * 30 / TOTAL)) bar="" i
	for i in $(seq 1 30); do [ "$i" -le "$filled" ] && bar="$bar#" || bar="$bar-"; done
	printf '\r[%s] %3d%% %s\n' "$bar" "$pct" "$1"
}

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] || { echo "run with sudo from your own account (the build runs as you)" >&2; exit 1; }

progress "Building driver package (meson + Rust GUI)…"
# via bash explicitly: build-deb.sh may lose its executable bit in some push routes
if ! deb="$(sudo -u "$SUDO_USER" bash "$ROOT/driver/packaging/build-deb.sh" | sed -n 's/^built //p')" || [ ! -f "$deb" ]; then
	echo "========================================" >&2
	echo "  FAILED: package build failed" >&2
	echo "========================================" >&2
	exit 1
fi
progress "Package built: $(basename "$deb")"
# a copy apt's unprivileged _apt user can read (captures/ is private)
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
chmod 0755 "$tmp"
install -m 0644 "$deb" "$tmp/"
progress "Installing package…"
apt-get install -y --reinstall "$tmp/$(basename "$deb")"
progress "Installed $(basename "$deb")"
echo "========================================"
echo "  SUCCESS: vfs495-driver installed"
echo "  Run: vfs495-setup"
echo "========================================"
