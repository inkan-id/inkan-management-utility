#!/bin/sh
# Build the single self-contained reader HTML by inlining the vendored jsQR,
# the dependency-free UR decoder, and the app into template.html. Pure POSIX
# (cat/sed/awk) — no node, no bundler, no minification — so it runs inside the
# release Docker image and produces a byte-deterministic, readable file.
#
# Usage:  ur-reader/build.sh [output.html]
# Prints the output's SHA-256 on stdout (sha256sum format).

set -eu

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUT="${1:-${DIR}/inkan-ur-reader.html}"
TPL="${DIR}/template.html"
MARK='<!--SCRIPTS-->'

emit_scripts() {
    printf '<script>\n/* jsQR (https://github.com/cozmo/jsQR) — Apache-2.0, see jsQR.LICENSE.\n   Vendored unmodified; turns a camera image into a QR string. */\n'
    cat "${DIR}/vendor/jsQR.js"
    printf '\n</script>\n<script>\n/* BC-UR bytes decoder (dependency-free) */\n'
    # Strip the ES-module `export` so it runs as a classic inline script,
    # sharing global scope with the app script below.
    sed 's/^export //' "${DIR}/src/ur-bytes-decoder.js"
    printf '\n</script>\n<script>\n/* transit decryption (Web Crypto only) */\n'
    sed 's/^export //' "${DIR}/src/transit.js"
    printf '\n</script>\n<script>\n/* app */\n'
    cat "${DIR}/src/app.js"
    printf '\n</script>\n'
}

{
    # Everything up to (not including) the marker line.
    awk -v m="${MARK}" 'index($0,m){exit} {print}' "${TPL}"
    emit_scripts
    # Everything after the marker line.
    awk -v m="${MARK}" 'f{print} index($0,m){f=1}' "${TPL}"
} > "${OUT}"

sha256sum "${OUT}"
