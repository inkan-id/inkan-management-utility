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

# A literal close-script tag inside any inlined source would break out
# of its <script> element in the assembled HTML (and the page's
# script-src 'unsafe-inline' would execute whatever followed). None of
# the sources contain one; fail loudly if that ever changes — e.g. via
# a vendored dependency update. (The pattern is split so this guard
# does not trip on itself if build.sh is ever inlined somewhere.)
CLOSE_TAG='</scrip'"t"
for f in "${DIR}/vendor/jsQR.js" "${DIR}/src/ur-bytes-decoder.js" \
         "${DIR}/src/transit.js" "${DIR}/src/nip49.js" \
         "${DIR}/src/keyfile.js" "${DIR}/src/app.js"; do
    if grep -qiF "${CLOSE_TAG}" "$f"; then
        echo "build.sh: refusing to inline $f — contains a literal ${CLOSE_TAG} tag" >&2
        exit 1
    fi
done

# Pinned hash of the vendored jsQR (npm jsqr@1.4.0, dist/jsQR.js —
# verified byte-identical to the upstream npm artifact). This bundle is
# inlined into the published reader HTML, so it must not be silently
# swappable. Update only together with a deliberate, documented vendor
# upgrade; see packaging/PROVENANCE.md.
JSQR_SHA256="bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859"
ACTUAL_JSQR=$(sha256sum "${DIR}/vendor/jsQR.js" | cut -d' ' -f1)
if [ "${ACTUAL_JSQR}" != "${JSQR_SHA256}" ]; then
    echo "build.sh: vendor/jsQR.js hash mismatch (expected ${JSQR_SHA256}, got ${ACTUAL_JSQR})" >&2
    exit 1
fi

emit_scripts() {
    printf '<script>\n/* jsQR (https://github.com/cozmo/jsQR) — Apache-2.0, see jsQR.LICENSE.\n   Vendored unmodified; turns a camera image into a QR string. */\n'
    cat "${DIR}/vendor/jsQR.js"
    printf '\n</script>\n<script>\n/* BC-UR bytes decoder (dependency-free) */\n'
    # Strip the ES-module `export` so it runs as a classic inline script,
    # sharing global scope with the app script below.
    sed 's/^export //' "${DIR}/src/ur-bytes-decoder.js"
    printf '\n</script>\n<script>\n/* transit decryption (Web Crypto only) */\n'
    sed 's/^export //' "${DIR}/src/transit.js"
    printf '\n</script>\n<script>\n/* NIP-49 (ncryptsec) decryption — scrypt + XChaCha20-Poly1305 + bech32 */\n'
    # Strip module syntax (leading `export`, whole `import` lines) so the
    # scripts run classic and share the global scope.
    sed -e 's/^export //' -e '/^import /d' "${DIR}/src/nip49.js"
    printf '\n</script>\n<script>\n/* key-file regeneration — secp256k1 + keccak-256 */\n'
    sed -e 's/^export //' -e '/^import /d' "${DIR}/src/keyfile.js"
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
