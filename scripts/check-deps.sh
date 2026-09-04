#!/bin/sh
# Fails the build if any forbidden crate appears in Cargo.lock OR if
# any source file calls a forbidden API. The check is split into two
# layers because `webbrowser`, `arboard`, and `smithay-clipboard` are
# pulled transitively by `eframe` (we can't drop eframe), so we accept
# their PRESENCE in the dep tree but enforce that the SOURCE doesn't
# actually call them.
#
# Networking crates: this binary is offline-only. Any of these in the
# dep tree is a violation of the offline-by-design property.
#
# rfd: replaced by the in-app file picker (file_picker_view.rs) and
# explicitly removed from `[dependencies]`. Forbid it returning.
#
# clap: this is a GUI app launched by double-click; CLI parsing is
# irrelevant and bringing it in suggests something is off.

set -eu

LOCK="${1:-Cargo.lock}"
if [ ! -f "$LOCK" ]; then
    echo "check-deps: $LOCK not found" >&2
    exit 2
fi

# Layer 1 — Cargo.lock-level forbidden crates (must be ABSENT entirely).
# `mio` and `socket2` are the load-bearing tripwire: essentially every
# Rust userspace socket stack bottoms out in one of them, so a renamed
# fork or an obscure HTTP client still trips this even if its own name
# is not listed. (`polling`, used by the Wayland event loop via
# calloop, is NOT a socket stack and is deliberately not listed.)
FORBIDDEN="reqwest hyper h2 h3 rustls native-tls tokio-tungstenite tungstenite tonic trust-dns-resolver trust-dns-proto hickory-resolver hickory-proto axum warp actix-web rocket surf isahc ureq attohttpc minreq curl curl-sys quinn mio socket2 ethers-providers clap rfd"

FOUND=""
for crate in $FORBIDDEN; do
    if grep -q "^name = \"$crate\"\$" "$LOCK"; then
        FOUND="$FOUND $crate"
    fi
done

if [ -n "$FOUND" ]; then
    echo "ERROR: forbidden dependencies present in $LOCK:$FOUND" >&2
    echo "       This binary is offline-only." >&2
    exit 1
fi

# Layer 2 — source-grep gate. eframe transitively pulls `webbrowser`,
# `arboard`, and `smithay-clipboard`. We accept those crates being in
# the dep tree (they're inert unless called) but FAIL if any source
# file actually invokes a clipboard / browser-opening / network /
# shell-out API. The Cargo.lock guard alone wouldn't catch a future
# contributor doing `webbrowser::open(...)` because the crate is
# already linked.
SRC_DIR="$(dirname "$0")/../src"
if [ -d "$SRC_DIR" ]; then
    BAD_FOUND=""
    # Each pattern is a real call expression that would link/run if it
    # appeared in source. The `grep -E` patterns avoid hitting doc
    # comments by skipping lines that begin with `//`.
    for pat in \
        'webbrowser::open' \
        'arboard::Clipboard' \
        'smithay_clipboard::Clipboard' \
        '\.copied_text[[:space:]]*=' \
        'ui\.hyperlink' \
        'std::net::TcpStream' \
        'std::net::TcpListener' \
        'std::net::UdpSocket' \
        'std::os::unix::net::UnixStream' \
        'std::process::Command' \
        'tokio::process::' \
        'libc::execve' \
        'libc::system'
    do
        # Match the pattern, then drop hits that look like doc comments
        # (`//…` or `*…` inside block comments).
        GREP_TMP=$(mktemp)
        if grep -rEn -- "$pat" "$SRC_DIR" 2>/dev/null \
                | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(//|\*)' \
                > "$GREP_TMP" 2>/dev/null
        then
            if [ -s "$GREP_TMP" ]; then
                BAD_FOUND="$BAD_FOUND

$pat:
$(cat "$GREP_TMP")"
            fi
        fi
        rm -f "$GREP_TMP"
    done

    if [ -n "$BAD_FOUND" ]; then
        echo "ERROR: forbidden API calls found in $SRC_DIR:$BAD_FOUND" >&2
        echo "" >&2
        echo "       Networking, shell-out, clipboard, and browser-" >&2
        echo "       opening APIs are forbidden in the offline build." >&2
        exit 1
    fi
fi

echo "check-deps: OK (no forbidden crates in $LOCK; no forbidden API calls in src/)"
