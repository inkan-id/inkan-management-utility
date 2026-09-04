#!/bin/sh
# Reproducible release build: produces dist/ with the Linux AppImage,
# Windows .exe, and SHA256SUMS. Intended to be run inside the Docker
# image defined by the repo's Dockerfile (where MinGW + appimagetool
# are available); will also work on a host that has those tools
# installed locally.
#
# Reproducibility flags:
#   - cargo build --locked       (Cargo.lock pinned)
#   - --remap-path-prefix         (no absolute paths in the binary)
#   - --build-id=none             (no GNU build-id)
#   - SOURCE_DATE_EPOCH           (deterministic embedded timestamps)
#   - tar --sort=name --owner=0 …  (reproducible archive metadata)

set -eu

# ---------- 1. environment ---------------------------------------------------

SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH

# Strip absolute paths from binary; suppress GNU build-id (so two
# builds from the same source produce byte-identical binaries).
COMMON_RUSTFLAGS="--remap-path-prefix=$(pwd)=. -C link-arg=-Wl,--build-id=none"
LINUX_RUSTFLAGS="$COMMON_RUSTFLAGS"
# MinGW's lld doesn't honour --build-id=none in the same form; the
# default Windows toolchain doesn't write a build-id field.
WINDOWS_RUSTFLAGS="--remap-path-prefix=$(pwd)=."

DIST="$(pwd)/dist"
mkdir -p "$DIST"

# ---------- 2. dep policy (no networking crates, ever) ----------------------

./scripts/check-deps.sh Cargo.lock

# ---------- 3. Linux build ---------------------------------------------------

echo "==> Linux release build"
RUSTFLAGS="$LINUX_RUSTFLAGS" cargo build --locked --release

LINUX_BIN="target/release/inkan-management-utility"
test -x "$LINUX_BIN" || { echo "missing $LINUX_BIN"; exit 1; }

# ---------- 4. Windows cross-compile ----------------------------------------

if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
    echo "==> Windows cross-compile (x86_64-pc-windows-gnu)"
    RUSTFLAGS="$WINDOWS_RUSTFLAGS" \
        cargo build --locked --release --target x86_64-pc-windows-gnu
    WIN_BIN="target/x86_64-pc-windows-gnu/release/inkan-management-utility.exe"
    test -x "$WIN_BIN" || { echo "missing $WIN_BIN"; exit 1; }
else
    echo "==> SKIPPING Windows cross-compile (mingw-w64 not installed)"
    WIN_BIN=""
fi

# ---------- 5. Linux AppImage packaging --------------------------------------

echo "==> Building AppImage"
APPDIR="$DIST/AppDir"
rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin"
cp "$LINUX_BIN" "$APPDIR/usr/bin/inkan-management-utility"
cp packaging/AppRun "$APPDIR/AppRun"
chmod +x "$APPDIR/AppRun"
cp packaging/inkan-management-utility.desktop "$APPDIR/inkan-management-utility.desktop"
cp packaging/icon.png "$APPDIR/inkan-management-utility.png"
# AppImageKit also reads .DirIcon as a fallback.
cp packaging/icon.png "$APPDIR/.DirIcon"

# Pin mtimes inside AppDir for reproducibility.
find "$APPDIR" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

APPIMAGE="$DIST/inkan-management-utility-x86_64.AppImage"
rm -f "$APPIMAGE"
APPIMAGE_RUNTIME="packaging/appimage-runtime-x86_64"
# Pinned hash of the vendored runtime. This blob is a prepended ELF
# that executes FIRST when any user double-clicks the published
# AppImage, so it must not be silently swappable: reproducible-build
# checks alone would happily reproduce a tampered runtime. See
# packaging/PROVENANCE.md. Update the hash only together with a
# deliberate, documented runtime upgrade.
APPIMAGE_RUNTIME_SHA256="ab494aae66d8004ae119f7d9d8918fdf707861b0193338c2f48b459636bd0a88"
if [ ! -f "$APPIMAGE_RUNTIME" ]; then
    echo "missing pinned AppImage runtime: $APPIMAGE_RUNTIME" >&2
    exit 1
fi
ACTUAL_RUNTIME_SHA256=$(sha256sum "$APPIMAGE_RUNTIME" | cut -d' ' -f1)
if [ "$ACTUAL_RUNTIME_SHA256" != "$APPIMAGE_RUNTIME_SHA256" ]; then
    echo "AppImage runtime hash mismatch:" >&2
    echo "  expected $APPIMAGE_RUNTIME_SHA256" >&2
    echo "  actual   $ACTUAL_RUNTIME_SHA256" >&2
    echo "Refusing to build — see packaging/PROVENANCE.md." >&2
    exit 1
fi
# appimagetool 1.9.0 sets mksquashfs's `-mkfs-time` itself for
# determinism; if SOURCE_DATE_EPOCH is also set in the env,
# mksquashfs refuses to start with both timestamp sources. Run
# appimagetool in a subshell with SOURCE_DATE_EPOCH explicitly
# unset; appimagetool propagates its own deterministic timestamp
# into mksquashfs via -mkfs-time.
( unset SOURCE_DATE_EPOCH; ARCH=x86_64 appimagetool --no-appstream --runtime-file "$APPIMAGE_RUNTIME" "$APPDIR" "$APPIMAGE" )

# ---------- 6. Stage Windows .exe -------------------------------------------

if [ -n "$WIN_BIN" ]; then
    cp "$WIN_BIN" "$DIST/inkan-management-utility.exe"
    touch -h -d "@$SOURCE_DATE_EPOCH" "$DIST/inkan-management-utility.exe"
fi

# ---------- 6b. Build the standalone UR reader (single HTML) -----------------
# Pure-shell concatenation (no node) so it runs in this same image and is
# byte-deterministic from source. Ships alongside the utility for download.
# Invoked via `sh` (not `./`) so it works regardless of the exec bit, which
# can be lost through tarball extraction / bind mounts.

echo "==> Building inkan-ur-reader.html"
sh ur-reader/build.sh "$DIST/inkan-ur-reader.html" >/dev/null
touch -h -d "@$SOURCE_DATE_EPOCH" "$DIST/inkan-ur-reader.html"

# ---------- 7. SHA256SUMS ----------------------------------------------------

cd "$DIST"
rm -f SHA256SUMS
for f in *.AppImage *.exe *.html; do
    [ -e "$f" ] || continue
    sha256sum "$f" >> SHA256SUMS
done
echo "==> Artifacts:"
ls -la *.AppImage *.exe *.html 2>/dev/null || true
echo "==> SHA256SUMS:"
cat SHA256SUMS
