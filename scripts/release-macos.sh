#!/bin/sh
# macOS native release build. Run on a Mac with Xcode CLI tools
# installed. Produces dist/inkan-management-utility.app.tar.gz +
# dist/SHA256SUMS-macos.
#
# Reproducibility on Mac is constrained by Apple's build chain
# (codesign / SDK version baked into the binary). Two consecutive
# `make release-macos` runs on the same Mac with the same Xcode SDK
# should still produce byte-identical .app payloads.

set -eu

if [ "$(uname)" != "Darwin" ]; then
    echo "release-macos.sh must be run on macOS"
    exit 2
fi

SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH

DIST="$(pwd)/dist"
mkdir -p "$DIST"

# 1. Forbidden-deps check.
./scripts/check-deps.sh Cargo.lock

# 2. Native release build.
RUSTFLAGS="--remap-path-prefix=$(pwd)=." cargo build --locked --release

NATIVE_BIN="target/release/inkan-management-utility"
test -x "$NATIVE_BIN" || { echo "missing $NATIVE_BIN"; exit 1; }

# 3. Build the .app bundle scaffold.
APPNAME="inkan-management-utility"
APPDIR="$DIST/${APPNAME}.app"
rm -rf "$APPDIR"
mkdir -p "$APPDIR/Contents/MacOS"
mkdir -p "$APPDIR/Contents/Resources"

cp "$NATIVE_BIN" "$APPDIR/Contents/MacOS/${APPNAME}"
cp packaging/icon.png "$APPDIR/Contents/Resources/icon.png"

cat > "$APPDIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>${APPNAME}</string>
    <key>CFBundleIdentifier</key>
    <string>cc.inkan.${APPNAME}</string>
    <key>CFBundleName</key>
    <string>Inkan Management Utility</string>
    <key>CFBundleVersion</key>
    <string>0.1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>LSMinimumSystemVersion</key>
    <string>11.0</string>
</dict>
</plist>
EOF

# 4. Pin mtimes inside the bundle.
find "$APPDIR" -exec touch -h -t "$(date -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S)" {} +

# 5. Tar deterministically.
ARCHIVE="$DIST/${APPNAME}.app.tar.gz"
rm -f "$ARCHIVE"
( cd "$DIST" && tar \
    --sort=name \
    --owner=0 --group=0 --numeric-owner \
    --mtime="@$SOURCE_DATE_EPOCH" \
    -czf "${APPNAME}.app.tar.gz" "${APPNAME}.app" )

# 6. SHA256SUMS (separate file to keep Mac and Linux/Windows runs separable).
( cd "$DIST" && rm -f SHA256SUMS-macos && \
  shasum -a 256 "${APPNAME}.app.tar.gz" > SHA256SUMS-macos )

echo "==> macOS artifacts:"
ls -la "$ARCHIVE"
echo "==> SHA256SUMS-macos:"
cat "$DIST/SHA256SUMS-macos"
