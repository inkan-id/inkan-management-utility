# Reproducible build environment for Linux AppImage + Windows .exe.
# macOS .app is built natively on a Mac.
#
# This image installs:
#   - the pinned Rust toolchain (via rust-toolchain.toml in the repo).
#   - the Linux build deps eframe needs (X11/Wayland headers,
#     fontconfig, GTK).
#   - the MinGW cross-toolchain for x86_64-pc-windows-gnu builds.
#   - appimagetool (extracted; FUSE-free) for AppImage packaging.

# Pin by content-addressed SHA256 digest. The tag `rust:1.90.0-bookworm`
# is mutable in principle; the digest below is the immutable manifest
# hash. Re-pin intentionally on each release.
FROM rust:1.90.0-bookworm@sha256:3914072ca0c3b8aad871db9169a651ccfce30cf58303e5d6f2db16d1d8a7e58f

# System libraries needed by eframe at link time on Linux, plus
# MinGW for the Windows cross-compile, plus FUSE-free appimagetool
# prerequisites. Pinning the apt sources to a snapshot.debian.org
# URL turns Bookworm's already-frozen package set into a fully
# reproducible install across image rebuilds — even if Debian
# publishes minor security updates between rebuilds, we get the
# same package versions every time.
RUN echo 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20251015T000000Z bookworm main' > /etc/apt/sources.list \
    && echo 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/20251015T000000Z bookworm-security main' >> /etc/apt/sources.list \
    && echo 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20251015T000000Z bookworm-updates main' >> /etc/apt/sources.list \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends \
        pkg-config \
        libwayland-dev \
        libxkbcommon-dev \
        libfontconfig1-dev \
        libssl-dev \
        ca-certificates \
        git \
        wget \
        file \
        zsync \
        desktop-file-utils \
        gcc-mingw-w64-x86-64 \
        g++-mingw-w64-x86-64 \
        binutils-mingw-w64-x86-64 \
    && rm -rf /var/lib/apt/lists/*

# Add the Windows GNU target (matches rust-toolchain.toml).
RUN rustup target add x86_64-pc-windows-gnu

# appimagetool — extracted (no FUSE needed at extraction time, none
# needed when running it on a pre-built AppDir). Pinned to release
# 1.9.0 (October 2024) by SHA256 of the downloaded AppImage. A
# re-tag of the upstream release or upstream-account compromise
# would change this hash and the build would fail closed.
ARG APPIMAGETOOL_SHA256=46fdd785094c7f6e545b61afcfb0f3d98d8eab243f644b4b17698c01d06083d1
RUN wget -L -O /tmp/appimagetool.AppImage \
        https://github.com/AppImage/appimagetool/releases/download/1.9.0/appimagetool-x86_64.AppImage \
    && echo "${APPIMAGETOOL_SHA256}  /tmp/appimagetool.AppImage" | sha256sum --check \
    && chmod +x /tmp/appimagetool.AppImage \
    && cd /tmp && ./appimagetool.AppImage --appimage-extract \
    && mv squashfs-root /opt/appimagetool \
    && rm /tmp/appimagetool.AppImage \
    && printf '#!/bin/sh\nexec /opt/appimagetool/AppRun "$@"\n' \
        > /usr/local/bin/appimagetool \
    && chmod +x /usr/local/bin/appimagetool

# Tell mingw-w64 + cargo where to find the Windows GCC linker.
ENV CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc

WORKDIR /work
