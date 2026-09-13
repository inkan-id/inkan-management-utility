# Inkan Management Utility

Version: v0.1.6

Offline desktop utility for creating, modifying, and managing Inkan
identities.

## What's new in v0.1.6

The Build Delegation, Build Revocation, and Build Re-delegation flows
can now set custom avowal and disavowal periods (start and end
timestamps) on the declarations they produce, instead of always using
the default open-ended periods.

## Build

Inside the repository root:

```bash
make release-docker
```

This produces:

```
dist/inkan-management-utility-x86_64.AppImage
dist/inkan-ur-reader.html
dist/SHA256SUMS
```

Requirements: Docker, GNU Make.

## Run

```bash
chmod +x inkan-management-utility-x86_64.AppImage
./inkan-management-utility-x86_64.AppImage
```

## UR reader (inkan-ur-reader.html)

A standalone, offline companion to the utility's QR features. It reads
an animated BC-UR QR code shown by the utility back into a local file,
and it can scan the utility's encrypted signing-key QR, decrypt it with
your password, and regenerate the key file — entirely on your own
device: no network, no install. It is one self-contained HTML file; its
hash is listed in `SHA256SUMS`.

The camera needs a secure context, so serve the verified file locally and open
it over `http://localhost`:

```bash
python3 -m http.server 8000     # in the folder containing the file
# open http://localhost:8000/inkan-ur-reader.html
```

## License

Unlicensed. All rights reserved.
