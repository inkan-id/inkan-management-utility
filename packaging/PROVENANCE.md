# Provenance of vendored binary / bundled third-party artifacts

Reproducible builds prove that the published binaries match this
source tree — they do NOT prove that vendored opaque artifacts in the
tree are what they claim to be. This file records where each such
artifact came from and its pinned hash, and the build scripts enforce
the hashes (a mismatch fails the build):

- `scripts/release.sh` verifies `appimage-runtime-x86_64` before
  packaging the AppImage.
- `ur-reader/build.sh` verifies `ur-reader/vendor/jsQR.js` before
  inlining it into the published reader HTML.

Update a hash here and in the enforcing script ONLY together with a
deliberate, documented upgrade of the artifact itself.

## packaging/appimage-runtime-x86_64

The type-2 AppImage runtime — the prepended ELF that executes first
when a user runs the published `.AppImage`. Pinned in-tree (instead of
letting appimagetool download one at package time) so the release is
deterministic.

- Upstream: https://github.com/AppImage/type2-runtime
- Upstream commit (embedded in the binary itself; check with
  `strings packaging/appimage-runtime-x86_64 | grep type2-runtime/commit`):
  `3d17002ee2a519a288e28aeb7bc41af5f5adaf4e` (2026-03-07)
- SHA256: `ab494aae66d8004ae119f7d9d8918fdf707861b0193338c2f48b459636bd0a88`
- Size: 944632 bytes

Note on re-verification: this was downloaded from upstream's
`continuous` release, which is a moving target — GitHub no longer
serves this exact byte stream. Independent verification therefore
means rebuilding type2-runtime at the commit above (its CI build is
reproducible) or diffing the embedded commit string + behavior. Any
future runtime upgrade should prefer a TAGGED upstream release (e.g.
`20251108` or later) whose published asset digest can be cited here
directly.

## ur-reader/vendor/jsQR.js

QR-decoding library inlined into the published single-file reader
(`inkan-ur-reader.html`).

- Upstream: npm package `jsqr` version `1.4.0`, file `dist/jsQR.js`
  (https://github.com/cozmo/jsQR, Apache-2.0 — see
  `ur-reader/vendor/jsQR.LICENSE`)
- SHA256: `bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859`
- Verified byte-identical to the upstream npm artifact on 2026-09-04
  (`npm pack jsqr@1.4.0`, compare `package/dist/jsQR.js`).
