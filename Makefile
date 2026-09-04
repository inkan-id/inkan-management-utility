# Build / test entrypoints.

.PHONY: build test check-deps clean release release-macos release-docker test-docker shell-docker test-determinism

# Fixed timestamp pinned for reproducibility of release artifacts.
# Bumped intentionally on each release. Using an env-derived value
# (git commit time, current time, etc.) creates a chicken-and-egg
# loop: any commit that updates the published hashes also changes
# the build's input SOURCE_DATE_EPOCH and therefore the hashes
# themselves. A fixed constant breaks the loop.
RELEASE_SOURCE_DATE_EPOCH := 1779451200
export SOURCE_DATE_EPOCH = $(RELEASE_SOURCE_DATE_EPOCH)

# --- Day-to-day targets ------------------------------------------------

build:
	cargo build --locked

test: check-deps
	cargo build --locked
	# `--features parity-tests` enables environment-variable overrides
	# in `core/sponsored_identity_bundle.rs` so the parity test
	# (`tests/sponsor_bundle_json_parity.rs`) can pin known network /
	# contract / nonce values for deterministic golden-vector diff.
	# `scripts/release.sh` does NOT pass this flag — release builds
	# never read those env vars.
	cargo test --locked --features parity-tests

check-deps:
	./scripts/check-deps.sh Cargo.lock

clean:
	cargo clean
	rm -rf dist

# --- Release targets ---------------------------------------------------

# Direct release build on the current host. Requires:
#   - mingw-w64 for the Windows cross-compile (optional; skipped if absent)
#   - appimagetool on PATH for AppImage packaging
release:
	./scripts/release.sh

# Release build inside the pinned Docker image. Use this for the
# auditable "anyone can rebuild" path.
DOCKER_IMG ?= inkan-management-utility-build
release-docker:
	docker build -t $(DOCKER_IMG) .
	docker run --rm \
		-v $(CURDIR):/work \
		-e SOURCE_DATE_EPOCH=$(RELEASE_SOURCE_DATE_EPOCH) \
		$(DOCKER_IMG) \
		make release

# Run the test suite inside the Docker image, for parity with the
# release environment. Reuses target/ between runs, so it's incremental.
# (The old GTK/rfd rationale is gone — rfd was removed and is on the
# check-deps forbidden list.)
test-docker:
	docker build -t $(DOCKER_IMG) .
	docker run --rm \
		-v $(CURDIR):/work \
		$(DOCKER_IMG) \
		make test

# Drop into an interactive shell inside the Docker image with the
# repo mounted at /work. Useful for ad-hoc cargo invocations
# (cargo run --release, cargo check, cargo fmt, etc.) without
# installing build deps on the host.
shell-docker:
	docker build -t $(DOCKER_IMG) .
	docker run --rm -it \
		-v $(CURDIR):/work \
		$(DOCKER_IMG) \
		bash

# macOS native build (run on a Mac). Produces a tarred .app bundle.
# Build deps assumed available natively (Xcode CLI tools).
release-macos:
	@if [ "$$(uname)" != "Darwin" ]; then \
		echo "release-macos must be run on macOS"; exit 2; \
	fi
	./scripts/release-macos.sh

# Build twice from a clean state, expect identical SHA256SUMS.
test-determinism:
	./scripts/test-determinism.sh
