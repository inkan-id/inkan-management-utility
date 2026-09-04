#!/bin/sh
# Reproducibility check: build twice from a clean state, compare hashes.
# Fails if any artifact's SHA256 differs between the two runs.

set -eu

RUN1=$(mktemp)
RUN2=$(mktemp)
trap 'rm -f "$RUN1" "$RUN2"' EXIT

echo "==> Run 1"
make clean >/dev/null
./scripts/release.sh
cp dist/SHA256SUMS "$RUN1"

echo "==> Run 2"
make clean >/dev/null
./scripts/release.sh
cp dist/SHA256SUMS "$RUN2"

echo "==> Compare"
if diff "$RUN1" "$RUN2"; then
    echo "DETERMINISM OK: two clean builds produced identical hashes."
    exit 0
else
    echo "DETERMINISM FAILED: see diff above."
    exit 1
fi
