#!/bin/sh
# Reproducibility check: build twice from a clean state, compare hashes.
# Fails if any artifact's SHA256 differs between the two runs.

set -eu

echo "==> Run 1"
make clean >/dev/null
./scripts/release.sh
cp dist/SHA256SUMS /tmp/inkan-determinism-run1.txt

echo "==> Run 2"
make clean >/dev/null
./scripts/release.sh
cp dist/SHA256SUMS /tmp/inkan-determinism-run2.txt

echo "==> Compare"
if diff /tmp/inkan-determinism-run1.txt /tmp/inkan-determinism-run2.txt; then
    echo "DETERMINISM OK: two clean builds produced identical hashes."
    exit 0
else
    echo "DETERMINISM FAILED: see diff above."
    exit 1
fi
