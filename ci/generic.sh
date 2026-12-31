#!/usr/bin/env sh
# Generic CI wrapper. Build Vulnera, scan the checkout as SARIF, then enforce a gate.
set -eu
go build -o vulnera ./cmd/vulnera
./vulnera scan . --format sarif --out vulnera.sarif || true
./vulnera scan . --fail-on "${FAIL_ON:-high}"
