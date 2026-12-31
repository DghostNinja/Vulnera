#!/usr/bin/env sh
# Generic CI wrapper. Requires the vulnera binary on PATH.
# The caller must install Vulnera before running this script.
set -eu
DATA_DIR="${VULNERA_DATA_DIR:-${TMPDIR:-/tmp}/vulnera-data}"
mkdir -p "$DATA_DIR" vulnera-reports
status=0
vulnera scan . --data-dir "$DATA_DIR" --format sarif --out vulnera.sarif --fail-on "${FAIL_ON:-high}" || status=$?
if [ -f "$DATA_DIR/vulnera.db" ]; then
  vulnera report --data-dir "$DATA_DIR" --scan latest --kind tech --format pdf --out vulnera-reports/vulnera-technical.pdf || true
  vulnera report --data-dir "$DATA_DIR" --scan latest --kind exec --format pdf --out vulnera-reports/vulnera-executive.pdf || true
  vulnera report --data-dir "$DATA_DIR" --scan latest --kind tech --format html --out vulnera-reports/vulnera-technical.html || true
  vulnera report --data-dir "$DATA_DIR" --scan latest --kind exec --format html --out vulnera-reports/vulnera-executive.html || true
fi
exit "$status"
