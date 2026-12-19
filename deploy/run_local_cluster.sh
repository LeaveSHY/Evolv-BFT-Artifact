#!/usr/bin/env bash
# Use the same local demo on Unix, Windows and Git Bash.
set -euo pipefail
runner="$(cd "$(dirname "$0")" && pwd)/run_local_cluster.py"
if [[ -n "${EVOLVBFT_PYTHON_BIN:-}" ]]; then
    exec "$EVOLVBFT_PYTHON_BIN" "$runner" "$@"
fi
for python_bin in python3 python; do
    if "$python_bin" -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
        exec "$python_bin" "$runner" "$@"
    fi
done
echo "Python 3.10 or later is required." >&2
exit 127
