#!/usr/bin/env bash
# CIS FortiGate 7.0.x audit. The checks live in cis_engine.py; this keeps the old command working.
# Usage: bash cis_check.sh <CONFIG_FILE> [RESULTS_FILE] [--out-dir DIR] [--redact-network]
set -eu
dir="$(cd "$(dirname "$0")" && pwd)"
py="$(command -v python3 || command -v python)" || { echo "Python 3.8+ is required" >&2; exit 1; }
exec "$py" "$dir/cis_engine.py" "$@"
