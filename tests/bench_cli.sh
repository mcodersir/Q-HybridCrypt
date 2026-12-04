#!/bin/sh
# Keep the original entry point and environment options.
set -eu
exec python3 "$(dirname "$0")/bench_cli.py" "$@"
