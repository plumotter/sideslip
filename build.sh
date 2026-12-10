#!/usr/bin/env bash
# Build a sideslip artifact:  ./build.sh PAYLOAD [OUT.dll]
set -e
cd "$(dirname "$0")"
[ -f "${1:-}" ] || { echo "usage: $0 PAYLOAD [OUT.dll]"; exit 2; }
python3 build.py "$1" "${2:-${OUT:-build/libnettle-8.dll}}"
