#!/usr/bin/env bash
set -euo pipefail
root_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
if [[ $# -ne 3 ]]; then
    printf 'Usage: %s QEMU_USER TARGET_ELF OUTPUT_DIR [extra evaluate compare arguments are not accepted]\n' "$0" >&2
    exit 2
fi
qemu=$(realpath -- "$1")
target=$(realpath -- "$2")
output=$(realpath -m -- "$3")
cd -- "$root_dir"
cargo run --locked --example evaluate -- compare \
    --qemu "$qemu" --target "$target" --output "$output" --episodes 16 --seeds 0,1
