#!/usr/bin/env bash
set -euo pipefail
root_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
if [[ $# -ne 2 ]]; then
    printf 'Usage: %s KERNEL SYSTEM_RUN_DIR\n' "$0" >&2
    exit 2
fi
kernel=$(realpath -- "$1")
run=$(realpath -- "$2")
inputs="${run}.inputs"
cd -- "$root_dir"
target_dir=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
cargo run --locked --example evaluate_system -- finding \
    --run "$run" \
    --cli "$target_dir/debug/vulnFuzz" \
    --qemu build/qemu/qemu-system-x86_64 \
    --qemu-img build/qemu/qemu-img \
    --kernel "$kernel" \
    --initramfs "$inputs/fixtures/vm/fixtures.cpio" \
    --agent "$target_dir/debug/vuln-fuzz-agent" \
    --target "$inputs/fixtures/bin/pie/trigger" \
    --coverage-plugin "$inputs/coverage.so"
rm -f -- "$run/results.sha256"
python3 experiments/compare/hash_tree.py "$run"
