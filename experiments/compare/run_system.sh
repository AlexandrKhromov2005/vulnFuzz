#!/usr/bin/env bash
set -euo pipefail
root_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
if [[ $# -ne 2 && $# -ne 3 ]]; then
    printf 'Usage: %s KERNEL OUTPUT_DIR [REUSE_RUN_DIR]\n' "$0" >&2
    exit 2
fi
kernel=$(realpath -- "$1")
output=$(realpath -m -- "$2")
if [[ -e "$output" ]]; then
    printf 'Refusing to overwrite %s\n' "$output" >&2
    exit 2
fi
cd -- "$root_dir"
cargo build --locked --bin vuln-fuzz-agent
target_dir=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
agent="$target_dir/debug/vuln-fuzz-agent"
extra=()
if [[ $# -eq 3 ]]; then
    reuse=$(realpath -- "$3")
    inputs="${reuse}.inputs"
    extra=(--baseline-scenario "$reuse/mutation-seed-0/scenarios/episode-0000000000000001.json" --snapshot "$reuse/initial-snapshot.qcow2")
    python3 -c 'import hashlib,json,pathlib,sys
agent, initramfs, identity = map(pathlib.Path, sys.argv[1:])
expected = json.loads(identity.read_text())
for key, path in (("agent_sha256", agent), ("initramfs_sha256", initramfs)):
    actual = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected[key]:
        raise SystemExit(f"reused input {key} differs: {actual} != {expected[key]}")' \
        "$agent" "$inputs/fixtures/vm/fixtures.cpio" "$reuse/inputs.json"
else
    inputs="${output}.inputs"
    if [[ -e "$inputs" ]]; then
        printf 'Refusing to overwrite %s\n' "$inputs" >&2
        exit 2
    fi
    mkdir -p -- "$inputs"
    scripts/build-fixtures.sh "$inputs/fixtures" \
        --agent "$agent" --busybox /usr/bin/busybox
    scripts/build-coverage-plugin.sh "$inputs/coverage.so"
    scripts/build-trace-plugin.sh "$inputs/trace.so"
fi
cargo run --locked --example evaluate_system -- compare \
    --qemu build/qemu/qemu-system-x86_64 \
    --qemu-img build/qemu/qemu-img \
    --kernel "$kernel" \
    --initramfs "$inputs/fixtures/vm/fixtures.cpio" \
    --agent "$agent" \
    --target "$inputs/fixtures/bin/pie/trigger" \
    --guest-target /fixtures/trigger \
    --coverage-plugin "$inputs/coverage.so" \
    --trace-plugin "$inputs/trace.so" \
    --output "$output" --episodes 4 --seeds 0,1 "${extra[@]}"
python3 experiments/compare/hash_tree.py "$output"
