#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
usage() {
    printf 'Usage: %s --kernel PATH [--qemu PATH] [--qemu-img PATH] [--busybox PATH]\n' "$0"
}

kernel=${VF_TEST_KERNEL:-}
qemu=${VF_TEST_QEMU:-$root_dir/build/qemu/qemu-system-x86_64}
qemu_img=${VF_TEST_QEMU_IMG:-$root_dir/build/qemu/qemu-img}
busybox=${VF_TEST_BUSYBOX:-/usr/bin/busybox}

while (($#)); do
    case $1 in
        --kernel|--qemu|--qemu-img|--busybox)
            if [[ $# -lt 2 ]]; then
                printf 'Missing value for %s\n' "$1" >&2
                usage >&2
                exit 2
            fi
            case $1 in
                --kernel) kernel=$2 ;;
                --qemu) qemu=$2 ;;
                --qemu-img) qemu_img=$2 ;;
                --busybox) busybox=$2 ;;
            esac
            shift 2
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            printf 'Unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -z $kernel ]]; then
    printf 'A readable Linux kernel is required; pass --kernel PATH or set VF_TEST_KERNEL\n' >&2
    usage >&2
    exit 2
fi
if [[ ! -f $kernel || ! -r $kernel ]]; then
    printf 'Kernel must be a regular file readable by the current user: %s\n' "$kernel" >&2
    exit 1
fi
for executable in "$qemu" "$qemu_img" "$busybox"; do
    if [[ ! -f $executable || ! -x $executable ]]; then
        printf 'Required executable is not available: %s\n' "$executable" >&2
        exit 1
    fi
done
command -v cargo >/dev/null || { printf 'Cargo is required\n' >&2; exit 1; }

kernel=$(realpath -- "$kernel")
qemu=$(realpath -- "$qemu")
qemu_img=$(realpath -- "$qemu_img")
busybox=$(realpath -- "$busybox")

cd -- "$root_dir"
cargo build --locked --bin vuln-fuzz-agent
VF_TEST_KERNEL=$kernel \
VF_TEST_QEMU=$qemu \
VF_TEST_QEMU_IMG=$qemu_img \
VF_TEST_BUSYBOX=$busybox \
    cargo test --locked --test agent_qemu \
    qemu_control_fixtures_match_the_independent_behavioral_oracle \
    -- --ignored --exact --nocapture --test-threads=1
