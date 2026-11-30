#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'Usage: %s OUTPUT.so\n' "$0" >&2
    exit 2
fi
root_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
output=$(realpath -m -- "$1")
if [[ -e $output ]]; then
    printf 'Refusing to overwrite existing plugin: %s\n' "$output" >&2
    exit 1
fi
if [[ ! -f $root_dir/third_party/qemu/include/qemu/qemu-plugin.h ]]; then
    printf 'Pinned QEMU source is missing\n' >&2
    exit 1
fi
mkdir -p -- "$(dirname -- "$output")"
read -r -a glib_cflags <<< "$(pkg-config --cflags glib-2.0)"
export LC_ALL=C
export TZ=UTC
export SOURCE_DATE_EPOCH=0
cc -shared -fPIC -O2 -Wall -Wextra -Werror \
    -ffile-prefix-map="$root_dir"=. \
    -I"$root_dir/third_party/qemu/include/qemu" \
    "${glib_cflags[@]}" \
    "$root_dir/qemu/plugins/coverage.c" \
    -o "$output"
sha256sum "$output"
