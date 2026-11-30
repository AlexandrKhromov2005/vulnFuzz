#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ $# -lt 1 ]]; then
    printf 'Usage: %s OUTPUT_DIR [--agent AGENT --busybox BUSYBOX]\n' "$0" >&2
    exit 2
fi
output=$(realpath -m -- "$1")
shift
agent=
busybox=
while (($#)); do
    case $1 in
        --agent)
            [[ $# -ge 2 && -z $agent ]] || { printf 'Invalid --agent arguments\n' >&2; exit 2; }
            agent=$(realpath -- "$2")
            shift 2
            ;;
        --busybox)
            [[ $# -ge 2 && -z $busybox ]] || { printf 'Invalid --busybox arguments\n' >&2; exit 2; }
            busybox=$(realpath -- "$2")
            shift 2
            ;;
        *)
            printf 'Unknown argument: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done
if { [[ -n $agent ]] && [[ -z $busybox ]]; } || { [[ -z $agent ]] && [[ -n $busybox ]]; }; then
    printf '--agent and --busybox must be specified together\n' >&2
    exit 2
fi
if [[ -e $output ]]; then
    printf 'Refusing to overwrite existing fixture directory: %s\n' "$output" >&2
    exit 1
fi
for tool in cc strip nm readelf objdump python3; do
    command -v "$tool" >/dev/null || { printf 'Required tool not found: %s\n' "$tool" >&2; exit 1; }
done

parent=$(dirname -- "$output")
mkdir -p -- "$parent"
staging=$(mktemp -d "$parent/.${output##*/}.tmp.XXXXXX")
trap 'rm -rf -- "$staging"' EXIT
umask 022
export LC_ALL=C
export TZ=UTC
export PYTHONHASHSEED=0
export SOURCE_DATE_EPOCH=0

cc=${CC:-cc}
strip=${STRIP:-strip}
nm=${NM:-nm}
fixtures=(branches trigger time_bomb env_file stateful benign_uncovered crash_hang mapping)
common_flags=(
    -O2 -g0 -fno-ident -fno-asynchronous-unwind-tables -fno-unwind-tables
    "-ffile-prefix-map=$root_dir=."
    -Wl,--build-id=none -Wl,-z,noexecstack
)

for variant in non-pie pie; do
    mkdir -p -- "$staging/bin/$variant" "$staging/unstripped/$variant" "$staging/oracles/symbols/$variant"
    if [[ $variant == pie ]]; then
        variant_flags=(-fPIE -pie)
    else
        variant_flags=(-fno-pie -no-pie)
    fi
    for fixture in "${fixtures[@]}"; do
        unstripped=$staging/unstripped/$variant/$fixture
        "$cc" "${common_flags[@]}" "${variant_flags[@]}" \
            "-frandom-seed=$variant-$fixture" \
            "$root_dir/tests/fixtures/$fixture.c" -o "$unstripped" -ldl
        "$nm" --defined-only --format=posix "$unstripped" \
            > "$staging/oracles/symbols/$variant/$fixture.txt"
        "$strip" --strip-all -o "$staging/bin/$variant/$fixture" "$unstripped"
        readelf -h "$staging/bin/$variant/$fixture" >/dev/null
        objdump -D "$staging/bin/$variant/$fixture" >/dev/null
    done
    "$cc" "${common_flags[@]}" -fPIC -shared -frandom-seed="$variant-mapping-plugin" \
        "$root_dir/tests/fixtures/mapping_plugin.c" \
        -o "$staging/unstripped/$variant/mapping_plugin.so"
    "$nm" --defined-only --format=posix "$staging/unstripped/$variant/mapping_plugin.so" \
        > "$staging/oracles/symbols/$variant/mapping_plugin.txt"
    "$strip" --strip-all -o "$staging/bin/$variant/mapping_plugin.so" \
        "$staging/unstripped/$variant/mapping_plugin.so"
done

mkdir -p -- "$staging/bin/sectionless" "$staging/oracles/symbols/sectionless"
for fixture in "${fixtures[@]}" mapping_plugin.so; do
    cp -- "$staging/bin/pie/$fixture" "$staging/bin/sectionless/$fixture"
    python3 - "$staging/bin/sectionless/$fixture" <<'PY'
import pathlib
import struct
import sys

path = pathlib.Path(sys.argv[1])
data = bytearray(path.read_bytes())
if data[:7] != b"\x7fELF\x02\x01\x01" or struct.unpack_from("<H", data, 18)[0] != 62:
    raise SystemExit(f"not an ELF64 little-endian x86-64 file: {path}")
struct.pack_into("<Q", data, 40, 0)
struct.pack_into("<HHH", data, 58, 0, 0, 0)
path.write_bytes(data)
PY
    symbol_name=${fixture%.so}
    cp -- "$staging/oracles/symbols/pie/$symbol_name.txt" \
        "$staging/oracles/symbols/sectionless/$symbol_name.txt"
done

if [[ -n $agent ]]; then
    mkdir -p -- "$staging/vm"
    "$root_dir/scripts/build-agent-initramfs.sh" "$agent" "$busybox" \
        "$staging/vm/fixtures.cpio" "$staging/bin/pie"
fi
rm -rf -- "$staging/unstripped"

python3 - "$root_dir" "$staging" "$cc" "$strip" "$nm" "$agent" "$busybox" "${fixtures[@]}" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
output = pathlib.Path(sys.argv[2])
cc, strip, nm, agent, busybox = sys.argv[3:8]
fixtures = sys.argv[8:]

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def version(tool):
    return subprocess.check_output([tool, "--version"], text=True).splitlines()[0]

files = []
for path in sorted(item for item in output.rglob("*") if item.is_file()):
    files.append({
        "path": path.relative_to(output).as_posix(),
        "size": path.stat().st_size,
        "sha256": digest(path),
    })
sources = {}
for name in fixtures:
    sources[f"{name}.c"] = digest(root / "tests" / "fixtures" / f"{name}.c")
for name in ["fixture_common.h", "mapping_plugin.c", "build-fixtures.sh", "build-agent-initramfs.sh"]:
    path = root / "scripts" / name if name.endswith(".sh") else root / "tests" / "fixtures" / name
    sources[name] = digest(path)
inputs = {}
if agent:
    inputs["agent"] = digest(pathlib.Path(agent))
    inputs["busybox"] = digest(pathlib.Path(busybox))
manifest = {
    "schema_version": 1,
    "source_date_epoch": 0,
    "fixtures": fixtures,
    "variants": ["non-pie", "pie", "sectionless"],
    "toolchain": {"cc": version(cc), "strip": version(strip), "nm": version(nm)},
    "sources_sha256": sources,
    "inputs_sha256": inputs,
    "files": files,
}
(output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
PY

mv -- "$staging" "$output"
trap - EXIT
printf 'Fixtures built at %s\n' "$output"
