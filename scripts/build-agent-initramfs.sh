#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 && $# -ne 4 ]]; then
    printf 'Usage: %s AGENT BUSYBOX OUTPUT.cpio [FIXTURE_DIR]\n' "$0" >&2
    exit 2
fi

agent=$(realpath -- "$1")
busybox=$(realpath -- "$2")
output=$(realpath -m -- "$3")
fixture_dir=
if [[ $# -eq 4 ]]; then
    fixture_dir=$(realpath -- "$4")
    if [[ ! -d $fixture_dir ]]; then
        printf 'Fixture directory does not exist: %s\n' "$fixture_dir" >&2
        exit 1
    fi
fi
if [[ -e $output ]]; then
    printf 'Refusing to overwrite existing initramfs: %s\n' "$output" >&2
    exit 1
fi
if [[ ! -x $agent || ! -x $busybox ]]; then
    printf 'Agent and BusyBox must be executable files\n' >&2
    exit 1
fi

pid_max_setup=
if [[ -n ${VF_TEST_PID_MAX:-} ]]; then
    if [[ ! $VF_TEST_PID_MAX =~ ^[0-9]+$ ]] || ((10#$VF_TEST_PID_MAX < 301)); then
        printf 'VF_TEST_PID_MAX must be an integer of at least 301\n' >&2
        exit 1
    fi
    printf -v pid_max_setup '/busybox echo %s > /proc/sys/kernel/pid_max' "$VF_TEST_PID_MAX"
fi

staging=$(mktemp -d)
chmod 0755 "$staging"
trap 'rm -rf -- "$staging"' EXIT
install -D -m 0755 -- "$agent" "$staging/agent"
install -D -m 0755 -- "$busybox" "$staging/busybox"
mkdir -p -- "$staging/proc" "$staging/sys" "$staging/dev" "$staging/tmp/vf-work/cwd"
if [[ -n $fixture_dir ]]; then
    mkdir -p -- "$staging/fixtures"
    for fixture in "$fixture_dir"/*; do
        if [[ ! -f $fixture || ! -x $fixture ]]; then
            printf 'Fixture must be a regular executable file: %s\n' "$fixture" >&2
            exit 1
        fi
        install -m 0755 -- "$fixture" "$staging/fixtures/${fixture##*/}"
    done
fi

while IFS= read -r library; do
    [[ -z $library ]] && continue
    install -D -m 0755 -- "$library" "$staging/${library#/}"
done < <(ldd -- "$agent" | awk '/=> \// { print $3 } /^[[:space:]]*\// { print $1 }')

cat > "$staging/init" <<EOF
#!/busybox sh
set -eu
/busybox mount -t proc proc /proc
$pid_max_setup
/busybox mount -t sysfs sysfs /sys
/busybox mount -t devtmpfs devtmpfs /dev
/busybox mount -t tmpfs -o mode=1777 tmpfs /tmp/vf-work
/busybox mkdir -p /tmp/vf-work/cwd
/busybox chmod 0600 /dev/hvc0
exec 3<> /dev/hvc0
/busybox stty raw -echo <&3
exec 0<&3 1>&3 3>&-
/busybox echo vf-agent-ready > /dev/console
exec /agent --workspace /tmp/vf-work --stdio 2> /dev/console
EOF
chmod 0755 "$staging/init"

(
    cd -- "$staging"
    export LC_ALL=C
    find . -print | sort | cpio --quiet -o -H newc --owner 0:0 > "$output"
)
printf 'Agent initramfs built at %s\n' "$output"
