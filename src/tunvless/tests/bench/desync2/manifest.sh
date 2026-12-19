#!/bin/sh
# desync2 PR-7 provenance/manifest generator.
#
#   manifest.sh <outdir> [binary paths...]
#
# Writes <outdir>/manifest.txt (creating outdir if needed) with UTC time, host/kernel/arch,
# git HEAD if available, /proc cpu/memory details, hashes of the harness scripts, the
# external PR-0 desync_resources.sh (if PR0_DESYNC_RESOURCES is set), optional config files
# and the supplied binaries (resolved directly or via PATH).  Missing binaries/scripts/config
# paths are recorded explicitly, never invented; this script does not fail for them.
#
# Environment:
#   PR0_DESYNC_RESOURCES  optional path to the external PR-0 benchmark script; hashed only,
#                         never copied or modified.  PR0_DESYNC_RESOURCES_SHA256=unset when
#                         unset, =missing when unreadable, else sha256:<hex> (or cksum
#                         fallback when no SHA-256 tool exists).
#   CONFIG_PATHS          optional whitespace-separated config file paths to hash (paths
#                         containing whitespace are not supported in this list).
#   SAMPLER_SELECTOR      effective sampler selector (else PROCESS_SELECTORS, else default
#                         "tunvless:--desync,fircd:"); SAMPLER_SELECTOR_SOURCE records origin.
#   PROCESS_SELECTORS     alias considered only when SAMPLER_SELECTOR is unset.
#   SAMPLE_INTERVAL       recorded sampler interval (default 1).
#   DEVICE_LABEL          optional operator label.  When set it is recorded and
#                         target_device_acceptance=not_inferred; when unset,
#                         target_device_acceptance=false.  Acceptance is never inferred.
#   PROC_ROOT             optional /proc override for tests (default /proc); cpuinfo/meminfo
#                         are read from here and missing files are recorded as unavailable.
#
# manifest.txt is key=value lines; keys cpuinfo=, script=, binary= and config= may repeat.
# Hash format: "sha256:<hex>" (GNU/BusyBox sha256sum or macOS shasum) or "cksum:<crc>_<bytes>"
# (POSIX cksum fallback), or "unavailable"/"missing".
# POSIX sh + BusyBox awk only; no root required.
set -u

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <outdir> [binary paths...]" >&2
    exit 2
fi

outdir=$1
shift

case "$0" in
    */*) _sd=${0%/*} ;;
    *) _sd=. ;;
esac
script_dir=$( (unset CDPATH; cd "$_sd" 2>/dev/null && pwd) ) || {
    echo "$0: cannot resolve script directory" >&2
    exit 2
}

if ! mkdir -p "$outdir" 2>/dev/null; then
    echo "$0: cannot create outdir=$outdir" >&2
    exit 2
fi
if [ ! -d "$outdir" ]; then
    echo "$0: outdir is not a directory: $outdir" >&2
    exit 2
fi
manifest_path=$outdir/manifest.txt
if ! : > "$manifest_path" 2>/dev/null; then
    echo "$0: cannot write $manifest_path" >&2
    exit 1
fi

emit() {
    printf '%s\n' "$1" >> "$manifest_path"
}

# Pick one hash tool once so every line in this manifest uses the same format.
hash_tool='none'
if command -v sha256sum >/dev/null 2>&1; then
    hash_tool='sha256sum'
elif command -v busybox >/dev/null 2>&1 && busybox sha256sum /dev/null >/dev/null 2>&1; then
    hash_tool='busybox-sha256sum'
elif command -v shasum >/dev/null 2>&1; then
    hash_tool='shasum'
elif command -v cksum >/dev/null 2>&1; then
    hash_tool='cksum'
fi

# Prints sha256:<hex> | cksum:<crc>_<bytes> | unavailable.  Never fails.
file_hash() {
    _fh_path=$1
    _fh_out=
    case "$hash_tool" in
        sha256sum) _fh_out=$(sha256sum "$_fh_path" 2>/dev/null) || _fh_out= ;;
        busybox-sha256sum) _fh_out=$(busybox sha256sum "$_fh_path" 2>/dev/null) || _fh_out= ;;
        shasum) _fh_out=$(shasum -a 256 "$_fh_path" 2>/dev/null) || _fh_out= ;;
        cksum) _fh_out=$(cksum "$_fh_path" 2>/dev/null) || _fh_out= ;;
        *) _fh_out= ;;
    esac
    if [ -z "$_fh_out" ]; then
        printf 'unavailable\n'
        return 0
    fi
    if [ "$hash_tool" = cksum ]; then
        # shellcheck disable=SC2086
        set -- $_fh_out
        if [ "$#" -ge 2 ]; then
            printf 'cksum:%s_%s\n' "$1" "$2"
        else
            printf 'unavailable\n'
        fi
    else
        _fh_hash=${_fh_out%% *}
        case "$_fh_hash" in
            ''|*[!0-9a-f]*) printf 'unavailable\n' ;;
            *) printf 'sha256:%s\n' "$_fh_hash" ;;
        esac
    fi
    return 0
}

date_utc=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || date_utc=
[ -n "$date_utc" ] || date_utc=unavailable
hostname_value=$(uname -n 2>/dev/null) || hostname_value=unavailable
[ -n "$hostname_value" ] || hostname_value=unavailable
uname_a=$(uname -a 2>/dev/null) || uname_a=unavailable
[ -n "$uname_a" ] || uname_a=unavailable
uname_m=$(uname -m 2>/dev/null) || uname_m=unavailable
[ -n "$uname_m" ] || uname_m=unavailable
kernel=$(uname -r 2>/dev/null) || kernel=unavailable
[ -n "$kernel" ] || kernel=unavailable

case "$uname_m" in
    mips|mips64|mips64eb|mips64be) endianness=big ;;
    mipsel|mips64el|mips64le) endianness=little ;;
    aarch64|arm64|armv*|x86_64|amd64|i386|i486|i586|i686) endianness=little ;;
    *) endianness=unknown ;;
esac

git_head=
if command -v git >/dev/null 2>&1; then
    git_head=$(git rev-parse HEAD 2>/dev/null) || git_head=
fi
case "$git_head" in
    ''|*[!0-9a-f]*) git_value=unavailable ;;
    *) git_value=$git_head ;;
esac

proc_root=${PROC_ROOT:-/proc}
while [ "$proc_root" != / ] && [ "${proc_root%/}" != "$proc_root" ]; do
    proc_root=${proc_root%/}
done

mem_total_kb=unavailable
if [ -r "$proc_root/meminfo" ]; then
    _mem=$(awk '/^MemTotal:/ { print $2; exit }' "$proc_root/meminfo" 2>/dev/null) || _mem=
    case "$_mem" in
        ''|*[!0-9]*) ;;
        *) mem_total_kb=$_mem ;;
    esac
fi

cpuinfo_lines=
if [ -r "$proc_root/cpuinfo" ]; then
    cpuinfo_lines=$(awk '
{
    line = $0
    key = line
    sub(/:.*/, "", key)
    gsub(/^[ \t]+/, "", key)
    gsub(/[ \t]+$/, "", key)
    lk = tolower(key)
    if (lk == "model name" || lk == "model" || lk == "cpu model" ||
        lk == "hardware" || lk == "system type" || lk == "machine" ||
        lk == "features" || lk == "cpu implementer" || lk == "cpu part" ||
        lk == "cpu architecture" || lk == "cpu variant" ||
        lk == "cpu revision" || lk == "bogomips" || lk == "isa" ||
        lk == "revision") {
        if (line in seen) next
        seen[line] = 1
        print line
        n++
        if (n >= 32) exit
    }
}' "$proc_root/cpuinfo" 2>/dev/null) || cpuinfo_lines=
fi

# Effective sampler selector must match sampler.sh resolution exactly:
# non-empty SAMPLER_SELECTOR > non-empty PROCESS_SELECTORS > default.
if [ -n "${SAMPLER_SELECTOR:-}" ]; then
    sampler_selector=$SAMPLER_SELECTOR
    sampler_selector_source=SAMPLER_SELECTOR
elif [ -n "${PROCESS_SELECTORS:-}" ]; then
    sampler_selector=$PROCESS_SELECTORS
    sampler_selector_source=PROCESS_SELECTORS
else
    sampler_selector='tunvless:--desync,fircd:'
    sampler_selector_source=default
fi

if [ -n "${SAMPLE_INTERVAL:-}" ]; then
    sample_interval=$SAMPLE_INTERVAL
    sample_interval_source='env'
else
    sample_interval=1
    sample_interval_source='default'
fi

emit "manifest_version=1"
emit "date_utc=$date_utc"
emit "hostname=$hostname_value"
emit "uname_a=$uname_a"
emit "uname_m=$uname_m"
emit "arch=$uname_m"
emit "endianness=$endianness"
emit "kernel=$kernel"
emit "git=$git_value"
emit "proc_root=$proc_root"
emit "mem_total_kb=$mem_total_kb"
if [ -n "$cpuinfo_lines" ]; then
    printf '%s\n' "$cpuinfo_lines" | while IFS= read -r _cline; do
        [ -n "$_cline" ] || continue
        emit "cpuinfo=$_cline"
    done
else
    emit "cpuinfo=unavailable"
fi
emit "hash_tool=$hash_tool"
emit "script_dir=$script_dir"

for _script in sampler.sh manifest.sh run_scenario.sh selftest.sh; do
    _spath=$script_dir/$_script
    if [ -f "$_spath" ] && [ -r "$_spath" ]; then
        emit "script=$_script hash=$(file_hash "$_spath")"
    else
        emit "script=$_script hash=missing"
    fi
done

pr0_value=${PR0_DESYNC_RESOURCES:-}
if [ -n "$pr0_value" ]; then
    emit "PR0_DESYNC_RESOURCES=$pr0_value"
    if [ -f "$pr0_value" ] && [ -r "$pr0_value" ]; then
        emit "PR0_DESYNC_RESOURCES_SHA256=$(file_hash "$pr0_value")"
    else
        emit "PR0_DESYNC_RESOURCES_SHA256=missing"
    fi
else
    emit "PR0_DESYNC_RESOURCES=unset"
    emit "PR0_DESYNC_RESOURCES_SHA256=unset"
fi

emit "SAMPLER_SELECTOR=$sampler_selector"
emit "SAMPLER_SELECTOR_SOURCE=$sampler_selector_source"
emit "SAMPLE_INTERVAL=$sample_interval"
emit "sample_interval_source=$sample_interval_source"

config_paths=${CONFIG_PATHS:-}
if [ -n "$config_paths" ]; then
    emit "CONFIG_PATHS=$config_paths"
    set -f
    for _cfg in $config_paths; do
        if [ -f "$_cfg" ] && [ -r "$_cfg" ]; then
            emit "config=$_cfg hash=$(file_hash "$_cfg")"
        else
            emit "config=$_cfg hash=missing"
        fi
    done
    set +f
else
    emit "CONFIG_PATHS=unset"
fi

# resolve_bin sets bin_status (present|missing) and bin_path from argument $1.
resolve_bin() {
    bin_arg=$1
    bin_status=missing
    bin_path=$bin_arg
    case "$bin_arg" in
        */*)
            case "$bin_arg" in
                /*) bin_path=$bin_arg ;;
                *) bin_path=$(pwd)/$bin_arg ;;
            esac
            ;;
        *)
            if command -v "$bin_arg" >/dev/null 2>&1; then
                bin_path=$(command -v "$bin_arg" 2>/dev/null) || bin_path=$bin_arg
            fi
            ;;
    esac
    if [ -f "$bin_path" ] && [ -r "$bin_path" ]; then
        bin_status=present
    fi
}

if [ "$#" -gt 0 ]; then
    for _bin in "$@"; do
        resolve_bin "$_bin"
        if [ "$bin_status" = present ]; then
            emit "binary=$_bin path=$bin_path hash=$(file_hash "$bin_path")"
        else
            emit "binary=$_bin path=$bin_path hash=missing"
        fi
    done
else
    emit "binaries=none"
fi

device_label=${DEVICE_LABEL:-}
if [ -n "$device_label" ]; then
    emit "DEVICE_LABEL=$device_label"
    emit "target_device_acceptance=not_inferred"
    emit "target_device_note=DEVICE_LABEL recorded only; manifest does not assert or infer physical target-device acceptance"
else
    emit "DEVICE_LABEL=unset"
    emit "target_device_acceptance=false"
    emit "target_device_note=DEVICE_LABEL unset; host/selftest/QEMU artifacts are not physical target-device acceptance"
fi

exit 0
