#!/bin/sh
set -eu

usage() {
    echo 'Usage: verify.sh worker|updater|gateway BINARY [EXPECTED_SHA256]' >&2
    exit 2
}
die() { echo "Verification failed: $*" >&2; exit 1; }

[ "$#" -ge 2 ] && [ "$#" -le 3 ] || usage
case "$1" in worker|updater|gateway) component=$1 ;; *) usage ;; esac
[ -f "$2" ] && [ ! -L "$2" ] || die 'expected a regular binary, not a symlink'
binary=$2
export LC_ALL=C
header=$(readelf -hW "$binary") || die 'invalid ELF'
programs=$(readelf -lW "$binary") || die 'invalid program headers'
dynamic=$(readelf -dW "$binary") || die 'invalid dynamic section'
versions=$(readelf --version-info "$binary") || die 'invalid version information'
printf '%s\n' "$header" | grep -Eq 'Class:[[:space:]]+ELF64' || die 'not ELF64'
printf '%s\n' "$header" | grep -Eq 'Machine:[[:space:]]+Advanced Micro Devices X86-64' || die 'not AMD64'
printf '%s\n' "$header" | grep -Eq 'Type:[[:space:]]+DYN' || die 'not position-independent ELF'
printf '%s\n' "$dynamic" | grep -Eq '\(FLAGS_1\).*\bPIE\b' || die 'missing executable PIE flag'
if printf '%s\n' "$dynamic" | grep -Eq '\((RPATH|RUNPATH)\)'; then die 'unexpected runtime search path'; fi

if [ "$component" = gateway ]; then
    printf '%s\n' "$programs" | grep -Fq 'Requesting program interpreter: /lib64/ld-linux-x86-64.so.2' || die 'unexpected GNU interpreter'
    needed=$(printf '%s\n' "$dynamic" | sed -n 's/.*Shared library: \[\(.*\)\].*/\1/p')
    [ -n "$needed" ] || die 'missing GNU dependencies'
    for library in $needed; do
        case "$library" in libc.so.6|libm.so.6|libgcc_s.so.1|ld-linux-x86-64.so.2) ;; *) die "unexpected shared library: $library" ;; esac
    done
    printf '%s\n' "$needed" | grep -Fxq libc.so.6 || die 'missing libc'
    highest=$(printf '%s\n' "$versions" | grep -oE 'GLIBC_[0-9]+([.][0-9]+)+' | sort -Vu | tail -1)
    [ -n "$highest" ] || die 'missing GLIBC version requirement'
    [ "$(printf '%s\n' "$highest" GLIBC_2.35 | sort -V | tail -1)" = GLIBC_2.35 ] || die "GLIBC baseline exceeded: $highest"
    if printf '%s\n' "$versions" | grep -Eq 'GLIBCXX_|GLIBC_PRIVATE'; then die 'unexpected C++ or private GLIBC ABI'; fi
    echo "linkage=dynamic GNU; max_glibc=$highest"
else
    if printf '%s\n' "$programs" | grep -Eq '(^|[[:space:]])INTERP([[:space:]]|$)'; then die 'dynamic interpreter present'; fi
    if printf '%s\n' "$dynamic" | grep -Fq '(NEEDED)'; then die 'shared library dependency present'; fi
    if printf '%s\n' "$versions" | grep -Eq 'GLIBC_|GLIBCXX_|GCC_'; then die 'unexpected GNU runtime version requirement'; fi
    echo 'linkage=static PIE'
fi

hash_line=$(sha256sum -- "$binary") || die 'hash failed'
actual=${hash_line%% *}
if [ "$#" = 3 ]; then
    printf '%s\n' "$3" | grep -Eq '^[0-9a-f]{64}$' || usage
    [ "$actual" = "$3" ] || die 'SHA256 mismatch'
fi
if command -v file >/dev/null 2>&1; then file -- "$binary"; fi
printf 'sha256=%s\nbytes=%s\nVERIFY_OK component=%s\n' "$actual" "$(stat -c %s -- "$binary")" "$component"
