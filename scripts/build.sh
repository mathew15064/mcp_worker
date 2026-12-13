#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
usage() {
    echo 'Usage: build.sh auto [--plan|--verify] OR worker|updater|gateway ABSOLUTE_TARGET_DIR [ABSOLUTE_SOURCE_DIR]' >&2
    exit 2
}
die() { echo "Build refused: $*" >&2; exit 1; }

if [ "${1:-}" = auto ]; then
    shift
    exec python3 "$ROOT/scripts/direct-build.py" "$@"
fi
[ "$#" -ge 2 ] && [ "$#" -le 4 ] || usage
# Explicit provenance is supplied only by the clean-source direct-build driver.
# An embedded identity is not a release approval or a signature.
owner_commit=${4:-}
if [ "$#" = 4 ]; then
    [ "$1" = worker ] || [ "$1" = updater ] || usage
    printf '%s\n' "$owner_commit" | grep -Eq '^[0-9a-f]{40}$' || die 'invalid owner source commit'
fi
component=$1
case "$component" in
    worker) crate=worker; binary=worker-rust; compiler=1.100.1; target=x86_64-unknown-linux-musl ;;
    updater) crate=updater; binary=mcp-worker-updater; compiler=1.100.1; target=x86_64-unknown-linux-musl ;;
    gateway) crate=gateway; binary=mcp-worker-v4-poc; compiler=1.99.1; target=x86_64-unknown-linux-gnu ;;
    *) usage ;;
esac
case "$2" in /*) ;; *) usage ;; esac
case "${3:-$ROOT/$crate}" in /*) ;; *) usage ;; esac
[ -d "${3:-$ROOT/$crate}" ] && [ -d "$2" ] || die 'source and target directories must exist'
source_dir=$(realpath "${3:-$ROOT/$crate}")
target_dir=$(realpath "$2")
[ -d "$source_dir" ] && [ -d "$target_dir" ] || die 'source and target directories must exist'
case "$target_dir/" in "$source_dir/"*|"$ROOT/artifacts/"*|"$ROOT/legacy/fixtures/"*) die 'target overlaps source or immutable artifacts' ;; esac
case "$source_dir/" in "$ROOT/"*) ;; *) die 'source must be under the builder project root' ;; esac
case "$source_dir/" in "$target_dir/"*) die 'target contains source' ;; esac
[ -f "$source_dir/Cargo.toml" ] && [ -f "$source_dir/Cargo.lock" ] || die 'Cargo manifest or lockfile missing'
grep -Fxq "name = \"$binary\"" "$source_dir/Cargo.toml" || die 'unexpected crate'
[ -f "$ROOT/.cargo/config.toml" ] || die 'target policy missing'

: "${CARGO_HOME:?Set the isolated Cargo cache path}"
: "${HOME:?Set the isolated builder HOME}"
case "$CARGO_HOME" in /*) ;; *) die 'CARGO_HOME must be absolute' ;; esac
[ ! -e "$CARGO_HOME/config" ] && [ ! -e "$CARGO_HOME/config.toml" ] || die 'unexpected cache-level Cargo configuration'
[ -d "$CARGO_HOME" ] || die 'Cargo cache must exist'
cache_dir=$(realpath "$CARGO_HOME")
case "$target_dir/" in "$cache_dir/"*) die 'target overlaps Cargo cache' ;; esac
case "$cache_dir/" in "$target_dir/"*) die 'target contains Cargo cache' ;; esac
[ ! -e "$source_dir/.cargo/config" ] && [ ! -e "$source_dir/.cargo/config.toml" ] && [ ! -e "$ROOT/.cargo/config" ] || die 'unexpected source-level Cargo configuration'
# The approved builder supplies the compiler, linker and PATH. Do not inherit
# host RUSTFLAGS, wrappers, release labels, profile flags or target overrides.
clean_env() {
    env -i PATH="$PATH" HOME="$HOME" CARGO_HOME="$CARGO_HOME" \
        RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" LC_ALL=C TZ=UTC \
        SOURCE_DATE_EPOCH=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 \
        CARGO_TARGET_DIR="$target_dir" CARGO_NET_OFFLINE=true "$@"
}

cd "$source_dir"
actual_rustc=$(clean_env rustc --version)
actual_cargo=$(clean_env cargo --version)
[ "$(printf '%s\n' "$actual_rustc" | cut -d' ' -f2)" = "$compiler" ] || die "wrong compiler: $actual_rustc"
[ "$(printf '%s\n' "$actual_cargo" | cut -d' ' -f2)" = "$compiler" ] || die "wrong Cargo: $actual_cargo"
host=$(clean_env rustc -vV | sed -n 's/^host: //p')
case "$target:$host" in
    x86_64-unknown-linux-gnu:x86_64-unknown-linux-gnu) ;;
    x86_64-unknown-linux-musl:x86_64-unknown-linux-musl) ;;
    *) die "unexpected builder host: $host" ;;
esac
printf '%s\n%s\ntarget=%s\n' "$actual_rustc" "$actual_cargo" "$target"

# Ordinary low-level invocations retain DEV identity. The direct driver verifies
# committed inputs before explicitly supplying owner provenance.
if [ "$target" = x86_64-unknown-linux-musl ]; then
    [ "$(cc -dumpmachine)" = x86_64-alpine-linux-musl ] || die 'unexpected MUSL C compiler target'
    [ "$(cc -dumpfullversion)" = 15.2.0 ] || die 'unexpected MUSL C compiler version'
    ld --version | head -1 | grep -Fq '2.45.1' || die 'unexpected MUSL linker version'
    # The official Rust self-contained libc lacks renameat2. Use Alpine's
    # native static CRT/libc and only Rust's matching static unwind archive.
    sysroot=$(clean_env rustc --print sysroot)
    unwind="$sysroot/lib/rustlib/$target/lib/self-contained/libunwind.a"
    printf '%s  %s\n' 157676d6e39d0cee23cb58ef3e0c39192d40c340940c6027f3525e92c8bf8c6a /usr/lib/libc.a | sha256sum -c -
    printf '%s  %s\n' 18ad5e6b1b383da0f07b64e94f68f20021412490d38835e99268569a03c7f449 "$unwind" | sha256sum -c -
    unwind_dir="$target_dir/.native-unwind"
    if [ ! -e "$unwind_dir" ]; then
        mkdir "$unwind_dir"
        ln -s "$unwind" "$unwind_dir/libunwind.a"
    fi
    [ ! -L "$unwind_dir" ] && [ -L "$unwind_dir/libunwind.a" ] &&
        [ "$(readlink "$unwind_dir/libunwind.a")" = "$unwind" ] || die 'unexpected unwind directory'
    [ "$(find "$unwind_dir" -mindepth 1 -maxdepth 1 | wc -l)" -eq 1 ] || die 'unexpected unwind input'
    set --
    if [ -n "$owner_commit" ]; then
        case "$component" in
            worker) set -- "WORKER_RELEASE_COMMIT=$owner_commit" "WORKER_RELEASE_RUSTC_VERSION=$compiler" ;;
            updater) set -- "UPDATER_RELEASE_COMMIT=$owner_commit" "UPDATER_RELEASE_RUSTC_VERSION=$compiler" ;;
        esac
    fi
    # Force the changed root crate to compile, while reusing cached dependencies.
    if [ "${MCP_DIRECT_BUILD:-}" = 1 ]; then
        clean_env cargo clean --release --offline --locked --target "$target" -p "$binary"
    fi
    clean_env env "$@" CC_x86_64_unknown_linux_musl=cc LIBRARY_PATH="$unwind_dir" \
        AR_x86_64_unknown_linux_musl=ar CARGO_PROFILE_RELEASE_STRIP=true \
        cargo build --release --locked --offline --target "$target" --bin "$binary"
    artifact="$target_dir/$target/release/$binary"
else
    # Explicitly check the GNU host above; preserve the existing host-target cache layout.
    if [ "${MCP_DIRECT_BUILD:-}" = 1 ]; then
        clean_env cargo clean --release --offline --locked -p "$binary"
    fi
    clean_env cargo build --release --locked --offline --bin "$binary"
    artifact="$target_dir/release/$binary"
fi
"$ROOT/scripts/verify.sh" "$component" "$artifact"
