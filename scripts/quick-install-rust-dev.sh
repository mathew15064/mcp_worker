#!/bin/sh
# Manual DEV launch of an independently approved Rust package.
# No download, enrollment, service changes, or replacement of existing state.
set -eu
umask 077
fail() { printf '%s\n' "Rust DEV: $*" >&2; exit 1; }
[ "$#" -eq 7 ] || fail 'usage: sh quick-install-rust-dev.sh HOME WORKER UPDATER APPROVAL APPROVAL_SHA256 WORKER_SHA256 UPDATER_SHA256'
[ "$(uname -s):$(uname -m)" = Linux:x86_64 ] || fail 'Linux AMD64 required'
home=$1; worker=$2; updater=$3; approval=$4
approval_sha=$5; worker_sha=$6; updater_sha=$7
for path in "$home" "$worker" "$updater" "$approval"; do
    case "$path" in /*) ;; *) fail 'Absolute paths required' ;; esac
    [ ! -L "$path" ] && [ "$(realpath -e -- "$path")" = "$path" ] || fail 'Missing or noncanonical path'
done
[ -d "$home" ] && [ -f "$home/config.json" ] && [ -f "$home/state.json" ] || fail 'Prepared isolated DEV enrollment required'
[ -f "$worker" ] && [ -x "$worker" ] && [ -f "$updater" ] && [ -x "$updater" ] && [ -f "$approval" ] || fail 'Approved package files required'
package=$(dirname -- "$worker")
# Only existing, independently pinned files are ever executed.
check() {
    case "$1" in *[!0-9a-f]*|'') fail 'Invalid SHA-256 pin' ;; esac
    [ "${#1}" -eq 64 ] || fail 'Invalid SHA-256 pin'
    actual=$(sha256sum < "$2")
    [ "${actual%% *}" = "$1" ] || fail 'Independent SHA-256 mismatch'
}
check "$approval_sha" "$approval"
check "$worker_sha" "$worker"
check "$updater_sha" "$updater"
# Use the existing startup verifier, including enrollment and approval binding.
# The caller must provision the package in its independently controlled path.
unset MCP_WORKER_WORKER_ENROLLMENT_TOKEN
export MCP_WORKER_WORKER_HOME="$home"
export MCP_WORKER_OWNER_APPROVAL="$approval"
export MCP_WORKER_OWNER_APPROVAL_SHA256="$approval_sha"
export MCP_WORKER_RELEASE_DIR="$package"
"$worker" compat-check "$updater" </dev/null
printf '%s\n' 'Verified candidate; starting foreground Worker. Online status must be confirmed at DEV Gateway.'
exec "$worker" run </dev/null
