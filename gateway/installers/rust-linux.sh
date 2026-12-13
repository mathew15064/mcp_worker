#!/bin/sh
# Owner-managed Linux AMD64 fresh install; separate from Personal and signed releases.
set +x
set -eu
umask 077
PATH=/usr/bin:/bin
export PATH

artifact_commit=aa0392e4d81e2901c1781c63f240da99cd17fcb2
source_commit=9cce42206ad1c51751b67a8e2ffcac116cb972ad
manifest_sha=64563359d05ca64f6167e287810a608b479b86a117cfd92813867587cdf273ad
worker_name=owner-managed-3.0.5-worker_mcp-linux-amd64
updater_name=owner-managed-0.1.3-mcp-worker-updater-linux-amd64
worker_sha=ca679dd75360c4b85d59569a73adcdae2804f297c8929380143cf60ae56572c8
updater_sha=1ac3c307b6dc03cd7001ba86c956dc91c761f33ec70b8aca461f4872e3f9741c
tty_state=

fail() { printf '%s\n' "[Rust Worker] $*" >&2; exit 1; }
digest() { sha256sum < "$1" | cut -d ' ' -f1; }

absent() {
    [ ! -e "$1" ] && [ ! -L "$1" ] || fail "Existing path: $1. Use reviewed maintenance; no replacement."
}

secure_dir() {
    [ "$(realpath -e -- "$1")" = "$1" ] || fail 'Canonical owner directory required.'
    dir=$1
    while :; do
        [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(stat -c %u -- "$dir")" = 0 ] || fail 'Root-controlled directory required.'
        mode=$(stat -c %a -- "$dir")
        [ "$((0$mode & 022))" -eq 0 ] || fail 'Writable owner-directory ancestor.'
        [ "$dir" != / ] || break
        dir=$(dirname -- "$dir")
    done
}

verify_bundle() {
    [ "$2" = "$manifest_sha" ] || fail 'Independently reviewed manifest pin required.'
    [ "$(digest "$1/SHA256SUMS")" = "$2" ] || fail 'Manifest SHA-256 mismatch.'
    (cd "$1" && sha256sum --strict -c SHA256SUMS) || fail 'Bundle integrity failed.'
    [ "$(digest "$1/$worker_name")" = "$worker_sha" ] || fail 'Worker pin mismatch.'
    [ "$(digest "$1/$updater_name")" = "$updater_sha" ] || fail 'Updater pin mismatch.'
}

stage_bundle() {
    [ "$2" = "$manifest_sha" ] || fail 'Independently reviewed manifest pin required.'
    secure_dir "$1"
    url="https://raw.githubusercontent.com/mathew15064/mcp_worker/$artifact_commit/dist/worker"
    for file in SHA256SUMS LICENSE RELEASE_METADATA.json RELEASE_NOTES.md THIRD_PARTY_NOTICES.tar.gz "$worker_name" "$updater_name"; do
        absent "$1/$file"
        status=$(curl --disable --proto '=https' --max-redirs 0 --connect-timeout 10 --max-time 60 --max-filesize 16777216 --silent --show-error --fail --output "$1/$file" --write-out '%{http_code}' "$url/$file") || fail 'HTTPS download failed; staged evidence retained.'
        [ "$status" = 200 ] || fail 'Unexpected download status.'
        if [ "$file" = SHA256SUMS ]; then
            [ "$(digest "$1/$file")" = "$2" ] || fail 'Manifest SHA-256 mismatch.'
        fi
    done
    verify_bundle "$1" "$2"
    chmod 0444 "$1/SHA256SUMS" "$1/LICENSE" "$1/RELEASE_METADATA.json" "$1/RELEASE_NOTES.md" "$1/THIRD_PARTY_NOTICES.tar.gz"
    chmod 0555 "$1/$worker_name" "$1/$updater_name"
}

# The existing updater reports only the public enrollment binding, never the private key.
parse_enrollment() {
    binding=$(printf '%s\n' "$1" | grep -E '^DEV_ENROLLED worker_id=[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12} config_sha256=[0-9a-f]{64} public_key_sha256=[0-9a-f]{64}$') || fail 'Enrollment binding missing; do not retry.'
    [ "$(printf '%s\n' "$binding" | wc -l)" -eq 1 ] || fail 'Ambiguous enrollment binding.'
    worker_id=$(printf '%s\n' "$binding" | cut -d ' ' -f2 | cut -d= -f2)
    config_sha=$(printf '%s\n' "$binding" | cut -d ' ' -f3 | cut -d= -f2)
    public_key_sha=$(printf '%s\n' "$binding" | cut -d ' ' -f4 | cut -d= -f2)
}

write_approval() {
    parse_enrollment "$2"
    [ "$3" = "$worker_id" ] || fail 'OS owner did not approve this enrollment.'
    secure_dir "$(dirname -- "$1")"
    absent "$1"
    (set -C; printf '{"channel":"owner-managed","platform":"linux/amd64","worker_id":"%s","config_sha256":"%s","public_key_sha256":"%s","artifact_commit":"%s","version":"3.0.5","commit":"%s","manifest_sha256":"%s","binary_sha256":"%s","updater":{"version":"0.1.3","commit":"%s","binary_sha256":"%s"}}\n' \
        "$worker_id" "$config_sha" "$public_key_sha" "$artifact_commit" "$source_commit" "$manifest_sha" "$worker_sha" "$source_commit" "$updater_sha" > "$1")
    chmod 0444 "$1"
}

# All paths below are owner-provisioned canonical paths without systemd metacharacters.
render_unit() {
    for path in "$1" "$2" "$3"; do
        case "$path" in /*) ;; *) fail 'Absolute unit paths required.' ;; esac
        case "$path" in *[!a-zA-Z0-9/._-]*) fail 'Unsafe unit path.' ;; esac
    done
    case "$4" in *[!0-9a-f]*|'') fail 'Invalid approval SHA-256.' ;; esac
    [ "${#4}" -eq 64 ] || fail 'Invalid approval SHA-256.'
    case "$5" in *[!a-zA-Z0-9_-]*|'') fail 'Invalid service account.' ;; esac
    cat <<EOF
[Unit]
Description=mcp_worker Rust Worker (owner-managed)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$5
WorkingDirectory=$1
Environment="MCP_WORKER_WORKER_HOME=$1"
Environment="MCP_WORKER_OWNER_APPROVAL=$3"
Environment="MCP_WORKER_OWNER_APPROVAL_SHA256=$4"
Environment="MCP_WORKER_RELEASE_DIR=$2"
ExecStart=$2/$worker_name run
Restart=on-failure
RestartSec=3
KillMode=control-group
TimeoutStopSec=20
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
}

ready() {
    systemctl is-active --quiet "$1" || return 1
    pid=$(systemctl show "$1" -p MainPID --value)
    case "$pid" in ''|0|1|*[!0-9]*) return 1 ;; esac
    [ "$(digest "/proc/$pid/exe")" = "$worker_sha" ] || return 1
    [ "$(cat "$2/worker.pid" 2>/dev/null)" = "$pid" ] || return 1
    receipt="$2/connection-receipt.json"
    grep -Fqx "  \"pid\": $pid," "$receipt" 2>/dev/null &&
        grep -Fqx "  \"worker_id\": \"$3\"," "$receipt" &&
        grep -Fqx "  \"config_sha256\": \"$4\"," "$receipt"
}

wait_ready() {
    attempt=0
    until ready "$@"; do
        attempt=$((attempt+1))
        [ "$attempt" -lt 20 ] || return 1
        sleep 1
    done
}

preflight() (
    [ "$(id -u)" = 0 ] && [ "${HOME:-}" = /root ] || fail 'Explicit root terminal with HOME=/root required.'
    [ "$(uname -s):$(uname -m)" = Linux:x86_64 ] || fail 'Linux AMD64 only.'
    [ -z "${MCP_WORKER_WORKER_HOME:-}" ] || fail 'Custom Worker home requires reviewed maintenance.'
    for cmd in curl sha256sum stat realpath grep cut wc systemctl mktemp stty; do
        command -v "$cmd" >/dev/null 2>&1 || fail "Missing command: $cmd"
    done
    [ -d /run/systemd/system ] || fail 'Running systemd required.'
    for path in /root /opt /etc/systemd/system; do secure_dir "$path"; done
    for path in /root/.mcp_worker /root/.worker_mcp /root/.local/share/mcp_worker /root/.local/share/worker_mcp /root/.local/share/mcp_worker-personal /root/.local/bin/mcp_worker /root/.local/bin/worker_mcp /root/.config/systemd/user/mcp_worker.service /root/.config/systemd/user/worker_mcp.service /root/.config/systemd/user/mcp_worker.service.d /root/.config/systemd/user/worker_mcp.service.d /usr/local/sbin/mcp_worker /usr/local/sbin/worker_mcp /opt/mcp-worker-owner-managed-aa0392e /opt/mcp-worker-dev; do
        absent "$path"
    done
    for existing in /opt/mcp-worker-owner-managed-*; do absent "$existing"; done
    for unit in mcp_worker.service worker_mcp.service; do
        [ "$(systemctl show "$unit" -p LoadState --value 2>/dev/null || :)" = not-found ] || fail "Existing or uncertain service: $unit"
        absent "/etc/systemd/system/$unit"
        absent "/etc/systemd/system/$unit.d"
    done
)

prompt() {
    printf '%s' "$1" > /dev/tty
    IFS= read -r answer < /dev/tty || fail 'Interactive OS owner input required.'
}

restore_tty() {
    if [ -n "$tty_state" ]; then stty "$tty_state" < /dev/tty || :; fi
    unset grant
}

main() {
    [ "$#" -eq 1 ] || fail 'Usage: sh rust-linux.sh HTTPS_ORIGIN'
    origin=$1
    case "$origin" in https://?*) ;; *) fail 'HTTPS origin required.' ;; esac
    case "${origin#https://}" in */*|*[!a-zA-Z0-9.:-]*) fail 'Canonical HTTPS origin required.' ;; esac
    preflight
    unset MCP_WORKER_WORKER_ENROLLMENT_TOKEN MCP_WORKER_OWNER_APPROVAL MCP_WORKER_OWNER_APPROVAL_SHA256 MCP_WORKER_RELEASE_DIR
    home=/root/.mcp_worker
    base=/opt/mcp-worker-owner-managed-aa0392e
    package="$base/package"
    approval="$base/approval.json"
    unit=mcp_worker.service
    printf '%s\n' "Owner-managed (unsigned) Rust 3.0.5 / Updater 0.1.3" "Immutable artifact: $artifact_commit" 'Review the exact release independently. The OS owner is responsible for root Worker access.'
    prompt 'Independently verified manifest SHA-256: '
    [ "$answer" = "$manifest_sha" ] || fail 'Independent manifest pin mismatch.'
    pin=$answer
    prompt 'Worker name: '
    name=$answer
    [ -n "$name" ] || fail 'Worker name required.'
    prompt 'Absolute existing workspace directory (not / or /root): '
    workspace=$answer
    [ -d "$workspace" ] && [ "$(realpath -e -- "$workspace")" = "$workspace" ] || fail 'Canonical workspace required.'
    case "$workspace" in /|/root|/opt|/root/.mcp_worker|/root/.mcp_worker/*|"$base"|"$base"/*) fail 'Workspace overlaps protected installation.' ;; esac
    preflight
    mkdir -m 0700 "$base" "$package"
    stage_bundle "$package" "$pin"
    "$package/$worker_name" version
    "$package/$updater_name" release-version
    mkdir -m 0700 "$home"
    trap restore_tty EXIT
    trap 'exit 1' HUP INT TERM
    tty_state=$(stty -g < /dev/tty) || fail 'Interactive terminal required.'
    printf '%s' 'One-time enrollment token (hidden): ' > /dev/tty
    stty -echo < /dev/tty
    IFS= read -r grant < /dev/tty || fail 'Enrollment token required.'
    stty "$tty_state" < /dev/tty
    tty_state=
    printf '\n' > /dev/tty
    case "$grant" in br_enroll_*) ;; *) fail 'Invalid enrollment grant.' ;; esac
    case "$grant" in *[!a-zA-Z0-9_-]*) fail 'Invalid enrollment grant.' ;; esac
    [ "${#grant}" -eq 53 ] || fail 'Invalid enrollment grant.'
    enrolled=$(printf '%s\n' "$grant" | "$package/$updater_name" dev-enroll "$home" "$origin" "$name" "$workspace") || fail "Enrollment unconfirmed; $home retained. Do not retry."
    unset grant
    parse_enrollment "$enrolled"
    printf '%s\n' "$binding" 'Review the exact new enrollment and release pins. Approval is separate from the downloaded manifest.'
    prompt 'Type the Worker UUID to approve this installation: '
    write_approval "$approval" "$enrolled" "$answer"
    approval_sha=$(digest "$approval")
    (set -C; printf '%s\n' "systemd:$unit" > "$home/service-mode")
    "$package/$updater_name" compat-check "$home" "$package/$worker_name" "$approval" "$approval_sha" "$worker_sha"
    unit_path="/etc/systemd/system/$unit"
    absent "$unit_path"
    temp=$(mktemp /etc/systemd/system/.mcp-worker-install.XXXXXXXX)
    render_unit "$home" "$package" "$approval" "$approval_sha" root > "$temp"
    chmod 0644 "$temp"
    if ! ln "$temp" "$unit_path"; then rm -f "$temp"; fail 'Unit already exists.'; fi
    rm -f "$temp"
    systemctl daemon-reload || fail 'Unit reload failed; enrollment and package retained.'
    if ! systemctl start "$unit" || ! wait_ready "$unit" "$home" "$worker_id" "$config_sha" || ! systemctl enable "$unit"; then
        systemctl stop "$unit" || printf '%s\n' 'Stop unconfirmed; inspect the new unit locally.' >&2
        systemctl disable "$unit" || :
        fail 'Startup not confirmed; new enrollment, approval and unit retained for owner recovery.'
    fi
    printf '%s\n' "Worker $worker_id: authenticated connection receipt verified; service enabled." 'Confirm authenticated MCP execution before accepting this installation.'
}

main "$@"
