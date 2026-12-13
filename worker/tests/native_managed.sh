#!/bin/sh
# Root orchestrates fixed, disposable system units only; the harness and all
# executables run as the existing unprivileged DEV account. No unit enable,
# daemon-reload, production paths, or privilege changes.
set -eu
test "$(id -u)" = 0
test "$#" -ge 1 && test "$#" -le 3
candidate_sha=$1
mode=${2:---managed-qualification}
updater_sha=${3:-}
if test -n "$updater_sha"; then
    test "$mode" = --release-freeze
    case "$updater_sha" in *[!0-9a-f]*) exit 2;; esac
    test "${#updater_sha}" = 64
fi
case "$mode" in --managed-qualification|--release-freeze) ;; *) exit 2;; esac
case "$candidate_sha" in *[!0-9a-f]*|'') exit 2;; esac
test "${#candidate_sha}" = 64
cd "$(dirname "$0")/.."
test "$(systemctl show rust-worker-dev.slice -p Delegate --value)" = no
test "$(systemctl show rust-worker-dev.slice -p TasksCurrent --value)" = 0
group=$(systemctl show rust-worker-dev.slice -p ControlGroup --value)
test "$group" = /rust.slice/rust-worker.slice/rust-worker-dev.slice
root=/sys/fs/cgroup$group
test "$(sed -n 's/^populated //p' "$root/cgroup.events")" = 0
staging=$(mktemp -d /tmp/rust-worker-dev-managed-qualification.XXXXXX)
suffix=$(cat /proc/sys/kernel/random/uuid)
gateway_unit=rust-worker-dev-managed-gateway-$suffix.service
go_unit=rust-worker-dev-managed-go-$suffix.service
rust_unit=rust-worker-dev-managed-rust-$suffix.service
runner=
cleanup() {
    code=$?
    trap - EXIT INT TERM
    for unit in "$rust_unit" "$go_unit" "$gateway_unit"; do
        if systemctl is-active --quiet "$unit"; then
            systemctl stop "$unit" || code=1
        fi
    done
    if test -n "$runner"; then wait "$runner" || code=1; fi
    if test -f "$staging/harness.log"; then cat "$staging/harness.log"; fi
    if test "$(sed -n 's/^populated //p' "$root/cgroup.events")" = 0; then
        rm -rf --one-file-system -- "$staging"
    else
        printf 'DEV cleanup unconfirmed, preserve %s\n' "$staging" >&2
        code=1
    fi
    cat "$root/cgroup.events"
    exit "$code"
}
trap cleanup EXIT INT TERM
chown root:rust-worker-dev "$staging"
chmod 0750 "$staging"
install -d -m 0700 -o rust-worker-dev -g rust-worker-dev "$staging/state" "$staging/requests"
install -d -m 0750 -o root -g rust-worker-dev "$staging/acks"
archive=../legacy/fixtures/4.1.2/gateway-linux-amd64.tar.gz
go=../legacy/fixtures/worker-2.4.5/owner-managed-2.4.5-worker_mcp-linux-amd64
printf 'dace9edaa9bea2f8e68acac7a7eb669c886cd7a543da75a7bd2bc0ef37dbdd0f  %s\n626f1be14bbadb3bdf1a97031cffe3ebcfeac46e7e9cd568f524290ee1c0e3ba  %s\n%s  %s\n' "$archive" "$go" "$candidate_sha" target/release/worker-rust | sha256sum -c -
tar -xOf "$archive" mcp-worker > "$staging/gateway"
chown root:rust-worker-dev "$staging/gateway"
chmod 0550 "$staging/gateway"
install -m 0550 -o root -g rust-worker-dev target/release/worker-rust "$staging/worker-rust"
install -m 0550 -o root -g rust-worker-dev "$go" "$staging/worker-go"
install -m 0440 -o root -g rust-worker-dev tests/native_wss.py tests/native_gateway.py "$staging/"
home=$staging/state/worker
set -- "$staging/worker-rust" "$staging/gateway" "$mode" "$staging/worker-go" "$staging"
if test -n "$updater_sha"; then
    updater=../../updater-rc4-dev/updater-rust/target/release/mcp-worker-updater
    printf '%s  %s\n' "$updater_sha" "$updater" | sha256sum -c -
    install -d -m 0700 -o rust-worker-dev -g rust-worker-dev "$staging/owner-tools"
    install -m 0500 -o rust-worker-dev -g rust-worker-dev "$updater" "$staging/owner-tools/updater"
    install -m 0500 -o rust-worker-dev -g rust-worker-dev target/release/worker-rust "$staging/owner-tools/worker-maintenance"
    set -- "$@" "$staging/owner-tools/updater"
fi
# Only the trusted fixed filenames below are used by the root orchestrator.
# Requests are markers, never shell commands or paths supplied by the harness.
systemd-run --unit="$gateway_unit" --slice=rust-worker-dev.slice --uid=rust-worker-dev --gid=rust-worker-dev --wait --pipe --collect \
    -p IPAddressAllow=localhost -p IPAddressDeny=any -p Delegate=yes -p DelegateSubgroup=controller \
    -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p AmbientCapabilities= -p KillMode=control-group \
    -p RuntimeMaxSec=260s -p TimeoutStopSec=3s /usr/bin/python3 -B "$staging/native_gateway.py" \
    "$@" > "$staging/harness.log" 2>&1 &
runner=$!
wait_request() {
    deadline=$(($(date +%s) + 145))
    while ! test -f "$staging/requests/$1"; do
        kill -0 "$runner" 2>/dev/null || return 1
        test "$(date +%s)" -lt "$deadline" || return 1
        sleep 0.05
    done
}
ack() {
    printf '%s\n' "$2" > "$staging/acks/$1.pending"
    chmod 0640 "$staging/acks/$1.pending"
    chown root:rust-worker-dev "$staging/acks/$1.pending"
    mv "$staging/acks/$1.pending" "$staging/acks/$1"
}
start_worker() {
    action=$1
    unit=$2
    shift 2
    wait_request "$action"
    test ! -d "$root/$unit"
    systemd-run --unit="$unit" --slice=rust-worker-dev.slice --uid=rust-worker-dev --gid=rust-worker-dev --collect --service-type=exec \
        -p IPAddressAllow=localhost -p IPAddressDeny=any -p Delegate=yes -p DelegateSubgroup=controller \
        -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p AmbientCapabilities= -p KillMode=mixed \
        -p Restart=no -p RuntimeMaxSec=140s -p TimeoutStopSec=12s \
        --setenv="SSL_CERT_FILE=$staging/state/ca.pem" --setenv="HOME=$staging/state" \
        --setenv="MCP_WORKER_WORKER_HOME=$home" --setenv="PATH=/usr/bin:/bin" "$@"
    pid=$(systemctl show "$unit" -p MainPID --value)
    test "$pid" -gt 1
    systemctl show "$unit" -p MainPID -p User -p Restart -p KillMode -p NoNewPrivileges -p Delegate -p TimeoutStopUSec
    ack "$action" "$pid"
}
stop_worker() {
    action=$1
    unit=$2
    result=$3
    wait_request "$action"
    pid=$(systemctl show "$unit" -p MainPID --value)
    test "$pid" -gt 1
    systemctl stop "$unit"
    test ! -d "/proc/$pid"
    test ! -e "$home/connection-receipt.json"
    if test -d "$root/$unit"; then
        test "$(sed -n 's/^populated //p' "$root/$unit/cgroup.events")" = 0
    fi
    test "$(systemctl is-active "$unit" || true)" != active
    journalctl -u "$unit" --no-pager -n 8 -o cat
    ack "$action" "$result"
}
crash_worker() {
    action=$1
    wait_request "$action"
    pid=$(systemctl show "$rust_unit" -p MainPID --value)
    test "$pid" -gt 1
    systemctl kill --kill-whom=main --signal=SIGKILL "$rust_unit"
    deadline=$(($(date +%s) + 15))
    while test -d "/proc/$pid" || test -d "$root/$rust_unit"; do
        test "$(date +%s)" -lt "$deadline"
        sleep 0.05
    done
    test -f "$home/dev-runtime-owner.json"
    test -f "$home/connection-receipt.json"
    ack "$action" retired
}
if test "$mode" = --release-freeze; then
    wait_request start-remote
    origin=$(cat "$staging/requests/start-remote")
    printf '%s\n' "$origin" | grep -Eq '^https://localhost:[0-9]{1,5}$'
    start_worker start-remote "$rust_unit" "$staging/worker-rust" dev-release-run "$home" "$origin"
    crash_worker crash-remote
    start_worker restart-remote "$rust_unit" "$staging/worker-rust" dev-release-run "$home" "$origin"
    stop_worker stop-remote "$rust_unit" clean
    test ! -e "$home/dev-runtime-owner.json"

    if test -n "$updater_sha"; then
        start_worker start-trial "$rust_unit" "$home/dev-worker-rust" run "$home" "$origin"
        crash_worker crash-trial
        start_worker start-trial-accept "$rust_unit" "$home/dev-worker-rust" run "$home" "$origin"
        stop_worker stop-trial-accept "$rust_unit" clean
        test ! -e "$home/dev-runtime-owner.json"
    fi

    # Persistent layout is tested inside a private root, never in /etc of host.
    wait_request install-unit
    offline=$staging/offline-root
    install -d -m 0700 "$offline/etc/systemd/system"
    approved_origin=$(printf '%s\n' "$origin" | sed 's/localhost/127.0.0.1/')
    if test -n "$updater_sha"; then approved_origin=$origin; fi
    unit_file=$offline/etc/systemd/system/$rust_unit
    cat > "$unit_file" <<EOF
[Unit]
Description=Rust Worker isolated DEV
[Service]
Type=exec
User=rust-worker-dev
Group=rust-worker-dev
Slice=rust-worker-dev.slice
Delegate=yes
DelegateSubgroup=controller
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
IPAddressDeny=any
IPAddressAllow=localhost
KillMode=mixed
Restart=no
TimeoutStopSec=12s
ExecStart=$home/dev-worker-rust run $home $approved_origin
[Install]
WantedBy=multi-user.target
EOF
    cmp "$unit_file" "$staging/requests/install-unit"
    chmod 0644 "$unit_file"
    systemd-analyze verify "$unit_file"
    printf '[Unit]\nDescription=Disposable boot target\n' > "$offline/etc/systemd/system/multi-user.target"
    systemctl --root="$offline" enable "$rust_unit"
    test "$(systemctl --root="$offline" is-enabled "$rust_unit")" = enabled
    test -L "$offline/etc/systemd/system/multi-user.target.wants/$rust_unit"
    ack install-unit enabled
    start_worker start-installed "$rust_unit" "$home/dev-worker-rust" run "$home" "$approved_origin"
    stop_worker stop-installed "$rust_unit" clean
    test ! -e "$home/dev-runtime-owner.json"
    wait_request remove-unit
    systemctl --root="$offline" disable "$rust_unit"
    test ! -L "$offline/etc/systemd/system/multi-user.target.wants/$rust_unit"
    rm -- "$unit_file"
    test ! -e "$unit_file"
    ack remove-unit disabled
else
start_worker start-go "$go_unit" "$staging/worker-go" run
stop_worker stop-go "$go_unit" clean
start_worker start-rust "$rust_unit" "$home/dev-worker-rust" dev-daemon "$home"
stop_worker stop-rust "$rust_unit" clean
start_worker restart-rust "$rust_unit" "$home/dev-worker-rust" dev-daemon "$home"
stop_worker stop-quarantine "$rust_unit" contained
fi
wait "$runner"
runner=
test "$(sed -n 's/^populated //p' "$root/cgroup.events")" = 0
printf 'managed_qualification=PASS\n'
