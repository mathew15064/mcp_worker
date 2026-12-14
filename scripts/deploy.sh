#!/bin/bash
# Private Interdata deployment. Run only after owner approval and qualification.
set -euo pipefail
umask 077
root=/root/mcp-direct-deploy
name=mcp_worker-interdata
data=/home/mcp_worker/data
node=node@sha256:2d178f2785b96dfbf62a416ca2e40f50e30150b4ff3320d706f0d96e90600eb3
exclusive=/root/mcp-su-artifacts-1bc6123/cutover/check-exclusive.py
checkpoint=/root/mcp-rc3-artifacts-fa813b6/cutover/tool/offline-checkpoint.cjs
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
die() { echo "$*" >&2; exit 1; }
check() { python3 -B "$here/deploy-checks.py" "$1" "$tx" "${@:2}"; }
inspect() { docker inspect -f "$1" "$2"; }
pin() { test "$(sha256sum "$1" | cut -d' ' -f1)" = "$2"; }
ready() { docker exec "$1" /app/mcp-worker readycheck >/dev/null 2>&1 &&
    curl --noproxy '*' -fsS --max-time 4 https://mcp.locallhost.shop/readyz >/dev/null; }

# Run the existing transaction in the foreground of the recovery console.
# Keep the switch's real exit status even when rollback succeeds.
manual_switch() (
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap '
        status=$?
        trap - EXIT
        if (( status != 0 )); then
            /bin/bash "$tx/deploy.sh" rollback "$tx" ||
                echo "Rollback failed; use independent recovery console: $tx" >&2
        fi
        exit "$status"
    ' EXIT
    if $maintenance; then
        # Re-observe the fleet after backup in this same owner-approved run.
        mv -- "$tx/workloads.json" "$tx/workloads-before-backup.json"
        check record-maintenance "$commit" "$manifest"
    fi
    /bin/bash "$tx/deploy.sh" switch "$tx"
    [[ -f $tx/accepted ]] || die 'Activation not accepted'
)

# A root-owned host directory is provisioned once, outside Git.
# No alternate fixture/production profiles or automatic privilege changes.
[[ $EUID = 0 && -d $root && $(realpath "$root") = "$root" &&
   $(stat -c '%u %a' "$root") = '0 700' ]] || die 'Direct deployment host not provisioned'
case "${1:-}" in
    switch|rollback|ack)
        action=$1; tx=${2:?transaction required}; shift 2
        [[ $tx =~ ^/root/mcp-direct-deploy/txn-[A-Za-z0-9]+$ &&
           $(realpath "$tx") = "$tx" && $(stat -c '%u %a' "$tx") = '0 700' ]] || die 'Invalid transaction'
        here=$tx
        if [[ $action = ack ]]; then check ack "${1:?external MCP proof required}"; exit; fi
        exec 9>"$tx/transaction.lock"
        flock -w 30 9
        old=$(cat "$tx/old.id"); new=$(cat "$tx/new.id")
        [[ $old =~ ^[a-f0-9]{64}$ && $new =~ ^[a-f0-9]{64}$ && $old != "$new" ]]
        if [[ $action = rollback ]]; then
            [[ ! -e $tx/accepted && ! -e $tx/rolled-back ]] || exit 0
            [[ -e $tx/armed ]] || { touch "$tx/failed-before-arm"; exit 0; }
        fi
        pin "$exclusive" f0369c3e41e02ceafbd44929ff44557b1a929646814ac6f1ff92e430247a2b05
        pin "$checkpoint" 3c567edce1f159216ed87931a10d6c907e097a925f2ffb991035d012a2bb600a
        [[ -f $data/gateway.lock && ! -L $data/gateway.lock && $(stat -c '%u' "$data/gateway.lock") = 1000 ]]
        helper="mcp-direct-checkpoint-${tx##*/}"
        if [[ $action = rollback ]]; then
            check rollback-check
            docker update --restart=no "$new" >/dev/null
            if [[ $(inspect '{{.State.Running}}' "$new") = true ]]; then docker stop -t 40 "$new" >/dev/null; fi
            [[ $(inspect '{{.State.Running}}' "$new") = false ]]
            if docker inspect "$helper" >/dev/null 2>&1; then
                [[ $(inspect '{{index .Config.Labels "mcp.transaction"}}' "$helper") = "${tx##*/}" ]]
                if [[ $(inspect '{{.State.Running}}' "$helper") = true ]]; then docker stop -t 20 "$helper" >/dev/null; fi
            fi
            if [[ $(inspect '{{.State.Running}}' "$old") != true ]]; then
                (flock -n 8; python3 "$exclusive" --allow-wal) 8<>"$data/gateway.lock"
            fi
            if [[ $(inspect '{{.Name}}' "$new") = /$name ]]; then docker rename "$new" "$name-candidate-${tx##*/}"; fi
            if [[ $(inspect '{{.Name}}' "$old") != /$name ]]; then docker rename "$old" "$name"; fi
            docker update --restart=unless-stopped "$old" >/dev/null
            if [[ $(inspect '{{.State.Running}}' "$old") != true ]]; then docker start "$old" >/dev/null; fi
            for i in {1..40}; do
                if ready "$old" && check rollback-smoke; then touch "$tx/rolled-back"; echo 'ROLLBACK PASS'; exit 0; fi
                sleep 1
            done
            die 'Rollback not verified; use recovery console'
        fi
        [[ ( -e $tx/scheduled || -e $tx/manual-prepared ) &&
           ! -e $tx/armed && ! -e $tx/accepted && ! -e $tx/mcp-confirmed &&
           ! -e $tx/rolled-back && ! -e $tx/failed-before-arm ]] || die 'Transaction is not eligible for activation'
        check preflight
        date +%s > "$tx/armed"
        docker update --restart=no "$old" >/dev/null
        docker stop -t 40 "$old" >/dev/null
        [[ $(inspect '{{.State.Running}} {{.State.ExitCode}}' "$old") = 'false 0' ]]
        (
            flock -n 8
            python3 "$exclusive" --allow-wal
            if [[ -e $data/mcp_worker.sqlite-wal || -e $data/mcp_worker.sqlite-shm ]]; then
                docker run --rm --name "$helper" --label "mcp.transaction=${tx##*/}" --pull=never --network none --read-only --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges --memory 160m --memory-swap 160m --mount "type=bind,src=$checkpoint,dst=/checkpoint.cjs,readonly" --mount "type=bind,src=$data,dst=/data" --entrypoint node "$node" /checkpoint.cjs
            fi
            python3 "$exclusive"
            check before
        ) 8<>"$data/gateway.lock"
        date +%s > "$tx/new-started"
        docker start "$new" >/dev/null
        check dns
        deadline=$(( $(date +%s) + 180 ))
        while (( $(date +%s) < deadline )); do
            [[ $(inspect '{{.State.Running}}' "$new") = true ]]
            if ready "$new"; then
                if [[ ! -e $tx/https-ready ]]; then
                    check smoke
                    date +%s > "$tx/https-ready"
                    printf 'HTTPS READY: %s; awaiting authenticated MCP acknowledgement\n' "$tx"
                    check ack-context
                fi
                if [[ -f $tx/mcp-confirmed && $(inspect '{{.State.Health.Status}}' "$new") = healthy ]]; then
                    cmp "$tx/commit" "$tx/mcp-confirmed"
                    check smoke
                    check after
                    docker rename "$old" "$name-previous-${tx##*/}"
                    docker rename "$new" "$name"
                    docker update --restart=unless-stopped "$new" >/dev/null
                    touch "$tx/accepted"; echo ACCEPTED; exit 0
                fi
            fi
            sleep 2
        done
        die 'No readiness/independent MCP acknowledgement; rollback required'
        ;;
esac

# Manual preparation remains available; manual-run immediately switches
# the newly prepared transaction in the independent root console.
manual=false
manual_run=false
maintenance=false
if [[ ${1:-} = --manual || ${1:-} = --manual-run ]]; then
    manual=true
    if [[ $1 = --manual-run ]]; then
        manual_run=true
        [[ -t 0 && -t 1 ]] || die 'Manual run requires an independent interactive root console'
    fi
    shift
    if [[ ${1:-} = --allow-worker-interruption ]]; then maintenance=true; shift; fi
fi
[[ $# = 2 && $1 =~ ^[a-f0-9]{40}$ && $2 =~ ^[a-f0-9]{64}$ ]] || die 'Usage: deploy.sh [--manual|--manual-run] [--allow-worker-interruption] APPROVED_SHA MANIFEST_SHA'
commit=$1; manifest=$2; repo=$(cd "$here/.." && pwd -P)
cd "$repo"
[[ $(git rev-parse HEAD) = "$commit" && -z $(git status --porcelain) ]] || die 'Checkout not clean or not approved SHA'
# Schema/migration changes are a separate database operation, not an ordinary deploy.
baseline_database=$(git rev-parse --verify 5b775c6a9549243cef6e16cac4a90d57c1ae9b2e:rust-backend/src/database) || die 'Missing baseline database tree'
candidate_database=$(git rev-parse --verify "$commit:gateway/src/database") || die 'Missing candidate database tree'
[[ $(git cat-file -t "$baseline_database") = tree && $(git cat-file -t "$candidate_database") = tree && "$baseline_database" = "$candidate_database" ]] || die 'Database contract changed'
./scripts/build.sh auto --verify
pin dist/SHA256SUMS "$manifest"
exec 9>"$root/deploy.lock"; flock -n 9
for previous in "$root"/txn-*; do
    [[ -d $previous && ( -e $previous/scheduled || -e $previous/manual-prepared ) ]] || continue
    [[ -e $previous/accepted || -e $previous/rolled-back || -e $previous/failed-before-arm ]] || die 'Pending transaction; reconcile first'
done
tx=$(mktemp -d "$root/txn-XXXXXXXX")
git archive "$commit" dist | tar -x -C "$tx"
# Runtime mounts are independent from the checkout and not writable.
find "$tx/dist" -type f -exec chmod a-w {} +
printf '%s\n' "$commit" > "$tx/commit"
check fingerprint "$repo" > "$tx/runtime-fingerprint"
if ! $maintenance && [[ -f $root/workloads.json ]]; then
    [[ ! -L $root/workloads.json && $(stat -c '%u %a' "$root/workloads.json") = '0 600' ]]
    cp "$root/workloads.json" "$tx/workloads.json"
fi
cp "$here"/{deploy.sh,deploy-checks.py,direct-build.py} "$tx/"
check prepare "$commit" "$manifest" "$maintenance"
[[ ! -e $tx/no-op ]] || exit 0
if $manual; then
    touch "$tx/manual-prepared"
    if $manual_run; then
        printf 'Transaction: %s\nAwait independent authenticated MCP acknowledgement after HTTPS readiness.\n' "$tx"
        manual_switch
        exit 0
    fi
    printf 'Prepared: %s\nNo Gateway restart or automatic scheduling performed.\n' "$tx"
    printf 'After qualification, use the independent recovery console for activation and rollback.\n'
    exit 0
fi
touch "$tx/scheduled"
unit="mcp-direct-${tx##*/}"
systemd-run --on-active=2s --timer-property=AccuracySec=1s --unit="$unit" --property=Type=oneshot --property=TimeoutStartSec=300s --property=TimeoutStopSec=120s --property="ExecStopPost=/bin/bash $tx/deploy.sh rollback $tx" /bin/bash "$tx/deploy.sh" switch "$tx"
echo "Transaction: $tx; service: $unit"
