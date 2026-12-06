#!/bin/sh
# Linux container only: mock OS, artifact transport and launchctl. No native macOS claim.
set -eu
test "$(id -u)" = 1000
test "$HOME" = /Users/fixture
test ! -e "$HOME"
mkdir -m 0700 "$HOME" /tmp/mock-bin /tmp/mock-fixture
cat > /tmp/mock-fixture/worker <<'WORKER'
#!/bin/sh
set -eu
case "$1" in
    login)
        [ "$2" = --server ] && [ "$3" = https://fixture.invalid ] && [ "$4" = --personal-install ] && [ "$5" = --no-start ]
        IFS= read -r grant
        case "$grant" in br_enroll_*) ;; *) exit 1;; esac
        printf '{"fixture":true}\n' > "$HOME/.mcp_worker/state.json"
        printf '{"configFixture":true}\n' > "$HOME/.mcp_worker/config.json" ;;
    personal-stage)
        [ "$2" = --version ] && [ "$4" = --commit ] && [ "$6" = --manifest-sha256 ]
        cp /tmp/mock-fixture/candidate "$HOME/.local/share/mcp_worker-personal/mcp_worker.personal-stage"
        chmod 700 "$HOME/.local/share/mcp_worker-personal/mcp_worker.personal-stage"
        sha256sum /tmp/mock-fixture/candidate | cut -d' ' -f1 > "$HOME/.mcp_worker/.personal-next-pin"
        if [ -f /tmp/mock-fixture/tamper-before ]; then printf '\n# changed\n' >> "$HOME/.local/share/mcp_worker-personal/mcp_worker.personal-stage"; fi ;;
    connection) [ "$2" = test ] ;;
    *) exit 1 ;;
esac
WORKER
chmod 0700 /tmp/mock-fixture/worker
cat > /tmp/mock-bin/uname <<'MOCK'
#!/bin/sh
case "$1" in -s) echo Darwin;; -m) echo x86_64;; *) exit 1;; esac
MOCK
cat > /tmp/mock-bin/sysctl <<'MOCK'
#!/bin/sh
[ "$1" = -in ] && [ "$2" = sysctl.proc_translated ] && printf '1\n'
MOCK
cat > /tmp/mock-bin/curl <<'MOCK'
#!/bin/sh
set -eu
output=
url=
while [ "$#" -gt 0 ]; do
    case "$1" in -o) output="$2"; shift 2;; --header) header_path=$(printf %s "$2" | cut -c2-); test -f "$header_path"; shift 2;; https://*) url="$1"; shift;; *) shift;; esac
done
case "$url" in https://fixture.invalid/worker/personal/artifact/*/worker_mcp-darwin-arm64) ;; *) exit 1;; esac
test -n "$output"
cp /tmp/mock-fixture/worker "$output"
printf 200
MOCK
cat > /tmp/mock-bin/launchctl <<'MOCK'
#!/bin/sh
set -eu
case "$1" in
    print)
        if [ "$2" = gui/1000 ]; then exit 0; fi
        [ "$2" = gui/1000/org.mcp-worker.personal ] && [ -f /tmp/mock-fixture/loaded ] || exit 1
        printf 'gui/1000/org.mcp-worker.personal = {\n'
        printf 'path = /Users/fixture/Library/LaunchAgents/org.mcp-worker.personal.plist\n'
        printf 'type = LaunchAgent\nprogram = /Users/fixture/.local/share/mcp_worker-personal/mcp_worker\n'
        argument=run
        if [ -f /tmp/mock-fixture/wrong-args ]; then argument=unexpected-argument; fi
        printf 'arguments = {\n/Users/fixture/.local/share/mcp_worker-personal/mcp_worker\n%s\n}\n' "$argument"
        printf 'environment = {\nHOME => /Users/fixture\n'
        if [ -f /tmp/mock-fixture/wrong-env ]; then printf 'MCP_WORKER_WORKER_HOME => /tmp/unexpected\n'; fi
        manager_pid=99999999
        if [ -f /tmp/mock-fixture/live-pid ]; then manager_pid=$(cat /tmp/mock-fixture/live-pid); fi
        printf '}\npid = %s\n}\n' "$manager_pid" ;;
    bootstrap)
        [ "$2" = gui/1000 ] && [ "$3" = /Users/fixture/Library/LaunchAgents/org.mcp-worker.personal.plist ]
        grep -q '<key>RunAtLoad</key><true/>' "$3"
        grep -q '<string>/Users/fixture/.local/share/mcp_worker-personal/mcp_worker</string>' "$3"
        touch /tmp/mock-fixture/loaded
        printf "99999999\n" > "$HOME/.mcp_worker/worker.pid" ;;
    bootout)
        [ "$2" = gui/1000 ] && [ "$3" = /Users/fixture/Library/LaunchAgents/org.mcp-worker.personal.plist ]
        if [ -f /tmp/mock-fixture/stop-fails-loaded ]; then exit 1; fi
        rm /tmp/mock-fixture/loaded "$HOME/.mcp_worker/worker.pid"
        if [ -f /tmp/mock-fixture/live-pid ]; then exit 1; fi
        if [ -f /tmp/mock-fixture/tamper-after ]; then printf '\n# changed after stop\n' >> "$HOME/.local/share/mcp_worker-personal/mcp_worker.personal-stage"; fi
        if [ -f /tmp/mock-fixture/stop-fails-unloaded ]; then exit 1; fi ;;
    *) exit 1 ;;
esac
MOCK
chmod 0700 /tmp/mock-bin/*
export PATH=/tmp/mock-bin:/usr/local/bin:/usr/bin:/bin
digest=$(sha256sum /tmp/mock-fixture/worker | cut -d' ' -f1)
{
    printf '#!/bin/sh\norigin=https://fixture.invalid\ncommit=0123456789012345678901234567890123456789\nhash_amd64=%s\nhash_arm64=%s\n' "$digest" "$digest"
    cat /installer
} > /tmp/mock-fixture/install.sh
printf 'sh /tmp/mock-fixture/install.sh --install\n' > /tmp/mock-fixture/command.sh
# Fixed dummy grant, never a real enrollment token.
python3 -c 'print("br_enroll_"+"A"*43)' | python3 /pty-install.py /tmp/mock-fixture/command.sh
test -f /tmp/mock-fixture/loaded
test "$(cat "$HOME/.mcp_worker/service-mode")" = personal-launchagent
test "$(cat "$HOME/.mcp_worker/state.json")" = '{"fixture":true}'
test -f "$HOME/.local/share/mcp_worker-personal/mcp_worker"
# Dummy executable models the staging CLI only; Go checks are tested separately.
root="$HOME/.local/share/mcp_worker-personal"
maintain="$root/maintain.sh"
pin="$HOME/.mcp_worker/personal-artifact-sha256"
old_hash=$(sha256sum "$root/mcp_worker" | cut -d' ' -f1)
test "$(cat "$pin")" = "$old_hash"
cp "$HOME/.mcp_worker/state.json" /tmp/mock-fixture/original-state
cp "$HOME/.mcp_worker/config.json" /tmp/mock-fixture/original-config
cp /tmp/mock-fixture/worker /tmp/mock-fixture/candidate
printf '\n# version 2.4.1 fixture\n' >> /tmp/mock-fixture/candidate
next_hash=$(sha256sum /tmp/mock-fixture/candidate | cut -d' ' -f1)
source=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
manifest=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
printf 'signed record\n' > "$HOME/.mcp_worker/release-version"
if sh "$maintain" --update 2.4.1 "$source" "$manifest" >/tmp/mock-fixture/denied 2>&1; then exit 1; fi
grep -q 'Other installation trust records detected' /tmp/mock-fixture/denied
test -f /tmp/mock-fixture/loaded
rm "$HOME/.mcp_worker/release-version"
for defect in wrong-args wrong-env; do
    touch "/tmp/mock-fixture/$defect"
    if sh "$maintain" --update 2.4.1 "$source" "$manifest" >/tmp/mock-fixture/denied 2>&1; then exit 1; fi
    test -f /tmp/mock-fixture/loaded
    test ! -e "$root/mcp_worker.personal-stage"
    test "$(sha256sum "$root/mcp_worker" | cut -d' ' -f1)" = "$old_hash"
    rm "/tmp/mock-fixture/$defect"
done
echo 'PASS F01: mismatched loaded arguments and environment refuse before staging or stop'
for defect in tamper-before tamper-after stop-fails-loaded stop-fails-unloaded; do
    touch "/tmp/mock-fixture/$defect"
    if sh "$maintain" --update 2.4.1 "$source" "$manifest" >/tmp/mock-fixture/denied 2>&1; then exit 1; fi
    test -f /tmp/mock-fixture/loaded
    test "$(sha256sum "$root/mcp_worker" | cut -d' ' -f1)" = "$old_hash"
    test "$(cat "$pin")" = "$old_hash"
    test -f "$root/mcp_worker.personal-stage"
    test -f "$HOME/.mcp_worker/.personal-next-pin"
    case "$defect" in
        tamper-before) grep -q 'differs from authenticated digest' /tmp/mock-fixture/denied ;;
        stop-fails-loaded) grep -q 'previous Worker remains connected' /tmp/mock-fixture/denied ;;
        *) grep -q 'previous Worker reconnected' /tmp/mock-fixture/denied ;;
    esac
    cmp "$HOME/.mcp_worker/state.json" /tmp/mock-fixture/original-state
    cmp "$HOME/.mcp_worker/config.json" /tmp/mock-fixture/original-config
    # Only disposable mock evidence, never a production recovery cleanup.
    rm -f "$root/mcp_worker.personal-stage" "$root/mcp_worker.personal-recovery" "$HOME/.mcp_worker/.personal-next-pin"
    rm "/tmp/mock-fixture/$defect"
done
echo 'PASS F02/F03: pre/post-stop tampering and loaded/unloaded stop failures preserve old binary/pin/state and recover service'
# A real disposable sleep process models an uncertain still-live manager PID.
sleep 30 &
fixture_pid=$!
printf '%s\n' "$fixture_pid" > /tmp/mock-fixture/live-pid
printf '%s\n' "$fixture_pid" > "$HOME/.mcp_worker/worker.pid"
if sh "$maintain" --update 2.4.1 "$source" "$manifest" >/tmp/mock-fixture/denied 2>&1; then exit 1; fi
grep -q 'process exit/reconnect uncertain; no further restart' /tmp/mock-fixture/denied
test ! -e /tmp/mock-fixture/loaded
test -f "$root/mcp_worker.personal-recovery"
test "$(sha256sum "$root/mcp_worker" | cut -d' ' -f1)" = "$old_hash"
kill -0 "$fixture_pid"
# Cleanup only the process launched by this isolated fixture.
kill "$fixture_pid"
wait "$fixture_pid" || :
rm /tmp/mock-fixture/live-pid
rm -f "$root/mcp_worker.personal-stage" "$root/mcp_worker.personal-recovery" "$HOME/.mcp_worker/.personal-next-pin"
touch /tmp/mock-fixture/loaded
printf '99999999\n' > "$HOME/.mcp_worker/worker.pid"
echo 'PASS F03: unresolved process exit retains recovery and never starts duplicate service'

sh "$maintain" --update 2.4.1 "$source" "$manifest"
test "$(cat "$pin")" = "$next_hash"
test "$(sha256sum "$root/mcp_worker" | cut -d' ' -f1)" = "$next_hash"
test ! -e "$root/mcp_worker.personal-recovery"
test -f /tmp/mock-fixture/loaded
cmp "$HOME/.mcp_worker/state.json" /tmp/mock-fixture/original-state
cmp "$HOME/.mcp_worker/config.json" /tmp/mock-fixture/original-config
echo 'PASS: mocked macOS update verifies personal trust guard, updates installed digest and reconnects with unchanged state/config'
cat > /tmp/mock-fixture/candidate <<'FAIL'
#!/bin/sh
exit 1
FAIL
chmod 700 /tmp/mock-fixture/candidate
if sh "$maintain" --update 2.4.2 "$source" "$manifest" >/tmp/mock-fixture/rollback 2>&1; then exit 1; fi
grep -q 'previous binary restored and reconnected' /tmp/mock-fixture/rollback
test "$(cat "$pin")" = "$next_hash"
test "$(sha256sum "$root/mcp_worker" | cut -d' ' -f1)" = "$next_hash"
test ! -e "$root/mcp_worker.personal-recovery"
test -f /tmp/mock-fixture/loaded
cmp "$HOME/.mcp_worker/state.json" /tmp/mock-fixture/original-state
cmp "$HOME/.mcp_worker/config.json" /tmp/mock-fixture/original-config
echo 'PASS: mocked macOS candidate connection failure restores previous executable and checksum pin'
# Changed unit cannot be removed.
unit="$HOME/Library/LaunchAgents/org.mcp-worker.personal.plist"
cp "$unit" /tmp/mock-fixture/original-unit
printf '<!-- changed -->\n' >> "$unit"
if sh "$HOME/.local/share/mcp_worker-personal/maintain.sh" --uninstall >/tmp/mock-fixture/denied 2>&1; then exit 1; fi
grep -q 'LaunchAgent definition changed' /tmp/mock-fixture/denied
test -f /tmp/mock-fixture/loaded
cp /tmp/mock-fixture/original-unit "$unit"
sh "$HOME/.local/share/mcp_worker-personal/maintain.sh" --uninstall
test ! -e "$unit"
test ! -e /tmp/mock-fixture/loaded
test ! -e "$HOME/.local/share/mcp_worker-personal/mcp_worker"
test "$(cat "$HOME/.mcp_worker/state.json")" = '{"fixture":true}'
echo 'PASS: mocked macOS Rosetta CPU selection, hidden prompt, pinned artifact, LaunchAgent registration and changed-unit refusal, retained-state uninstall; NOT native execution'
