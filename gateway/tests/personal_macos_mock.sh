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
[ "$1" = login ] && [ "$2" = --server ] && [ "$3" = https://fixture.invalid ] && [ "$4" = --personal-install ] && [ "$5" = --no-start ]
IFS= read -r grant
case "$grant" in br_enroll_*) ;; *) exit 1;; esac
printf '{"fixture":true}\n' > "$HOME/.mcp_worker/state.json"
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
        printf 'arguments = {\n/Users/fixture/.local/share/mcp_worker-personal/mcp_worker\nrun\n}\n'
        printf 'environment = {\nHOME => /Users/fixture\n}\npid = 99999999\n}\n' ;;
    bootstrap)
        [ "$2" = gui/1000 ] && [ "$3" = /Users/fixture/Library/LaunchAgents/org.mcp-worker.personal.plist ]
        grep -q '<key>RunAtLoad</key><true/>' "$3"
        grep -q '<string>/Users/fixture/.local/share/mcp_worker-personal/mcp_worker</string>' "$3"
        touch /tmp/mock-fixture/loaded
        printf "99999999\n" > "$HOME/.mcp_worker/worker.pid" ;;
    bootout)
        [ "$2" = gui/1000 ] && [ "$3" = /Users/fixture/Library/LaunchAgents/org.mcp-worker.personal.plist ]
        rm /tmp/mock-fixture/loaded "$HOME/.mcp_worker/worker.pid" ;;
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
