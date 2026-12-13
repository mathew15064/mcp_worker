# Pinned metadata is prepended by the server. Per-user LaunchAgent, not a root daemon.
set +x
set -eu
umask 077
fail() { printf '%s\n' "[mcp_worker] $1" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || fail 'macOS installer only.'
[ "$(id -u)" -ne 0 ] || fail 'Run as the intended logged-in user, not root.'
case "$(uname -m)" in
    x86_64) file=worker_mcp-darwin-amd64; digest=$hash_amd64 ;;
    arm64) file=worker_mcp-darwin-arm64; digest=$hash_arm64 ;;
    *) fail 'Unsupported macOS CPU.' ;;
esac
# A translated shell on Apple Silicon must install the native artifact.
if [ "$file" = worker_mcp-darwin-amd64 ] && [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || :)" = 1 ]; then
    file=worker_mcp-darwin-arm64; digest=$hash_arm64
fi
[ -z "${MCP_WORKER_WORKER_HOME:-}" ] || fail 'Custom Worker home requires reviewed maintenance.'
unset MCP_WORKER_WORKER_ENROLLMENT_TOKEN
case "${HOME:-}" in /Users/*) ;; *) fail 'A standard local macOS home is required.' ;; esac
# Deliberately restrict XML/path inputs instead of interpolating arbitrary characters.
case "$HOME" in *[!A-Za-z0-9_./-]*) fail 'Unsupported home path.' ;; esac
[ "$(cd "$HOME" && pwd -P)" = "$HOME" ] || fail 'Symlinked home refused.'
for parent in "$HOME/.local" "$HOME/.local/share" "$HOME/Library" "$HOME/Library/LaunchAgents"; do
    [ ! -L "$parent" ] || fail 'Symlinked installation parent refused.'
    if [ -e "$parent" ]; then [ -d "$parent" ] && [ "$(cd "$parent" && pwd -P)" = "$parent" ] || fail 'Unsafe installation parent.'; fi
done
state="$HOME/.mcp_worker"
root="$HOME/.local/share/mcp_worker-personal"
binary="$root/mcp_worker"
maintenance="$root/maintain.sh"
label=org.mcp-worker.personal
domain="gui/$(id -u)"
unit="$HOME/Library/LaunchAgents/$label.plist"
marker="$state/service-mode"
pin="$state/personal-artifact-sha256"
stage="$root/mcp_worker.personal-stage"
recovery="$root/mcp_worker.personal-recovery"
next_pin="$state/.personal-next-pin"
lock="$root/.personal-maintenance"
locked=false
stopped_pid=
for command in curl shasum stty launchctl mktemp cmp; do command -v "$command" >/dev/null || fail "Missing $command"; done
launchctl print "$domain" >/dev/null 2>&1 || fail 'An active user GUI session is required.'
work=$(mktemp -d /tmp/mcp-personal-macos.XXXXXXXX)
tty_state=
cleanup() {
    if [ -n "$tty_state" ]; then stty "$tty_state" < /dev/tty || :; fi
    unset grant
    rm -f -- "$work/auth" "$work/$file" "$work/unit" "$work/loaded" "$work/loaded-pid"
    if [ "$locked" = true ]; then rmdir -- "$lock"; fi
    rmdir -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cat > "$work/unit" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>$binary</string><string>run</string></array>
<key>EnvironmentVariables</key><dict><key>HOME</key><string>$HOME</string></dict>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ThrottleInterval</key><integer>10</integer>
</dict></plist>
XML
# Both maintenance operations require the exact personal installation.
verify_installation() {
    [ "$0" = "$maintenance" ] || fail 'Run installed maintenance script.'
    [ -d "$state" ] && [ ! -L "$state" ] && [ -d "$root" ] && [ ! -L "$root" ] || fail 'Unexpected state path.'
    [ -f "$marker" ] && [ ! -L "$marker" ] && [ "$(cat "$marker")" = personal-launchagent ] || fail 'Personal service marker missing.'
    for trust in release-version release-commit release-key-sha256 release-manifest-sha256 release-public-key.pem local-dev-install; do
        [ ! -e "$state/$trust" ] && [ ! -L "$state/$trust" ] || fail 'Other installation trust records detected.'
    done
    [ -f "$unit" ] && [ ! -L "$unit" ] && cmp -s "$unit" "$work/unit" || fail 'LaunchAgent definition changed; refusing maintenance.'
    [ -f "$pin" ] && [ ! -L "$pin" ] || fail 'Installed artifact pin missing.'
    installed_digest=$(cat "$pin")
    case "$installed_digest" in *[!0-9a-f]*) fail 'Invalid installed pin.' ;; esac
    [ "$(printf %s "$installed_digest" | wc -c | tr -d ' ')" = 64 ] || fail 'Invalid installed pin.'
    [ -f "$binary" ] && [ ! -L "$binary" ] && (cd "$root" && printf '%s  mcp_worker\n' "$installed_digest" | shasum -a 256 -c -) || fail 'Installed binary differs from pin.'
}

verify_loaded() {
    launchctl print "$domain/$label" > "$work/loaded" || return 1
    # launchctl print is not a stable API. Require the known representation;
    # an unrecognized format must refuse maintenance rather than guess.
    awk -v service="$domain/$label" -v plist="$unit" -v expected="$binary" -v home="$HOME" '
        { line=$0; sub(/^[[:space:]]*/, "", line); sub(/[[:space:]]*$/, "", line) }
        NR==1 { if (line != service " = {") bad=1; next }
        line=="arguments = {" { if (++args_blocks!=1) bad=1; section="args"; next }
        line=="environment = {" { if (++env_blocks!=1) bad=1; section="env"; next }
        section=="args" {
            if (line=="}") { section=""; next }
            if (++args==1 && line!=expected) bad=1
            if (args==2 && line!="run") bad=1
            if (args>2) bad=1
            next
        }
        section=="env" {
            if (line=="}") { section=""; next }
            if (line=="HOME => " home) { if (++home_count!=1) bad=1; next }
            if (line=="XPC_SERVICE_NAME => " substr(service,index(service,"/org.")+1)) next
            bad=1; next
        }
        line ~ /^(MCP_WORKER_|DYLD_|LD_PRELOAD|LD_LIBRARY_PATH)/ { bad=1 }
        line ~ /^(working directory|root directory|username|group) = / { bad=1 }
        line ~ /^path = / { if (++paths!=1 || line!="path = " plist) bad=1 }
        line ~ /^type = / { if (++types!=1 || line!="type = LaunchAgent") bad=1 }
        line ~ /^program = / { if (++programs!=1 || line!="program = " expected) bad=1 }
        line ~ /^pid = / { if (++pids!=1 || line !~ /^pid = [0-9]+$/) bad=1; pid=line; sub(/^pid = /,"",pid) }
        END {
            if (bad || section!="" || paths!=1 || types!=1 || programs!=1 || args_blocks!=1 || args!=2 || env_blocks!=1 || home_count!=1 || pids!=1 || pid+0<=1) exit 1
            print pid
        }
    ' "$work/loaded" > "$work/loaded-pid"
}

verify_active() {
    verify_loaded && [ -f "$state/worker.pid" ] && [ ! -L "$state/worker.pid" ] && [ "$(cat "$state/worker.pid")" = "$(cat "$work/loaded-pid")" ]
}

# Capture the manager PID before bootout, even if the daemon removes its PID file.
stop_agent() {
    verify_active || return 1
    stopped_pid=$(cat "$work/loaded-pid")
    launchctl bootout "$domain" "$unit" || return 1
    launchctl print "$domain" >/dev/null 2>&1 || return 1
    if launchctl print "$domain/$label" >/dev/null 2>&1; then return 1; fi
    wait_agent_exit "$stopped_pid"
}

wait_agent_exit() {
    previous_pid="$1"
    for attempt in 1 2 3 4 5; do
        if ! kill -0 "$previous_pid" 2>/dev/null; then break; fi
        sleep 1
    done
    if kill -0 "$previous_pid" 2>/dev/null; then return 1; fi
    if [ -e "$state/worker.pid" ] || [ -L "$state/worker.pid" ]; then
        [ -f "$state/worker.pid" ] && [ ! -L "$state/worker.pid" ] || return 1
        pid=$(cat "$state/worker.pid")
        case "$pid" in ''|*[!0-9]*) return 1 ;; esac
        [ "$pid" -gt 1 ] || return 1
        if kill -0 "$pid" 2>/dev/null; then return 1; fi
    fi
}

verify_stage() {
    [ -f "$stage" ] && [ ! -L "$stage" ] && [ -f "$next_pin" ] && [ ! -L "$next_pin" ] || return 1
    [ "$(cat "$next_pin")" = "$next_digest" ] || return 1
    (cd "$root" && printf '%s  mcp_worker.personal-stage\n' "$next_digest" | shasum -a 256 -c -)
}

# Only restart the unchanged old binary when the manager and PID state agree.
recover_before_replace() {
    verify_installation
    if verify_loaded; then
        if [ -f "$state/worker.pid" ] && [ ! -L "$state/worker.pid" ] && [ "$(cat "$state/worker.pid")" = "$(cat "$work/loaded-pid")" ] && "$binary" connection test; then fail 'Maintenance aborted; previous Worker remains connected; recovery retained.'; fi
        fail 'Maintenance aborted; previous service still loaded, connection uncertain; recovery retained.'
    fi
    if launchctl print "$domain/$label" >/dev/null 2>&1; then fail 'Maintenance aborted; loaded service identity uncertain; no restart; recovery retained.'; fi
    if [ -n "$stopped_pid" ] && launchctl print "$domain" >/dev/null 2>&1 && wait_agent_exit "$stopped_pid"; then
        if start_agent; then fail 'Maintenance aborted; previous Worker reconnected; recovery retained.'; fi
    fi
    fail 'Maintenance aborted; service may be unloaded or stopped, process exit/reconnect uncertain; no further restart; recovery retained.'
}

start_agent() {
    launchctl bootstrap "$domain" "$unit" || return 1
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if verify_active; then break; fi
        sleep 1
    done
    verify_active && "$binary" connection test
}

lock_maintenance() {
    mkdir "$lock" || fail 'Another maintenance operation or stale lock exists.'
    locked=true
    for pending in "$recovery" "$stage" "$next_pin"; do
        [ ! -e "$pending" ] && [ ! -L "$pending" ] || fail 'Previous update recovery exists; inspect before retrying.'
    done
}

case "${1:-}" in
    --update)
        [ "$#" = 4 ] || fail 'Supply version, commit and manifest SHA-256.'
        verify_installation
        lock_maintenance
        verify_active || fail 'Loaded LaunchAgent identity or PID differs; refusing maintenance.'
        # Go stages the verified native executable, then exits before replacement.
        "$binary" personal-stage --version "$2" --commit "$3" --manifest-sha256 "$4" || fail 'Artifact staging failed; previous Worker unchanged.'
        [ -f "$next_pin" ] && [ ! -L "$next_pin" ] || fail 'Verified staging digest missing.'
        next_digest=$(cat "$next_pin")
        case "$next_digest" in *[!0-9a-f]*) fail 'Invalid verified staging digest.' ;; esac
        [ "$(printf %s "$next_digest" | wc -c | tr -d ' ')" = 64 ] || fail 'Invalid verified staging digest.'
        verify_stage || fail 'Staged artifact differs from authenticated digest; previous Worker unchanged.'
        verify_installation
        # Keep the exact old executable before taking the service offline.
        ln "$binary" "$recovery" || fail 'Cannot create recovery link.'
        stop_agent || recover_before_replace
        verify_stage || recover_before_replace
        if ! mv -f -- "$stage" "$binary"; then
            recover_before_replace
        fi
        if (cd "$root" && printf '%s  mcp_worker\n' "$next_digest" | shasum -a 256 -c -) && start_agent && [ "$(cat "$next_pin")" = "$next_digest" ] && mv -f -- "$next_pin" "$pin"; then
            rm -- "$recovery"
            printf '%s\n' 'Personal update complete; identity and LaunchAgent retained.'
            exit 0
        fi
        # The unit may be unloaded if bootstrap itself failed. Never remove
        # a candidate still controlled by a loaded manager.
        if launchctl print "$domain/$label" >/dev/null 2>&1; then
            stop_agent || fail 'Candidate stop unconfirmed; recovery retained.'
        else
            fail 'Candidate manager state uncertain; recovery retained.'
        fi
        wait_agent_exit "$stopped_pid" || fail 'Candidate process exit unconfirmed; recovery retained.'
        [ -f "$recovery" ] && [ ! -L "$recovery" ] && (cd "$root" && printf '%s  mcp_worker.personal-recovery\n' "$installed_digest" | shasum -a 256 -c -) || fail 'Recovery binary differs from previous pin; recovery retained.'
        mv -f -- "$recovery" "$binary" || fail 'Rollback failed; recovery retained.'
        rm -f -- "$next_pin"
        start_agent || fail 'Previous binary restored but reconnect failed.'
        fail 'Candidate failed; previous binary restored and reconnected.' ;;
    --uninstall)
        [ "$#" = 1 ] || fail 'Unexpected arguments.'
        verify_installation
        lock_maintenance
        stop_agent || recover_before_replace
        rm -- "$unit" "$binary"
        printf '%s\n' 'Personal LaunchAgent removed; enrollment identity retained. Do not re-enroll.'
        exit 0 ;;
    --install) [ "$#" = 1 ] || fail 'Unexpected arguments.' ;;
    *) fail 'Choose --install, --update VERSION COMMIT MANIFEST_SHA256 or --uninstall.' ;;
esac
for existing in "$state" "$HOME/.worker_mcp" "$root" "$HOME/.local/share/mcp_worker" "$HOME/.local/share/worker_mcp" "$HOME/.local/bin/mcp_worker" "$HOME/.local/bin/worker_mcp" "$unit"; do
    [ ! -e "$existing" ] && [ ! -L "$existing" ] || fail 'Existing Worker detected; no replacement.'
done
if launchctl print "$domain/$label" >/dev/null 2>&1; then fail 'Existing LaunchAgent detected.'; fi
tty_state=$(stty -g < /dev/tty) || fail 'Interactive terminal required.'
printf 'One-time enrollment token (hidden): ' > /dev/tty
stty -echo < /dev/tty
IFS= read -r grant < /dev/tty || fail 'Enrollment token required.'
stty "$tty_state" < /dev/tty; tty_state=
printf '\n' > /dev/tty
case "$grant" in br_enroll_*) ;; *) fail 'Invalid grant.' ;; esac
case "$grant" in *[!A-Za-z0-9_-]*) fail 'Invalid grant.' ;; esac
[ "$(printf %s "$grant" | wc -c | tr -d ' ')" = 53 ] || fail 'Invalid grant.'
printf 'Authorization: Bearer %s\n' "$grant" > "$work/auth"
status=$(curl -q --proto '=https' --max-redirs 0 --connect-timeout 10 --max-time 120 --max-filesize 33554432 -fsS --header "@$work/auth" -o "$work/$file" -w '%{http_code}' "$origin/worker/personal/artifact/$commit/$digest/$file") || fail 'Authenticated download failed.'
rm -- "$work/auth"
[ "$status" = 200 ] || fail 'Unexpected download status.'
(cd "$work" && printf '%s  %s\n' "$digest" "$file" | shasum -a 256 -c -) || fail 'SHA-256 mismatch.'
mkdir -p "$HOME/.local/share" "$HOME/Library/LaunchAgents"
mkdir "$root" "$state"
# No replacement even if another installer wins the race.
(set -C; cat "$work/$file" > "$binary"; cat "$0" > "$maintenance"; printf '%s\n' personal-launchagent > "$marker")
chmod 700 "$binary" "$maintenance"
(set -C; printf '%s\n' "$digest" > "$pin")
printf '%s\n' "$grant" | "$binary" login --server "$origin" --personal-install --no-start
unset grant
(set -C; cat "$work/unit" > "$unit")
launchctl bootstrap "$domain" "$unit" || fail 'Enrollment retained; LaunchAgent registration failed. Do not reinstall.'
launchctl print "$domain/$label" >/dev/null || fail 'LaunchAgent registration not observed.'
printf '%s\n' "LaunchAgent registered at user login. Verify with $binary status. To remove while retaining identity: sh $maintenance --uninstall"
