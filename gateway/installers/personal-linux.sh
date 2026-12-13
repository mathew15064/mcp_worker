# The server prepends validated origin, commit and platform checksums.
set +x
set -eu
umask 077
unset MCP_WORKER_WORKER_ENROLLMENT_TOKEN

fail() { printf '%s\n' "[mcp_worker] $1" >&2; exit 1; }

case "${1:-}" in
    --systemd) mode=systemd ;;
    --manual) mode=manual ;;
    *) fail 'Choose --systemd (root) or --manual (current OS user).' ;;
esac
[ "$#" -eq 1 ] || fail 'Unexpected installer arguments.'
[ "$(uname -s)" = Linux ] || fail 'Linux installer only.'
case "$(uname -m)" in
    x86_64|amd64) file=worker_mcp-linux-amd64; digest=$hash_amd64 ;;
    aarch64|arm64) file=worker_mcp-linux-arm64; digest=$hash_arm64 ;;
    i386|i486|i586|i686) file=worker_mcp-linux-386; digest=$hash_386 ;;
    armv7l) file=worker_mcp-linux-armv7; digest=$hash_armv7 ;;
    *) fail 'Unsupported Linux CPU architecture.' ;;
esac
for command in curl sha256sum mktemp stty; do
    command -v "$command" >/dev/null 2>&1 || fail "Missing required command: $command"
done
[ -n "${HOME:-}" ] && [ "$HOME" != / ] || fail 'Invalid HOME.'
[ -z "${MCP_WORKER_WORKER_HOME:-}" ] || fail 'Custom Worker home requires reviewed maintenance.'
for path in "$HOME/.worker_mcp" "$HOME/.mcp_worker" "$HOME/.local/share/worker_mcp" "$HOME/.local/share/mcp_worker" "$HOME/.local/bin/worker_mcp" "$HOME/.local/bin/mcp_worker"; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || fail 'Existing Worker detected. Use reviewed maintenance; no replacement.'
done
if [ "$mode" = systemd ]; then
    [ "$(id -u)" = 0 ] && [ "$HOME" = /root ] || fail 'Systemd installation requires explicit root login with HOME=/root.'
    command -v systemctl >/dev/null 2>&1 || fail 'systemctl unavailable.'
    [ -d /run/systemd/system ] || fail 'A running systemd manager is required.'
fi
work=$(mktemp -d /tmp/mcp-personal-install.XXXXXXXX)
tty_state=
cleanup() {
    if [ -n "$tty_state" ]; then stty "$tty_state" < /dev/tty || :; fi
    unset grant
    rm -f -- "$work/auth" "$work/$file"
    rmdir -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
tty_state=$(stty -g < /dev/tty) || fail 'Run in an interactive terminal.'
printf 'One-time enrollment token (hidden): ' > /dev/tty
stty -echo < /dev/tty
IFS= read -r grant < /dev/tty || fail 'Enrollment token is required.'
stty "$tty_state" < /dev/tty
tty_state=
printf '\n' > /dev/tty
case "$grant" in br_enroll_*) ;; *) fail 'Invalid enrollment grant.' ;; esac
[ "${#grant}" -eq 53 ] || fail 'Invalid enrollment grant.'
case "$grant" in *[!A-Za-z0-9_-]*) fail 'Invalid enrollment grant.' ;; esac
# The grant is never in a URL or curl argument. File is private and removed before enrollment.
printf 'Authorization: Bearer %s\n' "$grant" > "$work/auth"
status=$(curl -q --proto '=https' --max-redirs 0 --connect-timeout 10 --max-time 120 --max-filesize 33554432 \
    --silent --show-error --fail --header "@$work/auth" --output "$work/$file" --write-out '%{http_code}' \
    "$origin/worker/personal/artifact/$commit/$digest/$file") || fail 'Authenticated download failed.'
rm -f -- "$work/auth"
[ "$status" = 200 ] || fail 'Unexpected download status.'
(cd "$work" && printf '%s  %s\n' "$digest" "$file" | sha256sum -c -) || fail 'SHA-256 mismatch.'
chmod 700 "$work/$file"
if [ "$mode" = systemd ]; then
    "$work/$file" install --sha256 "$digest" --systemd
else
    "$work/$file" install --sha256 "$digest"
fi
# Keep the installed identity if enrollment or service startup fails. No retry or reset.
printf '%s\n' "$grant" | "$HOME/.local/bin/mcp_worker" login --server "$origin" --personal-install
unset grant
printf '%s\n' 'Worker installed and connected. Run ~/.local/bin/mcp_worker status to verify.'
