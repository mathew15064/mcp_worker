#!/bin/sh
# Owner-invoked, disposable Arch Linux AMD64 qualification only.
# Usage: sh worker/tests/native_qualification_arch.sh WORKER_BINARY GATEWAY_BINARY
set -eu
test "$#" = 2
test "$(id -u)" = 0
test "$(uname -m)" = x86_64
test "$(systemctl show rust-worker-dev.slice -p TasksCurrent --value)" = 0
test "$(systemctl show rust-worker-dev.slice -p Delegate --value)" = no
test "$(systemctl show rust-worker-dev.slice -p ControlGroup --value)" = /rust.slice/rust-worker.slice/rust-worker-dev.slice
worker=$(realpath "$1")
gateway=$(realpath "$2")
test -f "$worker"
test -f "$gateway"
testdir=$(dirname "$(realpath "$0")")
d=$(mktemp -d /tmp/native-mcp-qualification.XXXXXXXX)
unit="rust-worker-dev-qualification-$(basename "$d" | tr . -).service"
cleanup() {
    systemctl stop "$unit" >/dev/null 2>&1 || :
    if test "$(systemctl show rust-worker-dev.slice -p TasksCurrent --value)" = 0; then
        rm -rf -- "$d"
    else
        echo "DEV cleanup not confirmed: $d" >&2
    fi
}
trap cleanup EXIT
prod_pid=$(systemctl show worker_mcp.service -p MainPID --value)
# A host-supplied rg is used as-is. If absent, the existing package metadata
# and trusted Arch keyring authorize only the extracted disposable binary.
if command -v rg >/dev/null 2>&1; then
    rg --version
    path=/usr/bin:/bin
else
    url=$(pacman -Sp --print-format '%l' ripgrep)
    case "$url" in https://*/ripgrep-16.0.0-1-x86_64.pkg.tar.zst) ;; *)
        echo 'Unqualified package version or URL; review package pin first' >&2; exit 1;;
    esac
    pkg="$d/ripgrep-16.0.0-1-x86_64.pkg.tar.zst"
    # Try a bounded set of already configured HTTPS mirrors. A transport
    # failure may select another mirror; a failed signature never does.
    servers=$(pacman-conf --repo extra Server | grep '^https://' | head -5)
    downloaded=no
    for source in $servers; do
        candidate="$source/$(basename "$pkg")"
        if curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 8 --max-time 20 --output "$pkg" "$candidate" &&
           curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 8 --max-time 15 --output "$pkg.sig" "$candidate.sig"; then
            downloaded=yes
            break
        fi
    done
    test "$downloaded" = yes
    pacman-key --verify "$pkg.sig" "$pkg"
    gpg --batch --no-auto-key-retrieve --no-auto-check-trustdb --homedir /etc/pacman.d/gnupg --status-fd 1 --verify "$pkg.sig" "$pkg" > "$d/signature.status"
    grep '^\[GNUPG:\] VALIDSIG ' "$d/signature.status"
    grep -Eq '^\[GNUPG:\] TRUST_(FULLY|ULTIMATE)( |$)' "$d/signature.status"
    if grep -Eq '^\[GNUPG:\] (BADSIG|ERRSIG|EXPKEYSIG|REVKEYSIG|EXPSIG|KEYREVOKED|KEYEXPIRED)( |$)' "$d/signature.status"; then exit 1; fi
    sha256sum "$pkg"
    mkdir -m 700 "$d/bin"
    bsdtar -xOf "$pkg" usr/bin/rg > "$d/bin/rg"
    chmod 500 "$d/bin/rg"
    sha256sum "$d/bin/rg"
    "$d/bin/rg" --version
    path="$d/bin:/usr/bin:/bin"
fi
install -m 700 "$worker" "$d/worker"
install -m 700 "$gateway" "$d/gateway"
install -m 600 "$testdir/native_gateway.py" "$testdir/native_wss.py" "$d/"
chown -R rust-worker-dev:rust-worker-dev "$d"
systemd-run --quiet --unit="$unit" --slice=rust-worker-dev.slice --uid=rust-worker-dev --gid=rust-worker-dev --wait --pipe --collect -p IPAddressAllow=localhost -p IPAddressDeny=any -p Delegate=yes -p DelegateSubgroup=controller -p NoNewPrivileges=yes -p CapabilityBoundingSet= -p AmbientCapabilities= -p KillMode=control-group -p Restart=no -p RuntimeMaxSec=120s -p TimeoutStopSec=15s --setenv="PATH=$path" /usr/bin/python3 "$d/native_gateway.py" "$d/worker" "$d/gateway" --qualification
test "$(systemctl show worker_mcp.service -p MainPID --value)" = "$prod_pid"
test "$(systemctl show rust-worker-dev.slice -p TasksCurrent --value)" = 0
echo DEV_ONLY_DEPENDENCY_QUALIFICATION_COMPLETE
