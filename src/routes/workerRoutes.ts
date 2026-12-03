import express, { type Request } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { rateLimit } from 'express-rate-limit';
import databaseManager from '../db/databaseManager';
import workerAuthService from '../services/workerAuthService';
import workerRepository from '../repositories/workerRepository';
import { workerDistributionBlocked } from '../services/workerReleaseGate';

// No approved signing key/release exists. Populate only by reviewed code change.
type ApprovedWorkerRelease = Readonly<{
  version: string;
  commit: string;
  publicKeyBase64: string;
  publicKeySha256: string; // approved RSA SPKI DER SHA-256
  // Only for an owner-reviewed, one-way rotation from an installed trust root.
  previousPublicKeySha256?: string;
}>;
const APPROVED_WORKER_RELEASE: ApprovedWorkerRelease = Object.freeze({
  version: '',
  commit: '',
  publicKeyBase64: '',
  publicKeySha256: '',
  previousPublicKeySha256: '',
});

const router = express.Router();
const WORKER_DIR = path.resolve(__dirname, '../../worker');
const WORKER_BIN_DIR = path.join(WORKER_DIR, 'bin');
const BINARY_DIST_FILES = Object.freeze([
  'worker_mcp-linux-amd64',
  'worker_mcp-linux-arm64',
  'worker_mcp-linux-386',
  'worker_mcp-linux-armv7',
  'worker_mcp-darwin-amd64',
  'worker_mcp-darwin-arm64',
  'worker_mcp-windows-amd64.exe',
  'worker_mcp-windows-arm64.exe',
]);
const DIST_FILES = BINARY_DIST_FILES;

const enrollmentLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
});

function publicBaseUrl(req: Request) {
  // Public installer remains signed-release gated; prefer explicit origin over Host.
  if (process.env.MCP_PUBLIC_BASE_URL) {
    const value = new URL(process.env.MCP_PUBLIC_BASE_URL);
    if (value.username || value.password || value.pathname !== '/' || value.search || value.hash)
      throw new Error('Invalid configured MCP public origin.');
    return value.origin;
  }
  const value = `${req.protocol}://${req.get('host')}`;
  const parsed = new URL(value);
  if (!['http:', 'https:'].includes(parsed.protocol))
    throw new Error('Unsupported installer origin.');
  return parsed.origin;
}

function shellSingleQuote(value: string) {
  return `'${String(value).replace(/'/g, `'"'"'`)}'`;
}

type SystemdPaths = Readonly<{ binary: string; unit: string }>;
const SYSTEMD_PATHS: SystemdPaths = Object.freeze({
  binary: '/usr/local/sbin/worker_mcp',
  unit: '/etc/systemd/system/worker_mcp.service',
});

function unixInstallerScript(
  baseUrl: string,
  expectedOS: string,
  approved: ApprovedWorkerRelease = APPROVED_WORKER_RELEASE,
  // Test callers may generate a disposable script; HTTP routes use fixed paths.
  systemdPaths: SystemdPaths = SYSTEMD_PATHS,
  githubReleasePath = '',
) {
  const base = shellSingleQuote(baseUrl);
  const githubPath = shellSingleQuote(githubReleasePath);
  const osName = shellSingleQuote(expectedOS);
  const pinnedVersion = shellSingleQuote(approved.version);
  const pinnedCommit = shellSingleQuote(approved.commit);
  const pinnedKey = shellSingleQuote(approved.publicKeyBase64);
  const pinnedKeySha256 = shellSingleQuote(approved.publicKeySha256);
  const previousKey = shellSingleQuote(approved.previousPublicKeySha256 || '');
  const serviceBinary = shellSingleQuote(systemdPaths.binary);
  const serviceUnit = shellSingleQuote(systemdPaths.unit);
  return `#!/bin/sh
set -eu

BASE_URL=${base}
GITHUB_RELEASE_PATH=${githubPath}
EXPECTED_OS=${osName}
PINNED_VERSION=${pinnedVersion}
PINNED_COMMIT=${pinnedCommit}
PINNED_PUBLIC_KEY_B64=${pinnedKey}
PINNED_PUBLIC_KEY_SHA256=${pinnedKeySha256}
PINNED_PREVIOUS_KEY_SHA256=${previousKey}
INSTALL_ROOT="${'${MCP_WORKER_WORKER_INSTALL_ROOT:-$HOME/.local/share/worker_mcp}'}"
BIN_DIR="${'${MCP_WORKER_WORKER_BIN_DIR:-$HOME/.local/bin}'}"
WORKER_HOME="${'${MCP_WORKER_WORKER_HOME:-$HOME/.worker_mcp}'}"
SYSTEM_BIN=${serviceBinary}
SERVICE_UNIT=${serviceUnit}
TARGET="$INSTALL_ROOT/current"
WORKER_MCP="$TARGET/worker_mcp"
TMP="$(mktemp -d)"
LOCK=""
INSTALL_TXN_ACTIVE=0
cleanup() {
  status=$?
  trap - EXIT
  keep_recovery=0
  if [ "$INSTALL_TXN_ACTIVE" = 1 ]; then
    if ! rollback_systemd; then
      keep_recovery=1
      echo "[worker_mcp] CRITICAL: restore incomplete; recovery copies preserved at $TMP" >&2
    fi
    [ "$status" -ne 0 ] || status=1
  fi
  if [ "$keep_recovery" = 0 ]; then rm -rf "$TMP"; fi
  if [ -n "$LOCK" ]; then rmdir "$LOCK" 2>/dev/null || true; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
ACTION="${'${MCP_WORKER_WORKER_ACTION:-install}'}"
SERVICE="${'${MCP_WORKER_WORKER_SYSTEMD:-0}'}"
if [ "${'${MCP_WORKER_WORKER_SKIP_SERVICE:-0}'}" = 1 ]; then SERVICE=0; fi
case "$SERVICE" in 0|1) ;; *) echo "[worker_mcp] invalid service mode" >&2; exit 1;; esac
case "$ACTION" in install|rollback) ;; *) echo "[worker_mcp] invalid action" >&2; exit 1;; esac
if [ -f "$WORKER_HOME/service-mode" ] && [ "$(cat "$WORKER_HOME/service-mode")" = systemd ] && [ "$SERVICE" != 1 ]; then
  echo "[worker_mcp] managed service detected; use explicit systemd maintenance, not manual installer." >&2; exit 1
fi
if [ "$ACTION" = rollback ] && [ "$SERVICE" = 1 ]; then
  echo "[worker_mcp] manual rollback is not supported for systemd; use administrative recovery." >&2; exit 1
fi

need() { command -v "$1" >/dev/null 2>&1 || { echo "[worker_mcp] missing required command: $1" >&2; exit 1; }; }
need curl
need uname
need id
need openssl
# Signed artifacts cannot be fetched over insecure public HTTP or via a
# redirect that downgrades HTTPS; allow HTTP only for loopback test fixtures.
case "$BASE_URL" in
  https://*)
    printf '%s' "$BASE_URL" | grep -Eq '^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?$' || {
      echo "[worker_mcp] invalid HTTPS release origin" >&2; exit 1;
    }
    DOWNLOAD_SCHEME=https ;;
  *)
    if printf '%s' "$BASE_URL" | grep -Eq '^http://(127[.]0[.]0[.]1|localhost):[0-9]{1,5}$'; then
      DOWNLOAD_SCHEME=http
    else
      echo "[worker_mcp] HTTPS release origin required" >&2; exit 1
    fi ;;
esac
if [ -n "$GITHUB_RELEASE_PATH" ]; then
  [ "$BASE_URL" = https://github.com ] &&
    [ "$GITHUB_RELEASE_PATH" = "/mathew15064/mcp_worker/releases/download/v$PINNED_VERSION" ] || {
    echo "[worker_mcp] unapproved GitHub release URL" >&2; exit 1;
  }
fi
download_release_file() {
  if [ -n "$GITHUB_RELEASE_PATH" ]; then
    # GitHub redirects release assets to HTTPS object storage; all bytes remain RSA-verified.
    curl -fsSL --max-redirs 5 --proto '=https' --proto-redir '=https' "$BASE_URL$GITHUB_RELEASE_PATH/$1" -o "$2"
  else
    curl -fsSL --max-redirs 0 --proto "=$DOWNLOAD_SCHEME" --proto-redir "=$DOWNLOAD_SCHEME" "$BASE_URL/worker/dist/$1" -o "$2"
  fi
}
[ -n "$PINNED_VERSION" ] && [ -n "$PINNED_COMMIT" ] && [ -n "$PINNED_PUBLIC_KEY_B64" ] && [ -n "$PINNED_PUBLIC_KEY_SHA256" ] || {
  echo "[worker_mcp] signed release not approved" >&2; exit 1;
}
case "$PINNED_VERSION" in *[!0-9.]*|'') echo "[worker_mcp] invalid release version" >&2; exit 1;; esac
case "$PINNED_COMMIT" in *[!0-9a-f]*|'') echo "[worker_mcp] invalid release commit" >&2; exit 1;; esac
if [ -n "$PINNED_PREVIOUS_KEY_SHA256" ]; then
  printf '%s' "$PINNED_PREVIOUS_KEY_SHA256" | grep -Eq '^[0-9a-f]{64}$' || { echo "[worker_mcp] invalid prior trust root" >&2; exit 1; }
fi
printf '%s\n' "$PINNED_VERSION" | grep -Eq '^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$' ||
  { echo "[worker_mcp] invalid semantic version" >&2; exit 1; }
COMMIT_LEN="$(printf '%s' "$PINNED_COMMIT" | wc -c | tr -d ' ')"
[ "$COMMIT_LEN" -eq 40 ] || { echo "[worker_mcp] invalid release commit length" >&2; exit 1; }
if [ "$ACTION" = rollback ]; then
  echo "[worker_mcp] manual rollback prohibited; explicitly approve a signed release" >&2
  exit 1
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_RAW="$(uname -m)"
if [ "$OS" != "$EXPECTED_OS" ]; then
  echo "[worker_mcp] this installer is for $EXPECTED_OS; detected $OS." >&2
  exit 1
fi
[ "$SERVICE" = 0 ] || [ "$OS" = linux ] || {
  echo "[worker_mcp] systemd service mode requires Linux" >&2; exit 1;
}
case "$OS:$ARCH_RAW" in
  linux:x86_64|linux:amd64|darwin:x86_64|darwin:amd64) ARCH="amd64" ;;
  linux:aarch64|linux:arm64|darwin:aarch64|darwin:arm64) ARCH="arm64" ;;
  linux:i386|linux:i486|linux:i586|linux:i686) ARCH="386" ;;
  linux:armv7l|linux:armv7*) ARCH="armv7" ;;
  *) echo "[worker_mcp] unsupported platform: $OS/$ARCH_RAW" >&2; exit 1 ;;
esac
FILE="worker_mcp-$OS-$ARCH"

mkdir -p "$INSTALL_ROOT" "$BIN_DIR"
if [ -L "$INSTALL_ROOT" ] || [ -L "$TARGET" ] || [ -L "$WORKER_MCP" ] || [ -L "$WORKER_HOME" ] || [ -L "$INSTALL_ROOT/previous" ]; then
  echo "[worker_mcp] symlink installation refused" >&2; exit 1
fi
if [ -f "$WORKER_HOME/install-root" ] && [ "$(cat "$WORKER_HOME/install-root")" != "$INSTALL_ROOT" ]; then
  echo "[worker_mcp] existing identity belongs to a different install root" >&2; exit 1
fi
if [ -z "$GITHUB_RELEASE_PATH" ] && [ -f "$WORKER_HOME/default-server" ] && [ "$(cat "$WORKER_HOME/default-server")" != "$BASE_URL" ]; then
  echo "[worker_mcp] existing installation belongs to a different server" >&2; exit 1
fi
mkdir "$INSTALL_ROOT/.install-lock" || { echo "[worker_mcp] installer already running or stale lock; inspect before removal" >&2; exit 1; }
LOCK="$INSTALL_ROOT/.install-lock"
PREVIOUS="$INSTALL_ROOT/previous"
printf '%s' "$PINNED_PUBLIC_KEY_B64" | openssl base64 -d -A > "$TMP/release-key.pem"
openssl rsa -pubin -in "$TMP/release-key.pem" -noout >/dev/null 2>&1 || {
  echo "[worker_mcp] invalid pinned RSA public key" >&2; exit 1;
}
openssl pkey -pubin -in "$TMP/release-key.pem" -outform DER -out "$TMP/release-key.der" 2>/dev/null || exit 1
PINNED_KEY_SHA256="$(openssl dgst -sha256 "$TMP/release-key.der" | awk '{print $NF}')"
printf '%s' "$PINNED_PUBLIC_KEY_SHA256" | grep -Eq '^[0-9a-f]{64}$' &&
  [ "$PINNED_KEY_SHA256" = "$PINNED_PUBLIC_KEY_SHA256" ] || {
  echo "[worker_mcp] pinned RSA SPKI fingerprint mismatch" >&2; exit 1;
}
download_release_file SHA256SUMS "$TMP/SHA256SUMS"
download_release_file SHA256SUMS.sig "$TMP/SHA256SUMS.sig"
openssl dgst -sha256 -verify "$TMP/release-key.pem" -signature "$TMP/SHA256SUMS.sig" "$TMP/SHA256SUMS" >/dev/null || {
  echo "[worker_mcp] signature verification failed" >&2; exit 1;
}
# Signed release must contain exactly the canonical, sorted nine-entry inventory.
[ "$(wc -l < "$TMP/SHA256SUMS" | tr -d ' ')" = 9 ] &&
LC_ALL=C awk '
  BEGIN { split("worker_mcp-darwin-amd64 worker_mcp-darwin-arm64 worker_mcp-linux-386 worker_mcp-linux-amd64 worker_mcp-linux-arm64 worker_mcp-linux-armv7 worker_mcp-windows-amd64.exe worker_mcp-windows-arm64.exe WORKER_RELEASE", names, " ") }
  {
    digest=substr($0,1,64)
    if (NR>9 || length($0)!=66+length(names[NR]) ||
        length(digest)!=64 || digest ~ /[^0-9a-f]/ ||
        substr($0,65,2)!="  " || substr($0,67)!=names[NR]) exit 1
  }
  END { if (NR!=9) exit 1 }
' "$TMP/SHA256SUMS" || {
  echo "[worker_mcp] signed checksum inventory is not canonical" >&2; exit 1;
}
RELEASE_MANIFEST_SHA256="$(openssl dgst -sha256 "$TMP/SHA256SUMS" | awk '{print $NF}')"
manifest_hash() {
  awk -v file="$1" '
    $2 == file { count++; value=$1 }
    END {
      if (count != 1 || length(value) != 64 || value ~ /[^0-9a-fA-F]/) exit 1
      print tolower(value)
    }' "$TMP/SHA256SUMS"
}
RELEASE_HASH="$(manifest_hash WORKER_RELEASE)" || { echo "[worker_mcp] missing or duplicate release checksum" >&2; exit 1; }
download_release_file WORKER_RELEASE "$TMP/WORKER_RELEASE"
ACTUAL_RELEASE="$(openssl dgst -sha256 "$TMP/WORKER_RELEASE" | awk '{print $NF}')"
[ "$ACTUAL_RELEASE" = "$RELEASE_HASH" ] || { echo "[worker_mcp] release metadata checksum failed" >&2; exit 1; }
# Signed checksums bind bytes; enforce canonical metadata including LF and EOF.
printf 'version=%s\ncommit=%s\n' "$PINNED_VERSION" "$PINNED_COMMIT" > "$TMP/expected-release"
cmp -s "$TMP/expected-release" "$TMP/WORKER_RELEASE" || {
  echo "[worker_mcp] signed release metadata bytes mismatch" >&2; exit 1;
}
RECORDED_VERSION="$WORKER_HOME/release-version"
RECORDED_COMMIT="$WORKER_HOME/release-commit"
RECORDED_KEY="$WORKER_HOME/release-key-sha256"
RECORDED_MANIFEST="$WORKER_HOME/release-manifest-sha256"
OLD_VERSION=''
OLD_COMMIT=''
if [ -f "$WORKER_MCP" ] && [ ! -f "$RECORDED_VERSION" ]; then
  echo "[worker_mcp] existing runtime lacks verified release record" >&2; exit 1
fi
if [ -e "$RECORDED_VERSION" ] || [ -e "$RECORDED_COMMIT" ] || [ -e "$RECORDED_KEY" ] || [ -e "$RECORDED_MANIFEST" ]; then
  [ -f "$RECORDED_VERSION" ] && [ -f "$RECORDED_COMMIT" ] && [ -f "$RECORDED_KEY" ] && [ -f "$RECORDED_MANIFEST" ] &&
    [ ! -L "$RECORDED_VERSION" ] && [ ! -L "$RECORDED_COMMIT" ] && [ ! -L "$RECORDED_KEY" ] && [ ! -L "$RECORDED_MANIFEST" ] || {
    echo "[worker_mcp] incomplete or unsafe release record" >&2; exit 1;
  }
  OLD_VERSION="$(cat "$RECORDED_VERSION")"
  OLD_COMMIT="$(cat "$RECORDED_COMMIT")"
  OLD_KEY_SHA256="$(cat "$RECORDED_KEY")"
  OLD_MANIFEST_SHA256="$(cat "$RECORDED_MANIFEST")"
  printf '%s' "$OLD_KEY_SHA256" | grep -Eq '^[0-9a-f]{64}$' || { echo "[worker_mcp] invalid recorded trust root" >&2; exit 1; }
  printf '%s' "$OLD_MANIFEST_SHA256" | grep -Eq '^[0-9a-f]{64}$' || { echo "[worker_mcp] invalid recorded manifest" >&2; exit 1; }
  if [ "$OLD_KEY_SHA256" != "$PINNED_KEY_SHA256" ]; then
    [ "$PINNED_PREVIOUS_KEY_SHA256" = "$OLD_KEY_SHA256" ] && [ "$OLD_VERSION" != "$PINNED_VERSION" ] || {
      echo "[worker_mcp] unapproved signing trust-root replacement" >&2; exit 1;
    }
  fi
  # Compare canonical decimal components as text, not awk floating-point numbers:
  # huge semver components must not round together and allow a downgrade.
  awk -v old="$OLD_VERSION" -v new="$PINNED_VERSION" 'BEGIN {
    if (old !~ /^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$/ || new !~ /^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$/) exit 1
    split(old,a,"."); split(new,b,".")
    for (i=1;i<=3;i++) {
      if (length(b[i])<length(a[i])) exit 1
      if (length(b[i])>length(a[i])) exit 0
      if (("v" b[i])<("v" a[i])) exit 1
      if (("v" b[i])>("v" a[i])) exit 0
    }
  }' || { echo "[worker_mcp] signed release rollback rejected" >&2; exit 1; }
  if [ "$OLD_VERSION" = "$PINNED_VERSION" ]; then
    [ "$OLD_COMMIT" = "$PINNED_COMMIT" ] && [ "$OLD_MANIFEST_SHA256" = "$RELEASE_MANIFEST_SHA256" ] || {
      echo "[worker_mcp] release version reused for a different commit or manifest" >&2; exit 1;
    }
  fi
fi
download_release_file "$FILE" "$TMP/worker_mcp"
EXPECTED="$(manifest_hash "$FILE")" || { echo "[worker_mcp] missing or duplicate binary checksum" >&2; exit 1; }
if [ -z "$EXPECTED" ]; then
  echo "[worker_mcp] checksum manifest does not contain $FILE." >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "$TMP/worker_mcp" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "$TMP/worker_mcp" | awk '{print $1}')"
elif command -v openssl >/dev/null 2>&1; then
  ACTUAL="$(openssl dgst -sha256 "$TMP/worker_mcp" | awk '{print $NF}')"
else
  echo "[worker_mcp] sha256sum, shasum, or openssl is required for download verification." >&2
  exit 1
fi
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "[worker_mcp] checksum verification failed for $FILE." >&2
  exit 1
fi
chmod 0755 "$TMP/worker_mcp"
# Match the executed binary identity to signed release metadata before replacing anything.
VERSION_OUTPUT="$("$TMP/worker_mcp" version)" || { echo "[worker_mcp] binary version command failed" >&2; exit 1; }
case "$VERSION_OUTPUT" in
  "worker_mcp $PINNED_VERSION commit=$PINNED_COMMIT runtime="*) ;;
  *) echo "[worker_mcp] binary version/commit mismatch" >&2; exit 1;;
esac
[ "$(printf '%s\n' "$VERSION_OUTPUT" | wc -l | tr -d ' ')" = 1 ] || {
  echo "[worker_mcp] unexpected binary version output" >&2; exit 1;
}

SERVICE_ACTIVE=0
if [ "$OS" = linux ] && [ "$SERVICE" = 1 ]; then
  need systemctl
  if [ "$(id -u)" -ne 0 ]; then need sudo; sudo -n true >/dev/null 2>&1 || { echo "[worker_mcp] systemd requires passwordless sudo" >&2; exit 1; }; fi
  if systemctl cat worker_mcp.service >/dev/null 2>&1; then
    [ -f "$WORKER_HOME/service-mode" ] && [ "$(cat "$WORKER_HOME/service-mode")" = systemd ] || { echo "[worker_mcp] existing systemd unit belongs to another installation" >&2; exit 1; }
  fi
  if systemctl is-active --quiet worker_mcp.service 2>/dev/null; then
    [ -f "$WORKER_HOME/service-mode" ] && [ "$(cat "$WORKER_HOME/service-mode")" = systemd ] || { echo "[worker_mcp] another system service is active; refusing" >&2; exit 1; }
    SERVICE_ACTIVE=1
  fi
fi

if [ -e "$BIN_DIR/mcp_worker" ] || [ -L "$BIN_DIR/mcp_worker" ]; then
  [ -L "$BIN_DIR/mcp_worker" ] && [ "$(readlink "$BIN_DIR/mcp_worker")" = "$WORKER_MCP" ] || {
    echo "[worker_mcp] unrelated CLI path exists: $BIN_DIR/mcp_worker" >&2; exit 1;
  }
fi
if [ -e "$BIN_DIR/worker_mcp" ] || [ -L "$BIN_DIR/worker_mcp" ]; then
  [ -L "$BIN_DIR/worker_mcp" ] && [ "$(readlink "$BIN_DIR/worker_mcp")" = "$WORKER_MCP" ] || {
    echo "[worker_mcp] unrelated CLI path exists: $BIN_DIR/worker_mcp" >&2; exit 1;
  }
fi
if [ "$SERVICE" = 1 ] && [ -f "$WORKER_MCP" ] && [ -f "$SYSTEM_BIN" ] &&
  [ -f "$SERVICE_UNIT" ] && [ "$OLD_VERSION" = "$PINNED_VERSION" ] &&
  [ "$OLD_COMMIT" = "$PINNED_COMMIT" ] &&
  [ "$OLD_MANIFEST_SHA256" = "$RELEASE_MANIFEST_SHA256" ] &&
  [ -f "$WORKER_HOME/service-mode" ] &&
  [ "$(cat "$WORKER_HOME/service-mode")" = systemd ] &&
  cmp -s "$WORKER_MCP" "$TMP/worker_mcp" && cmp -s "$SYSTEM_BIN" "$WORKER_MCP" &&
  { [ ! -f "$WORKER_HOME/state.json" ] || [ "$SERVICE_ACTIVE" -eq 1 ]; }; then
  echo "[worker_mcp] managed release already current; verified service retained"
  exit 0
fi
if [ "$SERVICE" = 0 ] && [ "$ACTION" = install ] && [ -f "$WORKER_MCP" ] && cmp -s "$WORKER_MCP" "$TMP/worker_mcp"; then
  [ "$OLD_VERSION" = "$PINNED_VERSION" ] && [ "$OLD_COMMIT" = "$PINNED_COMMIT" ] || {
    echo "[worker_mcp] identical binary with different release identity" >&2; exit 1;
  }
  echo "[worker_mcp] runtime already current; identity and rollback retained"
  exit 0
fi
# Prepare a compensating transaction before touching a managed service.
# Production paths are fixed at script generation; test scripts can use a
# disposable path pair without contacting a real systemd instance.
if [ "$OS" = linux ] && [ "$SERVICE" = 1 ]; then
  RUN_USER="$(id -un)"
  RUN_GROUP="$(id -gn)"
  RUN_HOME="$HOME"
  if [ "$(id -u)" -eq 0 ]; then
    root_cmd() { "$@"; }
  else
    need sudo
    sudo -n true >/dev/null 2>&1 || { echo "[worker_mcp] root or passwordless sudo required" >&2; exit 1; }
    root_cmd() { sudo -n "$@"; }
  fi
  [ ! -L "$SYSTEM_BIN" ] && [ ! -L "$SERVICE_UNIT" ] || {
    echo "[worker_mcp] symlinked managed service path refused" >&2; exit 1;
  }
  if systemctl cat worker_mcp.service >/dev/null 2>&1 &&
    { [ ! -f "$SYSTEM_BIN" ] || [ ! -f "$SERVICE_UNIT" ]; }; then
    echo "[worker_mcp] systemd unit exists without verified managed files" >&2; exit 1
  fi
  if [ -e "$SYSTEM_BIN" ] || [ -e "$SERVICE_UNIT" ]; then
    [ -f "$SYSTEM_BIN" ] && [ -f "$SERVICE_UNIT" ] && [ -f "$WORKER_MCP" ] &&
      [ -f "$WORKER_HOME/service-mode" ] && [ "$(cat "$WORKER_HOME/service-mode")" = systemd ] &&
      cmp -s "$SYSTEM_BIN" "$WORKER_MCP" &&
      grep -Fqx "ExecStart=$SYSTEM_BIN run" "$SERVICE_UNIT" || {
      echo "[worker_mcp] existing unit or service binary is not verified as managed" >&2; exit 1;
    }
  fi
  mkdir -p "$TMP/saved-state"
  for RECORD in default-server install-root bin-path service-mode release-version release-commit release-key-sha256 release-manifest-sha256 release-public-key.pem; do
    if [ -e "$WORKER_HOME/$RECORD" ] || [ -L "$WORKER_HOME/$RECORD" ]; then
      [ -f "$WORKER_HOME/$RECORD" ] && [ ! -L "$WORKER_HOME/$RECORD" ] || {
        echo "[worker_mcp] unsafe managed release record: $RECORD" >&2; exit 1;
      }
      cp -p "$WORKER_HOME/$RECORD" "$TMP/saved-state/$RECORD"
    fi
  done
  SYSTEM_BIN_NEXT=''
  mkdir -p "$TMP/saved-previous"
  for RECORD in worker_mcp SHA256SUMS; do
    if [ -e "$PREVIOUS/$RECORD" ] || [ -L "$PREVIOUS/$RECORD" ]; then
      [ -f "$PREVIOUS/$RECORD" ] && [ ! -L "$PREVIOUS/$RECORD" ] || {
        echo "[worker_mcp] unsafe previous-release record" >&2; exit 1;
      }
      cp -p "$PREVIOUS/$RECORD" "$TMP/saved-previous/$RECORD"
    fi
  done
  HAD_SERVICE_BIN=0
  HAD_SERVICE_UNIT=0
  WAS_ENABLED=0
  if [ -f "$SYSTEM_BIN" ]; then
    root_cmd cp "$SYSTEM_BIN" "$TMP/old-system-bin"
    HAD_SERVICE_BIN=1
  fi
  if [ -f "$SERVICE_UNIT" ]; then
    root_cmd cp "$SERVICE_UNIT" "$TMP/old-service-unit"
    HAD_SERVICE_UNIT=1
  fi
  if systemctl is-enabled --quiet worker_mcp.service 2>/dev/null; then WAS_ENABLED=1; fi

  SYSTEMD_VERSION="$(systemctl --version 2>/dev/null | awk 'NR==1 { print $2 }')"
  MEMORY_DIRECTIVE=MemoryLimit
  case "$SYSTEMD_VERSION" in
    ''|*[!0-9]*) ;;
    *) if [ "$SYSTEMD_VERSION" -ge 231 ]; then MEMORY_DIRECTIVE=MemoryMax; fi ;;
  esac
  cat > "$TMP/worker_mcp.service" <<UNIT
[Unit]
Description=mcp_worker System Task Daemon
After=network-online.target
Wants=network-online.target
# Do not exhaust the start limit if the machine reboots before first enrollment.
ConditionPathExists=$WORKER_HOME/state.json
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
User=$RUN_USER
Group=$RUN_GROUP
Environment="HOME=$RUN_HOME"
Environment="MCP_WORKER_WORKER_HOME=$WORKER_HOME"
ExecStart=$SYSTEM_BIN run
NoNewPrivileges=true
# Do not restart a Worker that deliberately exited after authorization revocation.
Restart=on-failure
RestartSec=5
TimeoutStopSec=10
$MEMORY_DIRECTIVE=512M
TasksMax=128

[Install]
WantedBy=multi-user.target
UNIT
  service_ready() {
    stable=0
    last_pid=''
    tries=0
    while [ "$tries" -lt 16 ]; do
      if root_cmd systemctl is-active --quiet worker_mcp.service; then
        pid="$(root_cmd systemctl show --property=MainPID --value worker_mcp.service)" || pid=''
        case "$pid" in
          ''|0|*[!0-9]*) stable=0 ;;
          *) if [ "$pid" = "$last_pid" ]; then stable=$((stable + 1)); else stable=1; fi
             last_pid="$pid"
             [ "$stable" -ge 5 ] && return 0 ;;
        esac
      else
        stable=0
      fi
      tries=$((tries + 1))
      sleep 0.25
    done
    return 1
  }
  rollback_systemd() {
    set +e
    restore_failed=0
    if systemctl cat worker_mcp.service >/dev/null 2>&1; then
      root_cmd systemctl stop worker_mcp.service >/dev/null 2>&1 || restore_failed=1
    fi
    if [ "$HAD_SERVICE_BIN" = 1 ]; then
      root_cmd install -m 0755 "$TMP/old-system-bin" "$SYSTEM_BIN" || restore_failed=1
    else
      root_cmd rm -f "$SYSTEM_BIN" || restore_failed=1
    fi
    if [ "$HAD_SERVICE_UNIT" = 1 ]; then
      root_cmd install -m 0644 "$TMP/old-service-unit" "$SERVICE_UNIT" || restore_failed=1
    else
      root_cmd rm -f "$SERVICE_UNIT" || restore_failed=1
    fi
    root_cmd systemctl daemon-reload || restore_failed=1
    if [ "$WAS_ENABLED" = 1 ]; then
      root_cmd systemctl enable worker_mcp.service >/dev/null || restore_failed=1
    elif systemctl is-enabled --quiet worker_mcp.service 2>/dev/null; then
      root_cmd systemctl disable worker_mcp.service >/dev/null || restore_failed=1
    fi
    if [ -f "$TMP/old" ]; then
      restore_next="$(mktemp "$TARGET/.worker_mcp.restore.XXXXXX")"
      cp "$TMP/old" "$restore_next" && chmod 0755 "$restore_next" &&
        mv -f "$restore_next" "$WORKER_MCP" || restore_failed=1
    else
      rm -f "$WORKER_MCP" || restore_failed=1
    fi
    for RECORD in worker_mcp SHA256SUMS; do
      if [ -f "$TMP/saved-previous/$RECORD" ]; then
        mkdir -p "$PREVIOUS" && cp -p "$TMP/saved-previous/$RECORD" "$PREVIOUS/$RECORD" || restore_failed=1
      else
        rm -f "$PREVIOUS/$RECORD" || restore_failed=1
      fi
    done
    for RECORD in default-server install-root bin-path service-mode release-version release-commit release-key-sha256 release-manifest-sha256 release-public-key.pem; do
      if [ -f "$TMP/saved-state/$RECORD" ]; then
        cp -p "$TMP/saved-state/$RECORD" "$WORKER_HOME/$RECORD" || restore_failed=1
      else
        rm -f "$WORKER_HOME/$RECORD" || restore_failed=1
      fi
    done
    if [ "$HAD_CLI_LINK" = 0 ]; then rm -f "$BIN_DIR/worker_mcp" || restore_failed=1; fi
    if [ "$HAD_ALIAS_LINK" = 0 ]; then rm -f "$BIN_DIR/mcp_worker" || restore_failed=1; fi
    if [ -n "$SYSTEM_BIN_NEXT" ]; then root_cmd rm -f "$SYSTEM_BIN_NEXT" || restore_failed=1; fi
    if [ "$SERVICE_ACTIVE" = 1 ]; then
      root_cmd systemctl start worker_mcp.service && service_ready || restore_failed=1
    else
      root_cmd systemctl stop worker_mcp.service >/dev/null 2>&1
    fi
    echo "[worker_mcp] managed service rollback attempted; previous signed state retained" >&2
    [ "$restore_failed" = 0 ]
  }
fi

WAS_RUNNING=0
if [ "$SERVICE_ACTIVE" -eq 0 ] && [ "$SERVICE" = 0 ]; then
  for INSTALLED in "$BIN_DIR/worker_mcp" "$WORKER_MCP"; do
    if [ -x "$INSTALLED" ]; then
      if "$INSTALLED" status 2>/dev/null | grep -q 'status: RUNNING'; then WAS_RUNNING=1; fi
      "$INSTALLED" stop >/dev/null
      break
    fi
  done
fi
mkdir -p "$TARGET"
# Retain the running binary until a verified replacement has been staged.
if [ -f "$WORKER_MCP" ]; then
  cp "$WORKER_MCP" "$TMP/old"
fi
if [ "$SERVICE" = 1 ]; then
  HAD_CLI_LINK=0
  HAD_ALIAS_LINK=0
  [ -L "$BIN_DIR/worker_mcp" ] && HAD_CLI_LINK=1
  [ -L "$BIN_DIR/mcp_worker" ] && HAD_ALIAS_LINK=1
  INSTALL_TXN_ACTIVE=1
fi
NEXT="$(mktemp "$TARGET/.worker_mcp.XXXXXX")"
cp "$TMP/worker_mcp" "$NEXT"
chmod 0755 "$NEXT"
mv -f "$NEXT" "$WORKER_MCP"
if [ "$SERVICE" = 0 ]; then
  ln -sfn "$TARGET/worker_mcp" "$BIN_DIR/worker_mcp"
  ln -sfn "$TARGET/worker_mcp" "$BIN_DIR/mcp_worker"
  mkdir -p "$WORKER_HOME"
  if [ -z "$GITHUB_RELEASE_PATH" ]; then
    [ -f "$WORKER_HOME/default-server" ] || printf '%s\n' "$BASE_URL" > "$WORKER_HOME/default-server"
  fi
  printf '%s\n' "$INSTALL_ROOT" > "$WORKER_HOME/install-root"
  printf '%s\n' "$BIN_DIR/worker_mcp" > "$WORKER_HOME/bin-path"
  chmod 0700 "$WORKER_HOME"
  [ ! -f "$WORKER_HOME/default-server" ] || chmod 0600 "$WORKER_HOME/default-server"
  chmod 0600 "$WORKER_HOME/install-root" "$WORKER_HOME/bin-path"
fi

echo "[worker_mcp] staged verified runtime: $BIN_DIR/worker_mcp ($OS/$ARCH)"

if [ "$OS" = linux ] && [ "$SERVICE" = 1 ]; then
  SYSTEM_BIN_NEXT="$(dirname "$SYSTEM_BIN")/.worker_mcp.next.$$"
  root_cmd install -m 0755 "$WORKER_MCP" "$SYSTEM_BIN_NEXT"
  root_cmd mv -f "$SYSTEM_BIN_NEXT" "$SYSTEM_BIN"
  root_cmd install -m 0644 "$TMP/worker_mcp.service" "$SERVICE_UNIT"
  root_cmd systemctl daemon-reload
  root_cmd systemctl enable worker_mcp.service >/dev/null
  if [ -f "$WORKER_HOME/state.json" ]; then
    if [ "$SERVICE_ACTIVE" -eq 1 ]; then
      root_cmd systemctl restart worker_mcp.service
    else
      root_cmd systemctl start worker_mcp.service
    fi
    service_ready || {
      echo "[worker_mcp] replacement failed readiness; restoring previous service" >&2
      exit 1
    }
    echo "[worker_mcp] systemd service enabled and sustained active PID verified"
  else
    echo "[worker_mcp] systemd service installed; enroll first with: worker_mcp login"
  fi
fi

if [ "$OS" = linux ] && [ "$SERVICE" = 1 ]; then
  ln -sfn "$TARGET/worker_mcp" "$BIN_DIR/worker_mcp"
  ln -sfn "$TARGET/worker_mcp" "$BIN_DIR/mcp_worker"
  mkdir -p "$WORKER_HOME"
  if [ -z "$GITHUB_RELEASE_PATH" ]; then
    [ -f "$WORKER_HOME/default-server" ] || printf '%s\n' "$BASE_URL" > "$WORKER_HOME/default-server"
  fi
  printf '%s\n' "$INSTALL_ROOT" > "$WORKER_HOME/install-root"
  printf '%s\n' "$BIN_DIR/worker_mcp" > "$WORKER_HOME/bin-path"
  printf '%s\n' systemd > "$WORKER_HOME/service-mode"
  chmod 0700 "$WORKER_HOME"
  [ ! -f "$WORKER_HOME/default-server" ] || chmod 0600 "$WORKER_HOME/default-server"
  chmod 0600 "$WORKER_HOME/install-root" "$WORKER_HOME/bin-path" "$WORKER_HOME/service-mode"
fi

# Manual installs restore the prior running state and fail back on connection failure.
if [ "$SERVICE" = 0 ] && [ "$WAS_RUNNING" = 1 ]; then
  if ! "$WORKER_MCP" start; then
    "$WORKER_MCP" stop >/dev/null 2>&1 || true
    if [ -f "$TMP/old" ]; then
      NEXT="$(mktemp "$TARGET/.worker_mcp.XXXXXX")"
      cp "$TMP/old" "$NEXT"
      chmod 0755 "$NEXT"
      mv -f "$NEXT" "$WORKER_MCP"
      "$WORKER_MCP" start || true
    fi
    echo "[worker_mcp] replacement failed; previous binary restored when available" >&2
    exit 1
  fi
fi
if [ -f "$TMP/old" ]; then
  mkdir -p "$PREVIOUS"
  NEXT="$(mktemp "$PREVIOUS/.worker_mcp.XXXXXX")"
  cp "$TMP/old" "$NEXT"
  chmod 0755 "$NEXT"
  mv -f "$NEXT" "$PREVIOUS/worker_mcp"
  if command -v sha256sum >/dev/null 2>&1; then OLD_HASH="$(sha256sum "$PREVIOUS/worker_mcp" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then OLD_HASH="$(shasum -a 256 "$PREVIOUS/worker_mcp" | awk '{print $1}')"
  else OLD_HASH="$(openssl dgst -sha256 "$PREVIOUS/worker_mcp" | awk '{print $NF}')"; fi
  printf '%s  %s\n' "$OLD_HASH" "$FILE" > "$PREVIOUS/SHA256SUMS"
fi

printf '%s\\n' "$PINNED_VERSION" > "$WORKER_HOME/release-version"
printf '%s\\n' "$PINNED_COMMIT" > "$WORKER_HOME/release-commit"
printf '%s\\n' "$PINNED_KEY_SHA256" > "$WORKER_HOME/release-key-sha256"
printf '%s\\n' "$RELEASE_MANIFEST_SHA256" > "$WORKER_HOME/release-manifest-sha256"
[ ! -L "$WORKER_HOME/release-public-key.pem" ] || { echo "[worker_mcp] unsafe stored public key" >&2; exit 1; }
KEY_NEXT="$(mktemp "$WORKER_HOME/.release-key.XXXXXX")"
cp "$TMP/release-key.pem" "$KEY_NEXT"
chmod 0600 "$KEY_NEXT"
mv -f "$KEY_NEXT" "$WORKER_HOME/release-public-key.pem"
chmod 0600 "$WORKER_HOME/release-version" "$WORKER_HOME/release-commit" "$WORKER_HOME/release-key-sha256" "$WORKER_HOME/release-manifest-sha256"
# A failed managed upgrade may still be compensating until all signed records
# have been written. Only here does the new service become the accepted state.
INSTALL_TXN_ACTIVE=0

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "[worker_mcp] add $BIN_DIR to PATH if needed." ;;
esac
if [ -f "$WORKER_HOME/state.json" ]; then
  if [ "$OS" = linux ] && [ "$SERVICE" = 1 ]; then
    echo "[worker_mcp] existing identity preserved; service: worker_mcp.service"
  else
    echo "[worker_mcp] existing identity preserved; next: worker_mcp start"
  fi
else
  echo "[worker_mcp] next: worker_mcp login"
fi
`;
}

function installerScript(
  baseUrl: string,
  approved?: ApprovedWorkerRelease,
  systemdPaths?: SystemdPaths,
) {
  return unixInstallerScript(baseUrl, 'linux', approved, systemdPaths);
}
function macInstallerScript(baseUrl: string, approved?: ApprovedWorkerRelease) {
  return unixInstallerScript(baseUrl, 'darwin', approved);
}
// Offline/private RC only. These are deliberately not mounted on public server routes.
function githubLinuxInstallerScript(approved: ApprovedWorkerRelease = APPROVED_WORKER_RELEASE) {
  return unixInstallerScript(
    'https://github.com',
    'linux',
    approved,
    SYSTEMD_PATHS,
    `/mathew15064/mcp_worker/releases/download/v${approved.version}`,
  );
}
function githubMacInstallerScript(approved: ApprovedWorkerRelease = APPROVED_WORKER_RELEASE) {
  return unixInstallerScript(
    'https://github.com',
    'darwin',
    approved,
    SYSTEMD_PATHS,
    `/mathew15064/mcp_worker/releases/download/v${approved.version}`,
  );
}
function githubWindowsInstallerScript(approved: ApprovedWorkerRelease = APPROVED_WORKER_RELEASE) {
  return windowsInstallerPayloadScript(
    'https://github.com',
    approved,
    `/mathew15064/mcp_worker/releases/download/v${approved.version}`,
  );
}
function powershellSingleQuote(value: string) {
  return `'${String(value).replace(/'/g, "''")}'`;
}
// No unsigned second-stage PowerShell downloader.
function windowsInstallerScript(baseUrl: string, approved?: ApprovedWorkerRelease) {
  return windowsInstallerPayloadScript(baseUrl, approved);
}

function windowsInstallerPayloadScript(
  baseUrl: string,
  approved: ApprovedWorkerRelease = APPROVED_WORKER_RELEASE,
  githubReleasePath = '',
) {
  const base = powershellSingleQuote(baseUrl);
  const githubPath = powershellSingleQuote(githubReleasePath);
  const pinnedVersion = powershellSingleQuote(approved.version);
  const pinnedCommit = powershellSingleQuote(approved.commit);
  const pinnedKey = powershellSingleQuote(approved.publicKeyBase64);
  const pinnedKeySha256 = powershellSingleQuote(approved.publicKeySha256);
  const previousKey = powershellSingleQuote(approved.previousPublicKeySha256 || '');
  // Preserve the no-redirect legacy installer contract; GitHub assets use HTTPS-only redirects.
  const download = (name: string, dest: string) =>
    githubReleasePath
      ? `  DownloadReleaseAsset ${name} ${dest}`
      : `  Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Uri "$BaseUrl/worker/dist/${name}" -OutFile ${dest}`;
  const githubDownloader = githubReleasePath
    ? `# GitHub release assets redirect to signed HTTPS object storage. No HTTP downgrade.
function DownloadReleaseAsset([string]$Name, [string]$Destination) {
  Add-Type -AssemblyName System.Net.Http
  $Handler = New-Object System.Net.Http.HttpClientHandler
  $Handler.AllowAutoRedirect = $false
  $Client = New-Object System.Net.Http.HttpClient($Handler)
  try {
    $Uri = [Uri]("$AssetRoot/$Name")
    for ($Hop = 0; $Hop -le 5; $Hop++) {
      if ($Uri.Scheme -cne 'https') { throw 'Release redirect to plaintext HTTP refused' }
      $Response = $Client.GetAsync($Uri).GetAwaiter().GetResult()
      try {
        if ([int]$Response.StatusCode -in @(301,302,303,307,308)) {
          $Location = $Response.Headers.Location
          if (-not $Location) { throw 'Missing release redirect destination' }
          $Uri = [Uri]::new($Uri, $Location)
          continue
        }
        if (-not $Response.IsSuccessStatusCode) { throw "Release asset HTTP $([int]$Response.StatusCode)" }
        $Bytes = $Response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if ($Bytes.Length -gt 150MB) { throw 'Oversized release artifact' }
        [IO.File]::WriteAllBytes($Destination, $Bytes)
        return
      } finally { $Response.Dispose() }
    }
    throw 'Too many release redirects'
  } finally {
    $Client.Dispose()
    $Handler.Dispose()
  }
}
`
    : '';
  return `$ErrorActionPreference = 'Stop'
$BaseUrl = ${base}
$GithubReleasePath = ${githubPath}
$AssetRoot = if ($GithubReleasePath) { "$BaseUrl$GithubReleasePath" } else { "$BaseUrl/worker/dist" }
if ($GithubReleasePath -and ($BaseUrl -cne 'https://github.com' -or $GithubReleasePath -cne "/mathew15064/mcp_worker/releases/download/v${approved.version}")) { throw 'Unapproved GitHub release URL' }
$PinnedVersion = ${pinnedVersion}
$PinnedCommit = ${pinnedCommit}
$PinnedPublicKeyB64 = ${pinnedKey}
$PinnedPublicKeySha256 = ${pinnedKeySha256}
$PinnedPreviousKeySha256 = ${previousKey}
if (-not $PinnedVersion -or -not $PinnedCommit -or -not $PinnedPublicKeyB64 -or -not $PinnedPublicKeySha256) { throw 'Signed release not approved' }
# The only HTTP exception is a locally bound, disposable verification fixture.
if ($BaseUrl -cnotmatch '^https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?$' -and $BaseUrl -cnotmatch '^http://(127\\.0\\.0\\.1|localhost):[0-9]{1,5}$') { throw 'HTTPS release origin required' }
if ($PinnedVersion -cnotmatch '^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$' -or $PinnedCommit -cnotmatch '^[0-9a-f]{40}$') { throw 'Invalid release pin' }
if ($PinnedPreviousKeySha256 -and $PinnedPreviousKeySha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid prior trust root' }
Get-Command openssl -ErrorAction Stop | Out-Null
$InstallRoot = if ($env:MCP_WORKER_WORKER_INSTALL_ROOT) { $env:MCP_WORKER_WORKER_INSTALL_ROOT } else { Join-Path $env:LOCALAPPDATA 'BotReportWorker' }
$Target = Join-Path $InstallRoot 'current'
$Previous = Join-Path $InstallRoot 'previous'
$Action = if ($env:MCP_WORKER_WORKER_ACTION) { $env:MCP_WORKER_WORKER_ACTION } else { 'install' }
if ($Action -notin @('install','rollback')) { throw 'Invalid installer action' }
if ($Action -eq 'rollback') { throw 'Manual rollback prohibited; explicitly approve signed release' }
$WorkerHome = if ($env:MCP_WORKER_WORKER_HOME) { $env:MCP_WORKER_WORKER_HOME } else { Join-Path $HOME '.worker_mcp' }
$Tmp = Join-Path ([IO.Path]::GetTempPath()) ('worker_mcp-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
$Lock = Join-Path $InstallRoot '.install-lock'
$LockOwned = $false
${githubDownloader}try {
  New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null
  foreach ($Path in @($InstallRoot, $Target, $Previous, $WorkerHome)) {
    if ((Test-Path $Path) -and ((Get-Item -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Reparse point installation refused' }
  }
  $RecordedRoot = Join-Path $WorkerHome 'install-root'
  $RecordedServer = Join-Path $WorkerHome 'default-server'
  if ((Test-Path $RecordedRoot) -and ((Get-Content $RecordedRoot -Raw).Trim() -ne $InstallRoot)) { throw 'Different existing installation root' }
  if (-not $GithubReleasePath -and (Test-Path $RecordedServer) -and ((Get-Content $RecordedServer -Raw).Trim() -ne $BaseUrl)) { throw 'Different existing server' }
  New-Item -ItemType Directory -Path $Lock -ErrorAction Stop | Out-Null
  $LockOwned = $true
  $ArchRaw = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
  switch ($ArchRaw) {
    'x64' { $Arch = 'amd64' }
    'arm64' { $Arch = 'arm64' }
    default { throw "Unsupported Windows architecture: $ArchRaw" }
  }
  $File = "worker_mcp-windows-$Arch.exe"
  $Downloaded = Join-Path $Tmp 'worker_mcp.exe'
  $Sums = Join-Path $Tmp 'SHA256SUMS'
  $Signature = Join-Path $Tmp 'SHA256SUMS.sig'
  $KeyPath = Join-Path $Tmp 'release-key.pem'
  $Metadata = Join-Path $Tmp 'WORKER_RELEASE'
  [IO.File]::WriteAllBytes($KeyPath, [Convert]::FromBase64String($PinnedPublicKeyB64))
  & openssl rsa -pubin -in $KeyPath -noout 2>$null
  if ($LASTEXITCODE -ne 0) { throw 'Invalid pinned RSA public key' }
  $PublicDer = Join-Path $Tmp 'release-key.der'
  & openssl pkey -pubin -in $KeyPath -outform DER -out $PublicDer 2>$null
  if ($LASTEXITCODE -ne 0) { throw 'Cannot fingerprint pinned public key' }
  $PinnedKeySha256 = (Get-FileHash -Algorithm SHA256 $PublicDer).Hash.ToLowerInvariant()
  if ($PinnedPublicKeySha256 -cnotmatch '^[0-9a-f]{64}$' -or $PinnedKeySha256 -cne $PinnedPublicKeySha256) { throw 'Pinned RSA SPKI fingerprint mismatch' }
${download('SHA256SUMS', '$Sums')}
${download('SHA256SUMS.sig', '$Signature')}
  & openssl dgst -sha256 -verify $KeyPath -signature $Signature $Sums | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Manifest signature verification failed' }
  # Enforce the same nine-entry canonical manifest accepted by the offline signer.
  $RawSums = [IO.File]::ReadAllText($Sums, [Text.Encoding]::ASCII)
  if (-not $RawSums.EndsWith("\`n") -or $RawSums.Contains("\`r")) { throw 'Noncanonical checksum line endings' }
  $ManifestNames = @('worker_mcp-darwin-amd64','worker_mcp-darwin-arm64',
    'worker_mcp-linux-386','worker_mcp-linux-amd64','worker_mcp-linux-arm64',
    'worker_mcp-linux-armv7','worker_mcp-windows-amd64.exe',
    'worker_mcp-windows-arm64.exe','WORKER_RELEASE')
  $CanonicalLines = @($RawSums.Substring(0, $RawSums.Length - 1).Split("\`n"))
  if ($CanonicalLines.Count -ne $ManifestNames.Count) { throw 'Invalid signed checksum inventory size' }
  for ($i=0; $i -lt $ManifestNames.Count; $i++) {
    if ($CanonicalLines[$i] -cnotmatch '^[0-9a-f]{64}  ' -or
        $CanonicalLines[$i].Substring(66) -cne $ManifestNames[$i]) { throw 'Noncanonical signed checksum inventory' }
  }
  $ReleaseManifestSha256 = (Get-FileHash -Algorithm SHA256 $Sums).Hash.ToLowerInvariant()
  $Entries = @($CanonicalLines | ForEach-Object {
    if ($_ -cnotmatch '^([0-9a-fA-F]{64})  (.+)$') { throw 'Malformed checksum manifest' }
    [pscustomobject]@{ Hash = $Matches[1].ToLowerInvariant(); Name = $Matches[2] }
  })
  function ExpectedHash([string]$Name) {
    $Found = @($Entries | Where-Object { $_.Name -ceq $Name })
    if ($Found.Count -ne 1) { throw "Missing or duplicate checksum: $Name" }
    return $Found[0].Hash
  }
${download('WORKER_RELEASE', '$Metadata')}
  if ((Get-FileHash -Algorithm SHA256 $Metadata).Hash.ToLowerInvariant() -cne (ExpectedHash 'WORKER_RELEASE')) {
    throw 'Release metadata checksum failed'
  }
  $ExpectedMetadata = [Text.Encoding]::ASCII.GetBytes("version=$PinnedVersion\`ncommit=$PinnedCommit\`n")
  $ActualMetadata = [IO.File]::ReadAllBytes($Metadata)
  if ($ActualMetadata.Length -ne $ExpectedMetadata.Length -or
      [Convert]::ToBase64String($ActualMetadata) -cne [Convert]::ToBase64String($ExpectedMetadata)) {
    throw 'Signed release metadata bytes mismatch'
  }
  $VersionPath = Join-Path $WorkerHome 'release-version'
  $CommitPath = Join-Path $WorkerHome 'release-commit'
  $KeyRecordPath = Join-Path $WorkerHome 'release-key-sha256'
  $ManifestRecordPath = Join-Path $WorkerHome 'release-manifest-sha256'
  $Existing = Join-Path $Target 'worker_mcp.exe'
  if ((Test-Path $Existing) -and -not (Test-Path $VersionPath)) { throw 'Existing runtime lacks verified release record' }
  if ((Test-Path $VersionPath) -or (Test-Path $CommitPath) -or (Test-Path $KeyRecordPath) -or (Test-Path $ManifestRecordPath)) {
    if (-not (Test-Path $VersionPath) -or -not (Test-Path $CommitPath) -or -not (Test-Path $KeyRecordPath) -or -not (Test-Path $ManifestRecordPath)) { throw 'Incomplete release record' }
    foreach ($Record in @($VersionPath,$CommitPath,$KeyRecordPath,$ManifestRecordPath)) {
      if ((Get-Item -LiteralPath $Record).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe release record' }
    }
    $OldVersion = (Get-Content $VersionPath -Raw).Trim()
    $OldCommit = (Get-Content $CommitPath -Raw).Trim()
    $OldKeySha256 = (Get-Content $KeyRecordPath -Raw).Trim()
    $OldManifestSha256 = (Get-Content $ManifestRecordPath -Raw).Trim()
    if ($OldManifestSha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Malformed recorded manifest digest' }
    if ($OldKeySha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Malformed recorded trust root' }
    if ($OldKeySha256 -cne $PinnedKeySha256 -and ($PinnedPreviousKeySha256 -cne $OldKeySha256 -or $PinnedVersion -ceq $OldVersion)) {
      throw 'Unapproved signing trust-root replacement'
    }
    if ($OldVersion -notmatch '^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$') { throw 'Malformed release record' }
    # Compare decimal components as strings: [version] uses 32-bit integers.
    $NewParts = $PinnedVersion.Split('.')
    $OldParts = $OldVersion.Split('.')
    for ($i = 0; $i -lt 3; $i++) {
      if ($NewParts[$i].Length -lt $OldParts[$i].Length -or
          ($NewParts[$i].Length -eq $OldParts[$i].Length -and
           [string]::CompareOrdinal($NewParts[$i], $OldParts[$i]) -lt 0)) {
        throw 'Signed release rollback rejected'
      }
      if ($NewParts[$i].Length -gt $OldParts[$i].Length -or
          [string]::CompareOrdinal($NewParts[$i], $OldParts[$i]) -gt 0) { break }
    }
    if ($OldVersion -ceq $PinnedVersion -and ($OldCommit -cne $PinnedCommit -or $OldManifestSha256 -cne $ReleaseManifestSha256)) { throw 'Release version reused for a different commit or manifest' }
  }
${download('$File', '$Downloaded')}
  $Expected = ExpectedHash $File
  $Actual = (Get-FileHash -Algorithm SHA256 $Downloaded).Hash.ToLowerInvariant()
  if ($Actual -ne $Expected.ToLowerInvariant()) { throw "Checksum verification failed for $File" }

  $BinaryVersionOutput = @(& $Downloaded version)
  if ($LASTEXITCODE -ne 0 -or $BinaryVersionOutput.Count -ne 1 -or
      $BinaryVersionOutput[0] -cnotlike "worker_mcp $PinnedVersion commit=$PinnedCommit runtime=*") {
    throw 'Downloaded runtime version/commit mismatch'
  }
  $Existing = Join-Path $Target 'worker_mcp.exe'
  $Old = Join-Path $Tmp 'old.exe'
  $Next = Join-Path $Target ('.next-' + [guid]::NewGuid().ToString('N') + '.exe')
  if ((Test-Path $Existing) -and ($Action -eq 'install') -and ((Get-FileHash -Algorithm SHA256 $Existing).Hash.ToLowerInvariant() -eq $Actual)) {
    if ($OldVersion -cne $PinnedVersion -or $OldCommit -cne $PinnedCommit) { throw 'Identical binary with different release identity' }
    Write-Host '[worker_mcp] runtime already current; rollback retained'
    return
  }
  $WasRunning = $false
  New-Item -ItemType Directory -Force -Path $Target | Out-Null
  if (Test-Path $Existing) {
    Copy-Item $Existing $Old
    $WasRunning = ((& $Existing status) -match 'status: RUNNING').Count -gt 0
    & $Existing stop | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Unable to stop existing runtime' }
  }
  Copy-Item $Downloaded $Next
  if (Test-Path $Existing) { [IO.File]::Replace($Next, $Existing, (Join-Path $Tmp 'replace-backup.exe')) }
  else { Move-Item $Next $Existing }
  if ($WasRunning) {
    & $Existing start
    if ($LASTEXITCODE -ne 0) {
      & $Existing stop | Out-Null
      Copy-Item $Old $Next
      [IO.File]::Replace($Next, $Existing, (Join-Path $Tmp 'restore-backup.exe'))
      & $Existing start
      throw 'Replacement failed; previous binary restored'
    }
  }
  if (Test-Path $Old) {
    New-Item -ItemType Directory -Force -Path $Previous | Out-Null
    Copy-Item -Force $Old (Join-Path $Previous 'worker_mcp.exe')
    $OldHash = (Get-FileHash -Algorithm SHA256 $Old).Hash.ToLowerInvariant()
    Set-Content -Encoding ascii -Path (Join-Path $Previous 'SHA256SUMS') -Value "$OldHash  $File"
  }

  New-Item -ItemType Directory -Force -Path $WorkerHome | Out-Null
  if (-not $GithubReleasePath -and -not (Test-Path (Join-Path $WorkerHome 'default-server'))) { Set-Content -Encoding ascii -Path (Join-Path $WorkerHome 'default-server') -Value $BaseUrl }
  Set-Content -Encoding ascii -Path (Join-Path $WorkerHome 'install-root') -Value $InstallRoot
  Set-Content -Encoding ascii -Path (Join-Path $WorkerHome 'bin-path') -Value (Join-Path $Target 'worker_mcp.exe')


  if ($env:MCP_WORKER_WORKER_SKIP_PATH -ne '1') {
    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $PathItems = @($UserPath -split ';' | Where-Object { $_ })
    if (-not ($PathItems | Where-Object { [string]::Equals([IO.Path]::GetFullPath($_), [IO.Path]::GetFullPath($Target), [StringComparison]::OrdinalIgnoreCase) })) {
      $NewPath = (($PathItems + $Target) -join ';')
      [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
    }
  }
  $TrustedKeyPath = Join-Path $WorkerHome 'release-public-key.pem'
  if ((Test-Path $TrustedKeyPath) -and ((Get-Item -LiteralPath $TrustedKeyPath).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe stored public key' }
  [IO.File]::WriteAllBytes($TrustedKeyPath, [IO.File]::ReadAllBytes($KeyPath))
  Set-Content -Encoding ascii -Path $VersionPath -Value $PinnedVersion
  Set-Content -Encoding ascii -Path $CommitPath -Value $PinnedCommit
  Set-Content -Encoding ascii -Path $KeyRecordPath -Value $PinnedKeySha256
  Set-Content -Encoding ascii -Path $ManifestRecordPath -Value $ReleaseManifestSha256
  $Alias = Join-Path $Target 'mcp_worker.exe'
  if ((Test-Path $Alias) -and ((Get-Item -LiteralPath $Alias).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe standalone CLI alias' }
  Copy-Item -LiteralPath $Existing -Destination $Alias -Force
  $env:Path = "$Target;$env:Path"
  Write-Host "[worker_mcp] installed standalone runtime: $(Join-Path $Target 'worker_mcp.exe') (windows/$Arch)"
  if (Test-Path (Join-Path $WorkerHome 'state.json')) {
    Write-Host '[worker_mcp] existing identity preserved; next: worker_mcp start'
  } else {
    Write-Host '[worker_mcp] next: worker_mcp login'
  }
} finally {
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $Tmp
  if ($LockOwned) { Remove-Item -Force -ErrorAction SilentlyContinue $Lock }
}
`;
}

function normalizeProfileBase(value: unknown) {
  const clean = (typeof value === 'string' ? value : '')
    .trim()
    .replace(/[\x00-\x1f\x7f]/g, '')
    .slice(0, 90);
  return clean || 'Worker';
}

async function createEnrollmentProfile(
  worker: { id: string; name: string },
  { requestedName }: { requestedName?: string } = {},
) {
  const base = normalizeProfileBase(requestedName || worker.name);
  const suffix = worker.id.replace(/-/g, '').slice(0, 8);
  const candidates = [base, `${base}-${suffix}`];
  for (const name of candidates) {
    try {
      return await workerRepository.createProfile({
        name,
        description: `Auto-created during enrollment for ${worker.name}`,
        workerId: worker.id,
        enabled: true,
      });
    } catch (error) {
      if (
        typeof error === 'object' &&
        error !== null &&
        'code' in error &&
        error.code === 'WORKER_PROFILE_NAME_CONFLICT'
      )
        continue;
      throw error;
    }
  }
  throw Object.assign(new Error('Unable to allocate a unique Worker Profile alias.'), {
    code: 'WORKER_PROFILE_NAME_CONFLICT',
    status: 409,
  });
}

// Local build artifacts are unsigned. distribution remains blocked
// until an owner-approved, independently verified signed release exists.
// This gate is shared with the Admin onboarding readiness display.
router.use((req, res, next) => {
  if (
    workerDistributionBlocked() &&
    (req.path.startsWith('/worker/install') || req.path.startsWith('/worker/dist/'))
  ) {
    return res.status(503).set('Cache-Control', 'no-store').json({
      code: 'WORKER_SIGNED_RELEASE_PENDING',
      error: 'Verified Worker installer requires a signed and approved release.',
    });
  }
  return next();
});

router.get('/worker/install.sh', (req, res, next) => {
  try {
    return res
      .type('text/x-shellscript')
      .set('cache-control', 'no-store')
      .send(installerScript(publicBaseUrl(req)));
  } catch (error) {
    return next(error);
  }
});

router.get('/worker/install-linux.sh', (req, res, next) => {
  try {
    return res
      .type('text/x-shellscript')
      .set('cache-control', 'no-store')
      .send(installerScript(publicBaseUrl(req)));
  } catch (error) {
    return next(error);
  }
});
router.get('/worker/install-macos.sh', (req, res, next) => {
  try {
    return res
      .type('text/x-shellscript')
      .set('cache-control', 'no-store')
      .send(macInstallerScript(publicBaseUrl(req)));
  } catch (error) {
    return next(error);
  }
});
router.get('/worker/install.ps1', (req, res, next) => {
  try {
    return res
      .type('text/plain')
      .set('cache-control', 'no-store')
      .send(windowsInstallerScript(publicBaseUrl(req)));
  } catch (error) {
    return next(error);
  }
});
router.get('/worker/install-windows.ps1', (req, res, next) => {
  try {
    return res
      .type('text/plain')
      .set('cache-control', 'no-store')
      .send(windowsInstallerPayloadScript(publicBaseUrl(req)));
  } catch (error) {
    return next(error);
  }
});

router.get('/worker/dist/WORKER_RELEASE', (req, res) => {
  const metadata = path.join(WORKER_BIN_DIR, 'WORKER_RELEASE');
  if (!fs.existsSync(metadata))
    return res.status(503).json({
      error: 'Worker release metadata is not available.',
      code: 'WORKER_RELEASE_UNAVAILABLE',
    });
  return res.type('text/plain').set('cache-control', 'no-store').sendFile(metadata);
});

router.get('/worker/dist/SHA256SUMS.sig', (req, res) => {
  const signature = path.join(WORKER_BIN_DIR, 'SHA256SUMS.sig');
  if (!fs.existsSync(signature))
    return res.status(503).json({
      error: 'Signed Worker manifest is not available.',
      code: 'WORKER_SIGNATURE_UNAVAILABLE',
    });
  return res.type('application/octet-stream').set('cache-control', 'no-store').sendFile(signature);
});

router.get('/worker/dist/SHA256SUMS', (req, res) => {
  const manifest = path.join(WORKER_BIN_DIR, 'SHA256SUMS');
  if (!fs.existsSync(manifest))
    return res.status(503).json({
      error: 'Worker binary distribution is not built.',
      code: 'WORKER_BINARY_DIST_UNAVAILABLE',
    });
  return res.type('text/plain').set('cache-control', 'no-store').sendFile(manifest);
});

router.get('/worker/dist/:file', (req, res) => {
  const file = String(req.params.file || '');
  if (!DIST_FILES.includes(file))
    return res.status(404).json({ error: 'Endpoint not found', code: 'NOT_FOUND' });
  const target = path.join(WORKER_BIN_DIR, file);
  if (!fs.existsSync(target))
    return res.status(503).json({
      error: 'Worker binary distribution is not built.',
      code: 'WORKER_BINARY_DIST_UNAVAILABLE',
    });
  return res.set('cache-control', 'no-store').sendFile(target);
});

router.post('/worker/v1/enroll', enrollmentLimiter, async (req, res, next) => {
  try {
    if (!databaseManager.isSqlReady()) {
      return res.status(503).json({
        error: 'temporarily_unavailable',
        code: databaseManager.status().state,
        message: 'SQLite must be ready before workers can enroll.',
      });
    }
    // Express parses request bodies as any; keep the boundary typed and let
    // the enrollment service perform authoritative runtime validation.
    const body = (req.body ?? {}) as {
      token: string;
      name: string;
      public_key: string;
      capabilities?: string[];
      create_profile?: boolean;
      profile_name?: string;
    };
    const worker = await workerAuthService.enroll({
      token: body.token,
      name: body.name,
      publicKey: body.public_key,
      capabilities: body.capabilities,
    });
    if (!worker)
      throw Object.assign(new Error('Worker enrollment did not return an identity.'), {
        code: 'WORKER_ENROLLMENT_INVALID',
        status: 500,
      });
    const wantsProfile = body.create_profile === true;
    const profile = wantsProfile
      ? await createEnrollmentProfile(worker, {
          requestedName: body.profile_name,
        })
      : null;
    return res.status(201).json({
      worker_id: worker.id,
      name: worker.name,
      capabilities: worker.capabilities,
      connect_path: '/worker/v1/connect',
      profile: profile ? { id: profile.id, name: profile.name } : null,
    });
  } catch (error) {
    if (error instanceof Error && 'status' in error && typeof error.status === 'number') {
      return res.status(error.status).json({
        error: 'worker_enrollment_failed',
        code: 'code' in error ? error.code : undefined,
        message: error.message,
      });
    }
    return next(error);
  }
});

export = Object.assign(router, {
  DIST_FILES,
  BINARY_DIST_FILES,
  installerScript,
  macInstallerScript,
  windowsInstallerScript,
  windowsInstallerPayloadScript,
  publicBaseUrl,
  createEnrollmentProfile,
  githubLinuxInstallerScript,
  githubMacInstallerScript,
  githubWindowsInstallerScript,
});
