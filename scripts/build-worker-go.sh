#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
GO_BIN="${GO_BIN:-go}"
VERSION="${VERSION:?Set the explicit candidate version}"
COMMIT="${COMMIT:?Set the explicit full 40-character source identity}"
OUT="$ROOT/legacy/go/bin"
printf '%s' "$VERSION" | grep -Eq '^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$' || { echo 'Invalid version' >&2; exit 2; }
printf '%s' "$COMMIT" | grep -Eq '^[0-9a-f]{40}$' || { echo 'Invalid source identity' >&2; exit 2; }
case "${1:-}" in ''|--runtime-only) ;; *) echo 'Usage: build-worker-go.sh [--runtime-only]' >&2; exit 2 ;; esac
[ "$#" -le 1 ] || exit 2
# Never overwrite a reviewed/signed bundle or follow a preexisting output path.
mkdir -p "$ROOT/legacy/go"
mkdir "$OUT" || { echo 'Output already exists; use a fresh isolated build tree' >&2; exit 1; }

build() {
  os="$1"
  arch="$2"
  suffix="$3"
  ext="${4:-}"
  echo "[worker-build] $os/$arch -> worker_mcp-$os-$suffix$ext"
  (cd "$ROOT/legacy/go" && env CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" "$GO_BIN" build \
    -buildvcs=false \
    -trimpath \
    -ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT" \
    -o "$OUT/worker_mcp-$os-$suffix$ext" .)
  [ "$os" = windows ] || chmod 0755 "$OUT/worker_mcp-$os-$suffix$ext"
}

build linux amd64 amd64
if [ "${1:-}" = --runtime-only ]; then
  echo '[worker-build] runtime-only: skip cross-OS signed-release artifacts'
  exit 0
fi
build linux arm64 arm64
build linux 386 386

echo "[worker-build] linux/arm -> worker_mcp-linux-armv7"
(cd "$ROOT/legacy/go" && env GOARM=7 CGO_ENABLED=0 GOOS=linux GOARCH=arm "$GO_BIN" build \
  -buildvcs=false \
  -trimpath \
  -ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT" \
  -o "$OUT/worker_mcp-linux-armv7" .)
chmod 0755 "$OUT/worker_mcp-linux-armv7"

build darwin amd64 amd64
build darwin arm64 arm64
build windows amd64 amd64 .exe
build windows arm64 arm64 .exe

( cd "$OUT" && printf 'version=%s\ncommit=%s\n' "$VERSION" "$COMMIT" > WORKER_RELEASE && sha256sum worker_mcp-* WORKER_RELEASE > SHA256SUMS )
echo "[worker-build] manifest: $OUT/SHA256SUMS"
