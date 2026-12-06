#!/bin/sh
# Image-first Rust setup. Never replaces an existing image, volume or origin.
set -eu
umask 077
fail() { printf 'Setup: %s\n' "$*" >&2; exit 1; }
usage() { echo 'Usage: sh quick-setup.sh [--init|--start|--down]'; }
mode="${1:---init}"
[ "$#" -le 1 ] || fail 'Unexpected arguments.'
case "$mode" in
  --init|--start|--down) ;;
  --rebind|--https) fail 'Retired. Use the explicit offline migration in docs/BACKUP_RESTORE.md.' ;;
  -h|--help) usage; exit 0 ;;
  *) usage; exit 2 ;;
esac
for cmd in docker flock; do command -v "$cmd" >/dev/null 2>&1 || fail "Missing $cmd."; done
kind="${MCP_WORKER_INSTALL_KIND:-quick}"
case "$kind" in quick|source) ;; *) fail 'Invalid installation kind.' ;; esac
name="${MCP_WORKER_CONTAINER:-mcp_worker-server}"
volume="${MCP_WORKER_VOLUME:-mcp_worker_quick_app-data}"
port="${MCP_WORKER_SETUP_PORT:-3333}"
case "$name:$volume" in *[!a-zA-Z0-9_.:-]*|:*|*:) fail 'Invalid container or volume name.' ;; esac
case "$name" in -*|.*|*:*) fail 'Invalid container name.' ;; esac
case "$volume" in -*|.*|*:*) fail 'Invalid volume name.' ;; esac
case "$port" in ''|*[!0-9]*) fail 'Invalid port.' ;; esac
[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || fail 'Port out of range.'
envfile="$PWD/.env.setup"
[ ! -L "$envfile" ] && [ ! -L "$envfile.lock" ] || fail 'Symlinked setup state refused.'
[ ! -e "$envfile.lock" ] || [ -f "$envfile.lock" ] || fail 'Invalid setup lock.'
exec 9>>"$envfile.lock"
flock -n 9 || fail 'Another setup is running.'

container_exists() { docker container inspect "$name" >/dev/null 2>&1; }
volume_exists() { docker volume inspect "$volume" >/dev/null 2>&1; }
saved() {
  awk -v key="$1" 'index($0,key"=")==1 { count++; value=substr($0,length(key)+2) } END { if(count!=1 || value=="") exit 1; print value }' "$envfile"
}
check_image() {
  [ "$(docker image inspect --format '{{.Config.User}} {{json .Config.Entrypoint}} {{json .Config.Cmd}}' "$1")" = '1000:1000 ["/app/mcp-worker"] ["serve"]' ] || fail 'Not a reviewed Rust runtime image.'
}
verify_volume() {
  volume_exists || fail 'Saved SQLite volume missing; restore it.'
  [ "$(docker volume inspect --format '{{index .Labels "mcp_worker.install"}}' "$volume")" = "$kind" ] || fail 'Volume ownership differs; use offline migration.'
}
verify_container() {
  [ "$(docker inspect --format '{{index .Config.Labels "mcp_worker.install"}}' "$name")" = "$kind" ] || fail 'Container ownership differs.'
  [ "$(docker inspect --format '{{.Image}}' "$name")" = "$image" ] || fail 'Image differs; no automatic upgrade.'
  [ "$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/app/data"}}{{.Name}}{{end}}{{end}}' "$name")" = "$volume" ] || fail 'SQLite mount differs.'
  [ "$(docker inspect --format '{{range (index .HostConfig.PortBindings "80/tcp")}}{{.HostIp}}:{{.HostPort}}{{end}}' "$name")" = "127.0.0.1:$port" ] || fail 'Backend binding differs.'
  container_origin="$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$name" | awk 'index($0,"MCP_PUBLIC_BASE_URL=")==1 {count++; value=substr($0,length("MCP_PUBLIC_BASE_URL=")+1)} END {if(count!=1) exit 1; print value}')"
  [ "$container_origin" = "$origin" ] || fail 'Container origin differs; complete the reviewed offline migration and recreate only the stopped container.'
}
exclusive_volume() {
  [ -z "$(docker ps -q --filter "volume=$volume")" ] || fail 'SQLite volume has a running container.'
}
validate_origin() {
  case "$origin" in
    https://*)
      authority="${origin#https://}"
      case "$authority" in ''|*[!a-zA-Z0-9.:-]*) fail 'Expected a bare HTTPS origin.' ;; esac
      [ -n "$proxy_ip" ] || fail 'Set the reviewed immediate proxy IP (MCP_WORKER_TRUSTED_PROXY_IP).'
      case "$proxy_ip" in *[!0-9a-fA-F.:]*) fail 'Invalid proxy IP.' ;; esac
      cookie=true; trust=true ;;
    "http://127.0.0.1:$port"|"http://localhost:$port")
      [ -z "$proxy_ip" ] || fail 'Loopback HTTP cannot configure a proxy.'
      cookie=false; trust=false ;;
    *) fail 'HTTPS or explicit loopback HTTP only.' ;;
  esac
}
if [ "$mode" = --init ]; then
  [ ! -e "$envfile" ] && ! volume_exists && ! container_exists || fail 'Existing setup, volume or container; --init refuses replacement.'
  if [ "$kind" = source ] && [ "$volume" = mcp_worker_app-data ]; then
    for old_volume in bot-report_app-data bot-report_mysql-data mcp_worker_mysql-data; do
      if docker volume inspect "$old_volume" >/dev/null 2>&1; then fail 'Legacy volume exists; preserve and migrate it explicitly.'; fi
    done
  fi
  command -v openssl >/dev/null 2>&1 || fail 'OpenSSL is required to generate private setup credentials.'
  requested_image="${MCP_WORKER_RUNTIME_IMAGE:?Select an explicitly reviewed local Rust image}"
  image="$(docker image inspect --format '{{.Id}}' "$requested_image")" || fail 'Reviewed image is not local; no pull.'
  check_image "$image"
  origin="${MCP_WORKER_PUBLIC_URL:?Set the explicit HTTPS or loopback origin}"
  proxy_ip="${MCP_WORKER_TRUSTED_PROXY_IP:-}"
  validate_origin
  bundle_commit="${MCP_WORKER_PERSONAL_BUNDLE_COMMIT:-}"
  bundle_manifest="${MCP_WORKER_PERSONAL_MANIFEST_SHA256:-}"
  case "$bundle_commit:$bundle_manifest" in
    :) ;;
    *[!a-f0-9:]*) fail 'Invalid Worker bundle pins.' ;;
    *) [ "${#bundle_commit}" -eq 40 ] && [ "${#bundle_manifest}" -eq 64 ] && [ "$cookie" = true ] || fail 'Both full Worker bundle pins and HTTPS are required.' ;;
  esac
  case "${MCP_WORKER_TLS_MODE:-external}" in
    external) ;;
    auto)
      [ "$cookie" = true ] || fail 'Automatic TLS requires HTTPS.'
      command -v curl >/dev/null 2>&1 && command -v sha256sum >/dev/null 2>&1 || fail 'Automatic TLS requires curl and sha256sum.'
      helper="$(mktemp)"
      trap 'rm -f "$helper"' EXIT
      curl -fsS --proto '=https' --max-redirs 0 --max-time 30 'https://raw.githubusercontent.com/mathew15064/mcp_worker/main/scripts/provision-host-https.sh' -o "$helper" || fail 'TLS helper unavailable.'
      [ "$(sha256sum "$helper" | awk '{print $1}')" = '015395b8c2d9371dc6b9651e9707497e3d5d72156f0c4e0056051fcccba8dbbd' ] || fail 'TLS helper checksum mismatch.'
      sh "$helper" "$origin" "$port" || fail 'TLS provisioning failed.'
      rm -f "$helper"
      trap - EXIT ;;
    *) fail 'Unsupported TLS mode.' ;;
  esac
  # Publish private credentials without replacing an existing file.
  admin_password="$(openssl rand -hex 24)"
  session_secret="$(openssl rand -hex 32)"
  application_key="$(openssl rand -base64 32)"
  staging="$(mktemp "$PWD/.env.setup.XXXXXXXX")"
  trap 'rm -f "$staging"' EXIT
  {
    printf 'MCP_WORKER_INSTALL_KIND=%s\nMCP_WORKER_CONTAINER=%s\nMCP_WORKER_VOLUME=%s\nMCP_WORKER_RUNTIME_IMAGE=%s\nMCP_WORKER_PORT=%s\n' "$kind" "$name" "$volume" "$image" "$port"
    printf 'MCP_PUBLIC_BASE_URL=%s\nCOOKIE_SECURE=%s\nTRUST_PROXY=%s\nMCP_WORKER_TRUSTED_PROXY_IP=%s\n' "$origin" "$cookie" "$trust" "$proxy_ip"
    printf 'ADMIN_USERNAME=admin\nADMIN_PASSWORD=%s\nSESSION_SECRET=%s\nAPP_ENCRYPTION_KEY=%s\nMCP_ENABLED=true\n' "$admin_password" "$session_secret" "$application_key"
    printf 'MCP_WORKER_PERSONAL_BUNDLE_COMMIT=%s\nMCP_WORKER_PERSONAL_MANIFEST_SHA256=%s\n' "$bundle_commit" "$bundle_manifest"
  } > "$staging"
  chmod 600 "$staging"
  ln "$staging" "$envfile" || fail 'Setup state already exists.'
  rm -f "$staging"
  trap - EXIT
  unset admin_password session_secret application_key
  docker volume create --label "mcp_worker.install=$kind" "$volume" >/dev/null
  verify_volume
  exclusive_volume
  docker run --rm --pull=never --network none --init --read-only --cap-drop ALL --security-opt no-new-privileges --env-file "$envfile" --mount "type=volume,src=$volume,dst=/app/data" --tmpfs /tmp:rw,nosuid,nodev,mode=1777 "$image" init-fresh
else
  [ -f "$envfile" ] && [ "$(stat -c %a "$envfile")" = 600 ] || fail 'Restore the original private .env.setup.'
  [ "$(saved MCP_WORKER_INSTALL_KIND)" = "$kind" ] && [ "$(saved MCP_WORKER_CONTAINER)" = "$name" ] && [ "$(saved MCP_WORKER_VOLUME)" = "$volume" ] || fail 'Saved installation identity differs; legacy installs require offline migration.'
  image="$(saved MCP_WORKER_RUNTIME_IMAGE)" || fail 'Missing saved image pin.'
  case "$image" in sha256:*) ;; *) fail 'Saved image must be an immutable local image ID.' ;; esac
  check_image "$image"
  [ "$(saved MCP_WORKER_PORT)" = "$port" ] || fail 'Saved port differs.'
  origin="$(saved MCP_PUBLIC_BASE_URL)" || fail 'Missing saved origin.'
  [ "${MCP_WORKER_PUBLIC_URL:-$origin}" = "$origin" ] || fail 'Origin changes require explicit offline migration.'
  verify_volume
  if [ "$mode" = --down ]; then
    container_exists || fail 'Managed container missing.'
    verify_container
    docker stop -t 35 "$name" >/dev/null
    echo 'Stopped; SQLite volume and setup credentials retained.'
    exit 0
  fi
fi

if container_exists; then
  verify_container
  if [ "$(docker inspect --format '{{.State.Running}}' "$name")" != true ]; then
    exclusive_volume
    docker start "$name" >/dev/null
  else
    [ "$(docker ps -q --no-trunc --filter "volume=$volume")" = "$(docker inspect --format '{{.Id}}' "$name")" ] || fail 'Another running container is attached to the SQLite volume.'
  fi
else
  exclusive_volume
  docker run -d --name "$name" --pull=never --init --restart unless-stopped --read-only --cap-drop ALL --security-opt no-new-privileges --sysctl net.ipv4.ip_unprivileged_port_start=0 --stop-timeout 40 --label "mcp_worker.install=$kind" --env-file "$envfile" --publish "127.0.0.1:$port:80" --mount "type=volume,src=$volume,dst=/app/data" --tmpfs /tmp:rw,nosuid,nodev,mode=1777 "$image" >/dev/null
fi
attempt=0
until docker exec "$name" /app/mcp-worker readycheck >/dev/null 2>&1; do
  attempt=$((attempt+1))
  [ "$attempt" -lt 40 ] || fail 'Readiness failed; inspect logs, preserve volume and credentials.'
  sleep 1
done
echo "Ready: loopback backend 127.0.0.1:$port; configured origin $origin."
