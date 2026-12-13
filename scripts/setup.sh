#!/bin/sh
# Artifact-first Rust setup. Never initializes an existing volume.
set -eu
umask 077
fail() { printf 'Setup: %s\n' "$*" >&2; exit 1; }
usage() { echo 'Usage: sh scripts/setup.sh [--source] [--init|--start|--down|--update|--rollback]'; }
# Quick mode keeps the caller's state directory; source mode keeps the
# previous wrapper's repository-root state and separate project identity.
if [ "${1:-}" = --source ]; then
  shift
  root="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)"
  cd "$root"
  project="${MCP_WORKER_SETUP_PROJECT:-mcp_worker}"
  case "$project" in ''|*[!a-z0-9_-]*|[-_]*) fail 'Invalid source installation project.' ;; esac
  export MCP_WORKER_INSTALL_KIND=source
  export MCP_WORKER_CONTAINER="$project-server-1"
  export MCP_WORKER_VOLUME="${project}_app-data"
  mode="${1:---start}"
else
  mode="${1:---init}"
fi
[ "$#" -le 1 ] || fail 'Unexpected arguments.'
case "$mode" in
  --init|--start|--down|--update|--rollback) ;;
  --rebind|--https) fail 'Retired. Use the explicit offline migration in docs/BACKUP_RESTORE.md.' ;;
  -h|--help) usage; exit 0 ;;
  *) usage; exit 2 ;;
esac
for cmd in docker flock sha256sum realpath; do command -v "$cmd" >/dev/null 2>&1 || fail "Missing $cmd."; done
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
runtime="docker.io/library/debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e"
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
  image="$(docker image inspect --format '{{.Id}}' "$runtime")" || fail 'Pull the pinned official Debian runtime first.'
  [ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$runtime")" = linux/amd64 ] || fail 'Runtime architecture differs.'
}
safe_path() {
  case "$1" in /*) ;; *) fail 'Expected an absolute path.' ;; esac
  case "$1" in *[!a-zA-Z0-9_./-]*) fail 'Unsupported path characters.' ;; esac
}
select_release() {
  release="$(realpath -e "$1")" || fail 'Release directory missing.'
  manifest="$2"
  safe_path "$release"
  case "$manifest" in *[!a-f0-9]*) fail 'Invalid release manifest pin.' ;; esac
  [ "$(printf %s "$manifest" | wc -c)" -eq 64 ] || fail 'Full release manifest SHA-256 required.'
}
verify_release() {
  [ -d "$release" ] && [ "$(realpath -e "$release")" = "$release" ] || fail 'Release path changed.'
  [ -f "$release/SHA256SUMS" ] && [ ! -L "$release/SHA256SUMS" ] || fail 'Missing release manifest.'
  [ "$(sha256sum "$release/SHA256SUMS" | awk '{print $1}')" = "$manifest" ] || fail 'Release manifest pin differs.'
  # Only regular application files; never follow archive links or arbitrary manifest paths.
  [ -z "$(find "$release" ! -type f ! -type d -print -quit)" ] || fail 'Release contains a link or special file.'
  (cd "$release" && awk '
    NF != 2 || length($1) != 64 || $1 ~ /[^a-f0-9]/ ||
    $2 !~ /^(mcp-worker|ui\/[a-zA-Z0-9_.\/-]+|worker-personal\/[a-zA-Z0-9_.\/-]+)$/ ||
    $2 ~ /(^|\/)[.][.]?($|\/)/ || seen[$2]++ {exit 1}
    END {if (!NR) exit 1}
  ' SHA256SUMS && [ "$(awk '{print $2}' SHA256SUMS | LC_ALL=C sort)" = "$(find . -type f ! -path ./SHA256SUMS -printf '%P\n' | LC_ALL=C sort)" ] &&
    sha256sum --strict -c SHA256SUMS >/dev/null) || fail 'Release inventory or checksums differ.'
  [ -f "$release/mcp-worker" ] && [ -f "$release/ui/index.html" ] && [ -f "$release/worker-personal/SHA256SUMS" ] || fail 'Incomplete application release.'
  [ -z "$(find "$release" -perm /022 -print -quit)" ] || fail 'Release is group/world writable.'
  docker run --rm --pull=never --network none --read-only --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges --mount "type=bind,src=$release,dst=/release,readonly" --entrypoint /bin/sh "$runtime" -ec 'test -x /release/mcp-worker; cd /release; sha256sum --strict -c SHA256SUMS >/dev/null; libraries=$(ldd ./mcp-worker); case "$libraries" in *"not found"*) exit 1;; esac' || fail 'Non-root artifact access or libraries differ.'
}
select_ca() {
  ca="$(realpath -e "$1")" || fail 'Host CA bundle missing.'
  safe_path "$ca"
  [ -f "$ca" ] && [ -s "$ca" ] && [ -r "$ca" ] || fail 'Host CA bundle unavailable.'
  docker run --rm --pull=never --network none --read-only --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges --mount "type=bind,src=$ca,dst=/ca.pem,readonly" --entrypoint /bin/sh "$runtime" -ec 'test -r /ca.pem; grep -q "^-----BEGIN CERTIFICATE-----$" /ca.pem' || fail 'CA bundle unreadable or invalid.'
}
run_runtime() {
  docker run "$@" --pull=never --init --user 1000:1000 --workdir /app --read-only --cap-drop ALL --security-opt no-new-privileges --sysctl net.ipv4.ip_unprivileged_port_start=0 --env-file "$envfile" --env NODE_ENV=production --env PORT=80 --env HOST=0.0.0.0 --env DATABASE_PATH=/app/data/mcp_worker.sqlite --env SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt --mount "type=bind,src=$release/mcp-worker,dst=/app/mcp-worker,readonly" --mount "type=bind,src=$release/ui,dst=/app/public/ui,readonly" --mount "type=bind,src=$release/worker-personal,dst=/app/worker-personal,readonly" --mount "type=bind,src=$ca,dst=/etc/ssl/certs/ca-certificates.crt,readonly" --mount "type=volume,src=$volume,dst=/app/data" --tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777 --entrypoint /app/mcp-worker "$runtime" "$action"
}
verify_volume() {
  volume_exists || fail 'Saved SQLite volume missing; restore it.'
  [ "$(docker volume inspect --format '{{index .Labels "mcp_worker.install"}}' "$volume")" = "$kind" ] || fail 'Volume ownership differs; use offline migration.'
}
verify_container() {
  [ "$(docker inspect --format '{{index .Config.Labels "mcp_worker.install"}}' "$name")" = "$kind" ] || fail 'Container ownership differs.'
  [ "$(docker inspect --format '{{.Image}}' "$name")" = "$image" ] || fail 'Runtime image differs.'
  [ "$(docker inspect --format '{{.Config.User}} {{json .Config.Entrypoint}} {{json .Config.Cmd}} {{.HostConfig.ReadonlyRootfs}}' "$name")" = '1000:1000 ["/app/mcp-worker"] ["serve"] true' ] || fail 'Container runtime configuration differs.'
  [ "$(docker inspect --format '{{json .HostConfig.CapDrop}} {{json .HostConfig.SecurityOpt}} {{.HostConfig.Privileged}}' "$name")" = '["ALL"] ["no-new-privileges"] false' ] || fail 'Container security configuration differs.'
  [ "$(docker inspect --format '{{len .Mounts}}' "$name")" = 5 ] || fail 'Unexpected container mounts.'
  for mount in "mcp-worker:/app/mcp-worker" "ui:/app/public/ui" "worker-personal:/app/worker-personal"; do
    source="$release/${mount%%:*}"
    target="${mount#*:}"
    [ "$(docker inspect --format "{{range .Mounts}}{{if eq .Destination \"$target\"}}{{.Source}}:{{.RW}}{{end}}{{end}}" "$name")" = "$source:false" ] || fail 'Application mount differs.'
  done
  [ "$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/etc/ssl/certs/ca-certificates.crt"}}{{.Source}}:{{.RW}}{{end}}{{end}}' "$name")" = "$ca:false" ] || fail 'CA mount differs.'
  [ "$(docker inspect --format '{{range .Mounts}}{{if eq .Destination "/app/data"}}{{.Name}}:{{.RW}}{{end}}{{end}}' "$name")" = "$volume:true" ] || fail 'SQLite mount differs.'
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
  check_image
  select_release "${MCP_WORKER_RELEASE_DIR:?Select a verified release directory}" "${MCP_WORKER_RELEASE_SHA256:?Supply the independently reviewed manifest SHA-256}"
  verify_release
  select_ca "${MCP_WORKER_CA_FILE:-/etc/ssl/certs/ca-certificates.crt}"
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
      curl -fsS --proto '=https' --max-redirs 0 --max-time 30 'https://raw.githubusercontent.com/mathew15064/mcp_worker/1a2bb1ff8a789f62ec5362fdf6ddfc060bfc223a/scripts/provision-host-https.sh' -o "$helper" || fail 'TLS helper unavailable.'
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
    printf 'MCP_WORKER_RELEASE_DIR=%s\nMCP_WORKER_RELEASE_SHA256=%s\nMCP_WORKER_CA_FILE=%s\n' "$release" "$manifest" "$ca"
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
  # A fresh Debian volume starts root-owned. Only this empty volume needs ownership setup.
  docker run --rm --pull=never --network none --read-only --user 0:0 --cap-drop ALL --cap-add CHOWN --security-opt no-new-privileges --mount "type=volume,src=$volume,dst=/app/data" --entrypoint /bin/sh "$runtime" -ec 'test -z "$(ls -A /app/data)"; chmod 700 /app/data; chown 1000:1000 /app/data'
  action=init-fresh
  run_runtime --rm --network none
else
  [ -f "$envfile" ] && [ "$(stat -c %a "$envfile")" = 600 ] || fail 'Restore the original private .env.setup.'
  [ "$(saved MCP_WORKER_INSTALL_KIND)" = "$kind" ] && [ "$(saved MCP_WORKER_CONTAINER)" = "$name" ] && [ "$(saved MCP_WORKER_VOLUME)" = "$volume" ] || fail 'Saved installation identity differs; legacy installs require offline migration.'
  check_image
  [ "$(saved MCP_WORKER_RUNTIME_IMAGE)" = "$image" ] || fail 'Saved runtime differs; legacy installs require explicit migration.'
  release="$(saved MCP_WORKER_RELEASE_DIR)" || fail 'Missing saved artifact path; legacy installs require explicit migration.'
  manifest="$(saved MCP_WORKER_RELEASE_SHA256)" || fail 'Missing saved manifest pin.'
  ca="$(saved MCP_WORKER_CA_FILE)" || fail 'Missing saved CA path.'
  safe_path "$release"
  safe_path "$ca"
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
  if [ "$mode" = --update ] || [ "$mode" = --rollback ]; then
    if container_exists; then
      verify_container
      [ "$(docker inspect --format '{{.State.Running}}' "$name")" = false ] || fail 'Stop the managed Gateway before changing releases.'
    fi
    exclusive_volume
    old_release="$release"
    select_release "${MCP_WORKER_RELEASE_DIR:?Select a verified target release}" "${MCP_WORKER_RELEASE_SHA256:?Supply the independently reviewed target manifest SHA-256}"
    [ "$release" != "$old_release" ] || fail 'Use a different versioned release directory.'
    verify_release
    [ "$(realpath -e "$ca")" = "$ca" ] || fail 'Saved CA path changed.'
    select_ca "$ca"
    staging="$(mktemp "$PWD/.env.setup.XXXXXXXX")"
    trap 'rm -f "$staging"' EXIT
    awk -v release="$release" -v manifest="$manifest" '
      /^MCP_WORKER_RELEASE_DIR=/ {$0="MCP_WORKER_RELEASE_DIR=" release}
      /^MCP_WORKER_RELEASE_SHA256=/ {$0="MCP_WORKER_RELEASE_SHA256=" manifest}
      {print}
    ' "$envfile" > "$staging"
    chmod 600 "$staging"
    # Only the verified stopped container is replaced; old artifacts and data remain.
    if container_exists; then docker rm "$name" >/dev/null; fi
    mv -f "$staging" "$envfile"
    trap - EXIT
  fi
fi

if [ "$mode" = --start ]; then
  verify_release
  [ "$(realpath -e "$ca")" = "$ca" ] || fail 'Saved CA path changed.'
  select_ca "$ca"
fi
action=serve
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
  run_runtime -d --name "$name" --restart unless-stopped --stop-timeout 40 --label "mcp_worker.install=$kind" --publish "127.0.0.1:$port:80" --health-cmd '/app/mcp-worker healthcheck' --health-interval 15s --health-timeout 5s --health-start-period 10s --health-retries 3 >/dev/null
fi
attempt=0
until docker exec "$name" /app/mcp-worker readycheck >/dev/null 2>&1; do
  attempt=$((attempt+1))
  [ "$attempt" -lt 40 ] || fail 'Readiness failed; inspect logs, preserve volume and credentials.'
  sleep 1
done
echo "Ready: loopback backend 127.0.0.1:$port; configured origin $origin."
