#!/bin/sh
# Run only inside an isolated network-none container with reviewed UI mounted
# at /app/public/ui. All state is synthetic and local to this invocation.
set -eu
umask 077
binary="${1:-target/debug/mcp-worker-v4-poc}"
scratch=$(mktemp -d)
server_pid=
cleanup() {
    status=$?
    if [ -n "$server_pid" ]; then
        kill -TERM "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    if [ "$status" -ne 0 ] && [ -f "$scratch/server.log" ]; then
        cat "$scratch/server.log" >&2
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
mkdir -m 700 "$scratch/data"
base=http://127.0.0.1:18080
# Clear inherited environment: no real credentials or paths can be consulted.
run_gateway() {
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$scratch" NODE_ENV=production \
        HOST=127.0.0.1 PORT=18080 DATABASE_PATH="$scratch/data/mcp_worker.sqlite" \
        MCP_PUBLIC_BASE_URL="$base" COOKIE_SECURE=false TRUST_PROXY=false \
        ADMIN_USERNAME=smoke-admin ADMIN_PASSWORD=synthetic-smoke-admin-password \
        SESSION_SECRET=synthetic-smoke-session-secret-123456789 \
        APP_ENCRYPTION_KEY="$application_key" "$binary" "$@"
}
application_key=$(openssl rand -base64 32)
if run_gateway >"$scratch/default.log" 2>&1 || run_gateway --host 127.0.0.1 --port 18080 >"$scratch/legacy.log" 2>&1; then
    echo 'FAIL: obsolete implicit startup accepted' >&2
    exit 1
fi
echo 'PASS: implicit and obsolete POC CLI refused'
if run_gateway serve >"$scratch/missing.log" 2>&1; then
    echo 'FAIL: missing database accepted' >&2
    exit 1
fi
test ! -e "$scratch/data/mcp_worker.sqlite"
echo 'PASS: serve refuses missing database'
run_gateway init-fresh >"$scratch/init.log"
test -f "$scratch/data/mcp_worker.sqlite"
if run_gateway init-fresh >"$scratch/reinit.log" 2>&1; then
    echo 'FAIL: reinitialization accepted' >&2
    exit 1
fi
echo 'PASS: explicit initialization and reinitialization refusal'
# Invoke env directly so the saved PID is the actual gateway, not a shell wrapper.
env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$scratch" NODE_ENV=production \
    HOST=127.0.0.1 PORT=18080 DATABASE_PATH="$scratch/data/mcp_worker.sqlite" \
    MCP_PUBLIC_BASE_URL="$base" COOKIE_SECURE=false TRUST_PROXY=false \
    ADMIN_USERNAME=smoke-admin ADMIN_PASSWORD=synthetic-smoke-admin-password \
    SESSION_SECRET=synthetic-smoke-session-secret-123456789 \
    APP_ENCRYPTION_KEY="$application_key" "$binary" serve >"$scratch/server.log" 2>&1 &
server_pid=$!
attempt=0
until curl -fsS --max-time 1 "$base/readyz" >"$scratch/ready.json" 2>/dev/null; do
    attempt=$((attempt+1))
    [ "$attempt" -lt 20 ] || exit 1
    sleep 1
done
grep -q '"ready":true' "$scratch/ready.json"
curl -fsS --max-time 3 "$base/healthz" | grep -q '"mode":"mcp-admin"'
run_gateway healthcheck
run_gateway readycheck
echo 'PASS: canonical TCP liveness and readiness'
status=$(curl -sS --max-time 4 -D "$scratch/headers" -o "$scratch/mcp.json" -w '%{http_code}' \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' "$base/mcp")
test "$status" = 401
grep -q 'MISSING_AUTHORIZATION_HEADER' "$scratch/mcp.json"
grep -qi '^www-authenticate: Bearer ' "$scratch/headers"
echo 'PASS: anonymous MCP initialization denied'
status=$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$base/poc/ws")
test "$status" = 404
echo 'PASS: removed WebSocket route returns 404'
kill -TERM "$server_pid"
wait "$server_pid"
server_pid=
echo 'PASS: graceful shutdown'
