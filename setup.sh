#!/bin/sh
# Source-mode wrapper; use a separate named volume from Quick Setup.
set -eu
root="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)"
cd "$root"
project="${MCP_WORKER_SETUP_PROJECT:-mcp_worker}"
case "$project" in ''|*[!a-z0-9_-]*|[-_]*) echo 'Invalid source installation project.' >&2; exit 1 ;; esac
export MCP_WORKER_INSTALL_KIND=source
export MCP_WORKER_CONTAINER="$project-server-1"
export MCP_WORKER_VOLUME="${project}_app-data"
exec sh "$root/quick-setup.sh" "${1:---start}"
