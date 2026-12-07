# Quick Setup — Rust 4.1

The 4.1 RC1 has been deployed in the reviewed Personal Self-hosted environment.
This guide is not a public release or authorization for another deployment.
Review the exact image ID and deployment preflight separately; Stable remains
on hold pending recovery and candidate qualification.

## Fresh installation

Use Docker Engine, OpenSSL and flock. Quick Setup uses an explicitly reviewed
local Rust image; it does not download a replacement image or build Node.js.
Set the public HTTPS origin and actual immediate trusted proxy IP. The backend
binds only to 127.0.0.1. Configure and verify the TLS proxy independently.
For explicit loopback-only development, use http://127.0.0.1:3333 without a
proxy or Personal distribution pins.

```sh
MCP_WORKER_RUNTIME_IMAGE=<reviewed-local-image-id> \
MCP_WORKER_PUBLIC_URL=https://mcp.example.com \
MCP_WORKER_TRUSTED_PROXY_IP=<verified-immediate-peer-ip> \
sh quick-setup.sh --init
```

The private .env.setup contains the image pin, installation identity and
generated credentials; never share or regenerate them over an existing volume.
Quick Setup defaults to an already configured external proxy. Explicit
MCP_WORKER_TLS_MODE=auto uses the checksum-pinned HTTPS provisioning helper
on a supported host; actual certificate issuance must be verified separately.

Source mode uses the same installer with a separate container and named volume.
Run ./setup.sh --init only with a reviewed local image and fresh source volume.
The root Dockerfile packages a reviewed optimized Rust binary, web/dist assets
as ui/ and the Personal Worker bundle; the repository itself is not the build context.
See [Release engineering](RELEASE_ENGINEERING.md).

## Lifecycle

```sh
sh quick-setup.sh --down
sh quick-setup.sh --start
```

Source mode uses ./setup.sh --down and ./setup.sh (or --start).
No automatic image replacement, public HTTP rebind or issuer change is supported.
An existing Node installation needs a separately approved migration; preserve its
container, secrets and volume. See [Backup and restore](BACKUP_RESTORE.md).

The authenticated Personal Worker installer requires HTTPS and both reviewed
bundle pins. Public signed distribution remains fail-closed. Verify readiness,
login, OAuth and Worker connection before relying on an installation.
