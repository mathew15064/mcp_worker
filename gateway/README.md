# Rust Gateway — 4.1.5 candidate

Current release scope and historical evidence: [development checkpoint](../docs/DEVELOPMENT_PLAN.md).
Production remains 4.1.4. This is not deployment or publication authorization.

## Runtime

The canonical gateway is composed by gateway_router.rs. The historical Cargo
binary name mcp-worker-v4-poc is retained for test tooling; the implicit POC
startup and synthetic endpoints are removed. The image installs it at
/app/mcp-worker and runs as UID/GID 1000.

Commands: serve, init-fresh, healthcheck, readycheck, dev-serve <private-directory>.
serve requires existing private SQLite data; init-fresh refuses an existing
database, legacy marker, staging file or held lease. Keep original session,
administrator and application encryption configuration. Never run Node
and Rust concurrently against the same volume.

See [Quickstart](../docs/QUICKSTART.md) and [backup/restore](../docs/BACKUP_RESTORE.md)
for the archive installer in scripts/, exact origin, trusted proxy and rollback boundaries.
Rust owner-managed installation and legacy Personal distribution are separate
from the public signed gate. See [Rust Worker](../worker/README.md),
[legacy Go lifecycle](../legacy/go/README.md) and the independent release pins.

## Local development

Run inside an isolated network-none container. Prepare a canonical private
directory under /tmp (0700) with a disposable mcp_worker.sqlite, config.json
(0600), trusted test tls-cert.der, private PKCS#8 tls-key.der (0600) and
public/ui containing the built React assets. Config fields: port (0 for
ephemeral), admin_username, admin_password, session_secret (at least 32
bytes), optional application_key (base64 32 bytes), optional passkeys_enabled.
No production credentials or enrolled Worker state.

```sh
cargo run --locked --offline -- dev-serve /tmp/private-dev-directory
```

The private development listener uses loopback HTTPS and remains unready
for production. Follow [Release engineering](../docs/RELEASE_ENGINEERING.md)
for locked regression including ignored fixtures, strict Clippy, real
HTTPS/Go/browser tests and isolated optimized packaging.

Native systemd/macOS/Windows lifecycle, external providers, actual TLS
issuance, long-running resource capacity and final release acceptance
remain separate verification gates. Historical conversion logs, owner
decisions and earlier README versions are preserved in the isolated
checkpoint archives described in DEVELOPMENT_PLAN.md.
