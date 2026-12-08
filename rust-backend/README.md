# Rust gateway — MCP Worker 4.0

Current isolated scope and evidence: [development checkpoint](../docs/DEVELOPMENT_PLAN.md).
This is not deployment or publication authorization.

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
for the root installer, exact origin, trusted proxy and rollback boundaries.
Personal distribution is separate from the public signed gate, and requires
both reviewed manifest and commit pins. See [Worker lifecycle](../worker/README.md).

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

## Optional MCP performance diagnostics

Disabled by default. Set `MCP_PERF_LOG_ENABLED=true` before starting the
gateway, optionally `MCP_PERF_LOG_SAMPLE_PERCENT=5` (0–100) and
`MCP_PERF_SLOW_MS=1000` (1–310000). Configuration is read once. Slow,
failed and canceled requests are eligible regardless of sampling; all events
share a 20-per-monotonic-second cap (boundary bursts are possible). A dedicated
writer thread uses a duplicated stderr descriptor (no shared Rust stderr lock)
and drains a bounded queue of 64 numeric snapshots; request tasks
never wait for stderr or queue space. Full or closed queues drop telemetry
only. Writer startup or output failure disables further delivery; queued
events are best-effort and are not flushed on shutdown. Configure bounded
stderr log retention before enabling in production. These diagnostics do not
replace audit records; no database schema or retention changes apply.

The `mcp_performance` JSON event contains only bounded numeric stage timings,
allowlisted tool names, HTTP status and fixed outcome flags. Timings are
microseconds, and repeated stages (including Code Mode and mutation readback)
are accumulated with counts. Stages overlap: worker roundtrip includes queue,
authorization, socket send, network and execution. Response duration measures
server-side body consumption, not client receipt; early responses are marked
handler_return. Cancellation can omit unfinished stages. Sampled/capped logs
are not complete request counters. No credentials, identifiers or tool payloads
are logged. The existing audit duration and failure behavior are unchanged.
