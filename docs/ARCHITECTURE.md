# Architecture — Rust Gateway, Worker and Updater

The Rust gateway is the only active application backend. React renders the
same-origin dashboard; native Rust Workers initiate authenticated outbound
WSS. Go Workers remain supported for legacy installations. There is one SQLite app-data volume, no additional database or queue
service. The retired Node runtime is an independent rollback artifact.

## Boundaries

- Direct Git keeps the Gateway executable, UI and native Worker/Updater bundle
  in `dist/`. Source modules live in `gateway/`, `worker/` and `updater/`;
  Go compatibility and retained fixtures live in `legacy/`. Builds run on DEV; the existing Personal Go bundle is mounted
  separately. The independent Updater performs owner-approved local maintenance
  and rollback; it is not an always-running service or automatic updater.
- The historical packaging recipe at `legacy/packaging/Dockerfile` packages the optimized Rust executable, reviewed web/dist
  output and pinned eight-platform Personal Worker bundle. The build context
  contains no source, secrets or databases. Preserve the root
  `.dockerignore` allowlist when staging this isolated context. The
  legacy archive setup and manual Compose configuration live in `scripts/`.
- Explicit serve loads validated ENV and an existing compatible private
  SQLite database. init-fresh is a distinct empty-volume-only operation.
  healthcheck and readycheck are separate. dev-serve is a private HTTPS
  integration mode, not a production installation path.
- gateway_router composes controllers over one database, session store and
  Worker broker. Routes -> Controller -> Service -> Repository -> SQLite.
  MCP uses the same authorized services: fifteen unchanged legacy tools
  plus `code_mode`. Code Mode runs bounded synchronous JavaScript in a
  dedicated Linux subprocess, with no OS/module API; the parent validates
  frames, binds one explicit Worker UUID and rechecks authorization before
  each subcall. Subcall metadata is audited; completed operations are not
  transactional or automatically rolled back.
- SQLite uses WAL, foreign keys, bounded busy timeout, additive legacy-compatible
  schema validation, transactions and an exclusive cooperating Rust lease.
  Node does not honor that lease: stop it before cutover or rollback.
- OAuth/PKCE, CSRF, Passkeys, Turnstile, audit, encrypted settings, signed Worker
  challenges, ownership and operation-specific scopes are enforced server-side.
- Rust Quick Install for fresh Linux AMD64 hosts is owner-managed and unsigned.
  The latest Web command requires an independent installer checksum before
  execution; independent package and enrollment approval still apply.
- Legacy Personal distribution uses mandatory commit and manifest SHA-256 pins,
  HTTPS and enrollment policy. Public signed routes are independently gated.
  Hosted provisioning and unsigned Dev downloads are retired. Historical
  database values remain readable and cannot authorize Hosted execution.
- Worker platform files implement native process/service/file security.
  Preserve legacy config markers and protocol compatibility; shell access
  is OS-account authority, not a sandbox.

Follow AGENTS.md for code style and review. No speculative Batch Execute,
Smart Context, stronger CAS, automated retention or additional Code Mode features.
See [Security model](SECURITY_MODEL.md), [Release engineering](RELEASE_ENGINEERING.md)
and [current development checkpoint](DEVELOPMENT_PLAN.md).
