# MCP Worker 4.0 architecture

The Rust gateway is the only active application backend. React renders the
same-origin dashboard; standalone Go Workers initiate authenticated outbound
WSS. There is one SQLite app-data volume, no additional database or queue
service. The retired Node runtime is an independent rollback artifact.

## Boundaries

- Root Dockerfile packages the optimized Rust executable, reviewed web/dist
  output and pinned eight-platform Personal Worker bundle. The build context
  contains no source, secrets or databases.
- Explicit serve loads validated ENV and an existing compatible private
  SQLite database. init-fresh is a distinct empty-volume-only operation.
  healthcheck and readycheck are separate. dev-serve is a private HTTPS
  integration mode, not a production installation path.
- gateway_router composes controllers over one database, session store and
  Worker broker. Routes -> Controller -> Service -> Repository -> SQLite.
  MCP uses the same authorized services and exact 15-tool catalog.
- SQLite uses WAL, foreign keys, bounded busy timeout, additive legacy-compatible
  schema validation, transactions and an exclusive cooperating Rust lease.
  Node does not honor that lease: stop it before cutover or rollback.
- OAuth/PKCE, CSRF, Passkeys, Turnstile, audit, encrypted settings, signed Worker
  challenges, ownership and operation-specific scopes are enforced server-side.
- Personal distribution uses mandatory commit and manifest SHA-256 pins,
  HTTPS and enrollment policy. Public signed routes are independently gated.
  Hosted provisioning and unsigned Dev downloads are retired. Historical
  database values remain readable and cannot authorize Hosted execution.
- Worker platform files implement native process/service/file security.
  Preserve legacy config markers and protocol compatibility; shell access
  is OS-account authority, not a sandbox.

Follow AGENTS.md for code style and review. No speculative Batch Execute,
Smart Context, stronger CAS, automated retention or Code Mode changes.
See [Security model](SECURITY_MODEL.md), [Release engineering](RELEASE_ENGINEERING.md)
and [current development checkpoint](DEVELOPMENT_PLAN.md).
