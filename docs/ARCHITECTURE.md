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
  A configured cluster pair replaces the exclusive lease with a shared lease
  and per-Worker socket ownership, described below.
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

## Active-active gateway pair

Two (or more) gateway processes may serve one deployment behind a load
balancer, sharing one SQLite directory **on one host's local storage**. Every
member sets the same two variables:

- `MCP_WORKER_CLUSTER_ID`: unique ID of this member (`gw1`, `gw2`, ...).
- `MCP_WORKER_CLUSTER_PEERS`: `id=base-url` pairs, comma separated, e.g.
  `gw1=http://127.0.0.1:3333,gw2=http://127.0.0.1:3334`. Each member skips its
  own ID. Base URLs must be plain `http`/`https` origins without credentials,
  query or path.

Setting only one of the two variables, or a malformed value, is a startup
refusal rather than a silent standalone fallback.

Behaviour in cluster mode:

- The data-directory `gateway.lock` is taken as a **shared** lease, so members
  may start together; a standalone exclusive owner is still refused while any
  member holds the shared lease, and vice versa.
- A Worker socket connects to whichever member the load balancer selects
  (`/worker/v1/connect` must be distributed by Worker ID, e.g. consistent hash
  on `x-br-worker-id`). That member records the Worker's **exact signed socket
  generation** in `worker_gateway` and re-asserts it on every heartbeat;
  disconnect and shutdown release it. Rows older than 75 s are pruned at
  startup and marked offline.
- An `/mcp` tool call that resolves to a Worker owned by a sibling member is
  replayed on the owner over the private peer URL with the same bearer token
  and `x-cluster-hop: 1`. The owner re-validates the token against the shared
  database and writes the single audit row. A forwarded request is never
  forwarded again, so a stale ownership row fails closed instead of looping.
- Worker presence in the admin UI considers ownership by any member; tool
  authority, capabilities and dispatch still require the local socket.
- Per-process browser sessions stay in memory, so the load balancer must keep
  a browser on one member (sticky cookie `mcp_worker.sid`).

This is a failover pair on one host, not a scale-out cluster: SQLite remains a
single local file, the surviving member keeps serving when the other dies, and
the Worker reconnects to the survivor within its reconnect backoff.

Follow AGENTS.md for code style and review. No speculative Batch Execute,
Smart Context, stronger CAS, automated retention or additional Code Mode features.
See [Security model](SECURITY_MODEL.md), [Release engineering](DEPLOY.md)
and [current development checkpoint](DEVELOPMENT_PLAN.md).
