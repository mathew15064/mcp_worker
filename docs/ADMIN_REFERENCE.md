# Administration and development reference

This document describes the Rust Gateway 4.1.5 candidate Admin, OAuth and Worker interfaces; production remains 4.1.4.

## Storage

The application uses a local **SQLite** database through Rust SQLx at `DATABASE_PATH` (Docker default `/app/data/mcp_worker.sqlite`), with WAL, foreign keys, `busy_timeout=5000`, schema validation and `integrity_check`. Docker uses **one persistent app-data volume** hosted on local storage; never host the database on a shared network filesystem.

By default a gateway takes an **exclusive** lease on its data directory, so a second process on the same volume is refused at startup. A deliberate active-active pair is configured with `MCP_WORKER_CLUSTER_ID` and `MCP_WORKER_CLUSTER_PEERS` on every member: each member then takes a **shared** lease and per-Worker socket ownership is tracked in the `worker_gateway` table instead. See ARCHITECTURE.md ("Active-active gateway pair").

For the legacy archive installer, `sh scripts/setup.sh --source --init` is for an entirely new source-mode installation. It initializes the validated SQLite schema and an initial admin identity; `sh scripts/setup.sh --source --start` starts without reset. Use the saved installation identity and independently verified archive, not Direct Git dist/. Admin → Settings → Database is **read-only status**; there is no database-connection form or server-side setup action.

Storage state:
- `UNCONFIGURED`: no SQLite database exists yet. Production serve refuses startup; use explicit init-fresh only for a new empty volume.
- `READY`: SQLite schema and integrity validated; OAuth, Users, Workers and settings may operate.
- `DEGRADED`: startup validation failed; do not erase or recreate the database as a workaround.

An obsolete bootstrap file causes a **fail-closed startup refusal**. Fresh initialization requires a clean project and empty volume; existing compatible SQLite volumes require a separately approved migration.

### MCP request audit retention

The owner may explicitly set `MCP_AUDIT_MAX_RECORDS=200` in the Gateway process
configuration (positive integer 1–100000). Unset means unlimited, preserving
existing behavior. Invalid production configuration refuses startup. When enabled,
each new audit write atomically retains the newest configured number of MCP request
records, ordered by `created_at DESC, id DESC`, regardless of outcome or owner.
This includes Code Mode audit rows. Older audit detail is no longer available;
retain any required independent historical archive before enabling the policy.
A compact witness of actual successful `runtime_info` calls is kept per OAuth
client row outside the rolling audit window, with current active/unowned client
checks still required for onboarding. Terminal connection audit is unaffected.
There is no automatic VACUUM or startup pruning; pages are available for SQLite
reuse. Changing the environment requires a separately authorized restart.

## Identity and security

The infrastructure Admin authenticates with `ADMIN_USERNAME` (default `admin`) and `ADMIN_PASSWORD`. Application Users have independent database-backed identities, sessions, OAuth clients and Worker ownership constraints. Encrypted settings and credentials rely on the stable `APP_ENCRYPTION_KEY`. Keep `ADMIN_PASSWORD`, `SESSION_SECRET`, and `APP_ENCRYPTION_KEY` private and persistent, and restore the matching set with a recovery snapshot. Do not create new secrets atop an existing volume.

The installer creates `.env.setup` with the project/port and **three generated secrets** (mode `0600`). It refuses obsolete installer credentials or a conflicting project volume so a fresh setup cannot silently replace an existing installation. There is no MySQL client or importer in the source build.

## Authorized credential administration (@su)

Follow the [security model](SECURITY_MODEL.md#authorized-administration-convention-su).
The prefix describes a scoped user request; it does not provide a new
authentication mechanism or change an application's credential policy.

| Requested operation | Existing supported interface | Verify without disclosing secrets |
| --- | --- | --- |
| Change own database-user password | Signed account session, CSRF-protected account password form | New sign-in succeeds; old password, sessions and owner OAuth grants are rejected |
| Admin reset of a database-user password | Authenticated Admin Users action with CSRF and the exact user record | New sign-in succeeds; prior sessions and owner OAuth grants are invalidated |
| Rotate a confidential OAuth client secret | Authenticated Admin or owner-scoped client rotation action with CSRF | Client authenticates using the new secret; old client secret is rejected |
| Revoke existing OAuth grants | Existing authorized client revoke action | Prior access/refresh grants are no longer accepted |

Enter a new password through the application's protected form or another
approved secret-input interface, not in a chat prompt, shell argument, MCP
payload or audit record. A password update does not require retrieving the
previous password or its hash. Successful password changes require a fresh
session; do not report successful authentication solely from a healthy service
or a mutation response. The infrastructure Admin is configured separately from
database users; its environment-managed credential is not changed by the User
reset action. Do not reinitialize the deployment or rotate the application
encryption key as a password recovery method.

OAuth client rotation retains previously issued grants by design. Revoke them
separately when explicitly required. The existing authorized browser interface
displays newly issued client secrets once (and uses no-store responses); this
is not a general-purpose secret retrieval API. Use the protected browser
interface to supply the destination through its approved configuration or secret
manager. Never route the value through AI context, command arguments or MCP
output. If delivery is uncertain after rotation, verify state before retrying;
a lost response is not evidence of rollback.

For external applications or cross-Worker access, use the target application's
supported administration interface and destination-specific credentials or an
existing independently authorized secret-manager sharing mechanism. No integrated
cross-Worker secret manager has been established by this project review. If the
secure input or sharing mechanism is unavailable, stop and report the
prerequisite rather than introducing a generic secret transfer or extraction
path. Test only with disposable databases and synthetic credentials.

## Admin application

Use `/admin` for the overall runtime status, `/admin/onboarding` for Getting Started, `/admin/settings/database` for SQLite state, and `/admin/settings/mcp`, `/admin/settings/telegram`, `/admin/settings/turnstile`, `/admin/settings/runtime` for configuration. OAuth clients, Workers, terminal profiles and request audit are protected by the existing Admin and user-scoped authorization checks.

OAuth uses authorization code with PKCE and exact redirect URIs; access/refresh tokens have expiry and revocation. Worker enrollment is short-lived, single-use and ownership-aware. Native Rust Workers and compatible Go Workers use outbound WSS signed challenge authentication.

**Canonical signed Worker distribution remains blocked:** `/worker/install*` and `/worker/dist/*` return **HTTP 503** until separately approved release-signing material exists. Do not bypass signature gates.

## Development

For an isolated developer checkout, use the locked Rust build, regression and
Clippy gates, npm --prefix web run build/lint, and Go tests described in
[Release engineering](DEPLOY.md).

Tests use disposable SQLite databases; any skipped Docker/native Worker/remote integration checks must be reported explicitly. Never run database tests against a real installer volume. A disposable Docker integration test should validate fresh install, restart and core HTTP/OAuth/Worker contracts. No database-import step is required.

## Health and recovery

`/healthz` reports process liveness and storage state. `/readyz` returns HTTP 200 only when SQLite is operational; it may return 503 while explicit initialization is pending or database validation has failed. A healthy process does not imply that an OAuth client or Worker has authenticated.

For consistent WAL snapshots and independent restore drills see [Backup and restore](BACKUP_RESTORE.md). For local installation see [Quickstart](QUICKSTART.md), and for remote HTTPS endpoints see [Remote MCP](REMOTE_MCP.md). A new Docker image, deployment, migration of real data or modification to existing Worker trust roots requires separate owner approval.

## Cloudflare Turnstile

Admin → Settings → Turnstile accepts a public Site Key and AES-256-GCM encrypted Secret Key. The secret is never read back into the browser; leaving its field blank keeps the current encrypted credential. CAPTCHA is off by default and can be enabled **only after** the real Test configuration challenge passes for that exact Site/Secret pair; a keyed SHA-256 fingerprint prevents accidental activation with changed or unverified keys. Test configuration is a **real widget challenge** verified by Cloudflare Siteverify, not a check that a key is syntactically plausible. Monitoring stores only bounded aggregate pass/fail counters, timestamp and sanitized error identifiers, not captcha response tokens.

When enabled, both the React and legacy HTML Login and Registration flows must submit a freshly generated single-use Turnstile token. The backend validates Siteverify success, hostname (except Cloudflare's official test keys, which are prohibited in production), and action. Missing, expired, duplicate, and unavailable checks fail closed. Existing login and registration rate limits and CSRF checks remain effective. OAuth authorization/token endpoints, MCP and Worker WSS are unchanged. Turnstile reduces bot form submissions but does not protect an already stolen Admin session or replace MFA.

For local tests, use Cloudflare's official dummy site/secret keys. Never place a production Secret Key into a test fixture or Git repository. Rotating an application encryption key without migrating stored credentials makes them unreadable.
