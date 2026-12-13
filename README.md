# mcp_worker

Self-hosted Model Context Protocol (MCP) gateway for authorized operations on
your own computers and servers. One Rust gateway, one SQLite database,
a React dashboard and native Workers connected over outbound authenticated WSS.
No separate AI agent, inbound SSH dependency, Redis or MySQL is required.

## Architecture

| Component | Repository candidate |
| --- | --- |
| Rust Gateway | 4.1.5 — `gateway/` |
| Native Rust Worker | 3.0.6, Linux AMD64 — `worker/` |
| Rust Updater | 0.1.4, Linux AMD64 — `updater/` |
| Web dashboard | React — `web/` |
| Build and release | Direct Git, `scripts/` and `dist/` |

The repository candidate is built and regression-tested, not approved for
production or native distribution. Production remains Gateway 4.1.4, Worker
3.0.5 and Updater 0.1.3. Rust is the primary implementation. Linux AMD64 is the accepted native
Worker target; Windows rollout and other native targets are not fully qualified.
Personal Go compatibility remains available for existing installations and
legacy platforms. See [Rust Worker](worker/README.md) and
[legacy Go lifecycle](legacy/go/README.md).

The AI client handles conversation and reasoning; the gateway authorizes and
routes tool requests; the Worker executes them under its actual OS account.
Clients must support remote MCP and OAuth 2.0 authorization code with PKCE.

## Get started

### 1. Gateway

Use the independently reviewed immutable Git commit and SHA-256 manifest.
Repository [candidate artifacts](dist/) (not release-approved).
Build source checkpoint: `8b9ab1badc207f3fb9a4109a7de9022d31beed95`.
Manifest SHA-256: `5534ab36da532ca08257a3a855c141212b11a55f26e0e6a0b8c81530e3a9d150`.
Native bundle manifest: `cf2cb35dd94769bb9edbbeb9bb893d6fb6d8800b6dca136e254d93033a25f073`.
Gateway regression: 253 passed, 0 failed, 1 ignored. Native compatibility,
lifecycle, dependency review and independent approval remain outstanding.
Pin the artifact-bearing commit separately from the source checkpoint.

Separate deployed Gateway/Web baseline (2026-12-13):
[`91278d9672a765f95a565308cff09bc5067bcb45`](https://github.com/mathew15064/mcp_worker/tree/91278d9672a765f95a565308cff09bc5067bcb45/dist).
The top-level `dist/SHA256SUMS` SHA-256 is
`406a4e169fe281af5355f9f9430747050eb312379d33f90d91b5ceb9533b54ea`.

Build on DEV only, with pinned builders and locked dependencies:

```sh
./scripts/build.sh auto --plan
./scripts/build.sh auto
./scripts/build.sh auto --verify
```

The layout migration rebuilt the three Rust components under the version
gate; Web inputs and assets are unchanged. Older immutable artifacts and
approvals remain pinned to their original commits. Integrity verification
is not release authorization. The current deployment retains the separate
reviewed Personal Go bundle and the persistent SQLite mount. It uses the
previously accepted cutover and independent rollback procedure; the reusable
Direct Deploy driver remains a DEV candidate. Do not initialize existing data.
The legacy archive installer is consolidated in `scripts/setup.sh`
(with an explicit `--source` mode); the manual Compose file is
`scripts/compose.yml`. Neither is a Direct Git installer.
See [release engineering](docs/RELEASE_ENGINEERING.md),
[legacy archive setup and manual Compose](docs/QUICKSTART.md) and
[backup and restore](docs/BACKUP_RESTORE.md).

### 2. Worker

On a fresh, trusted Linux AMD64 host with systemd, the **Admin → Workers →
Install Worker** or **My Workers** page offers Rust Quick Install when
Personal enrollment policy allows it. The current installer is owner-managed,
unsigned and requires explicit root authority; it refuses existing Worker
homes and services. Independently review the installer source and SHA-256
before executing it as root. The latest repository Web command requires an independently approved installer
SHA-256 before download or execution. The deployed Web baseline does not yet
enforce that prompt. A server-supplied checksum alone is not a trust root.
Obtain both installer and release manifest pins independently.

The Quick Install [Worker 3.0.5 and Updater 0.1.3 bundle](https://github.com/mathew15064/mcp_worker/tree/aa0392e4d81e2901c1781c63f240da99cd17fcb2/dist/worker)
uses the independently reviewed nested manifest SHA-256
`64563359d05ca64f6167e287810a608b479b86a117cfd92813867587cdf273ad`.
The [installer source at the deployed commit](https://github.com/mathew15064/mcp_worker/blob/91278d9672a765f95a565308cff09bc5067bcb45/rust-backend/installers/rust-linux.sh)
has SHA-256
`6112ffcdf783866d6b5e640f9e15b7ceae08c88d9ac739d36f416e3b276996c5`.

Use the short-lived one-time enrollment token only at the hidden terminal
prompt. Confirm the new identity and authenticated MCP execution. For existing
Workers, use reviewed maintenance instead of reinstalling or resetting the UUID.
The Updater is an independent, owner-invoked maintenance executable; automatic
release discovery and fleet updates are not enabled. Preserve configuration,
identity, approval, previous executable and independent rollback.

The Personal Go installer remains available for supported legacy platforms.
Canonical signed distribution is separate and remains fail-closed (HTTP 503).
Full clean-host Rust installer E2E and remaining Chromium legacy regression
were deferred; deployed assets and endpoint verification do not replace them.

### 3. Connect a compatible AI client

Create an OAuth client with its exact callback URI, use
`https://YOUR_MCP_HOST/mcp`, and configure the client ID and secret privately.
Start with `mcp_worker.read`; add `mcp_worker.terminal` only when needed.
Call `runtime_info` and `terminal_list`, then select the intended Worker UUID.
See [remote MCP and OAuth](docs/REMOTE_MCP.md).

## MCP tools (16)

| Category | Tools | What they do |
| --- | --- | --- |
| Discovery | `runtime_info`, `terminal_list` | Server identity, registered Workers and connection state |
| Execution | `workspace_exec`, `artifact_collect` | Authorized commands and collected artifacts |
| Files | `file_read`, `file_write`, `file_patch` | Read, replace and patch files |
| Repositories | `repo_snapshot`, `git_diff`, `code_search` | Inspect source, changes and code |
| Checks | `check_run` | Run configured checks/tests |
| Processes | `process_start`, `process_status`, `process_logs`, `process_stop` | Start, inspect and stop managed tasks |
| Code Mode | `code_mode` | Bounded synchronous JavaScript orchestration of existing tools (Linux Personal Self-hosted) |

Code Mode accepts an explicit Worker UUID, a JavaScript function body, and an optional timeout. Call tools synchronously as `tools.repo_snapshot({repo: "/workspace/project"})`, omitting the Worker/profile in subcalls, then return JSON. Each operation retains its existing authorization. No automatic retries or transactional rollback. Limits: 20 calls, 32 KiB script, 120 s wall time, 16 MiB engine heap, 128 KiB returned JSON. Code Mode subcalls share an in-memory per-OAuth-client rolling 60-second budget using the existing MCP rate setting. Token refresh does not reset that budget; process restart does. A global capacity cap fails closed. Legacy standalone tools and OAuth endpoint limits remain unchanged. Independent automatic client tool selection is not yet verified. See [security boundaries](docs/SECURITY_MODEL.md).

Tools accept `worker: "<UUID>"` for explicit Worker selection. Legacy `profile` arguments remain supported for compatible older workflows.

## Security and operations

Workers are not shell sandboxes. Path restrictions do not constrain arbitrary
shell commands, and a root Worker inherits root authority. Use least privilege,
trusted HTTPS, scoped OAuth access, ownership, revocable credentials and audit
records. Keep enrollment tokens, credentials and encryption keys out of Git,
chat and logs. Preserve SQLite, identity and encryption keys during maintenance.
Passkey, CSRF and optional Turnstile protections remain in place. Never bypass
the signed-release gate or grant unsigned artifacts signed trust.

## Documentation

- [Architecture](docs/ARCHITECTURE.md) · [Admin reference](docs/ADMIN_REFERENCE.md)
- [Security model](docs/SECURITY_MODEL.md) · [Security reporting](SECURITY.md)
- [Release engineering](docs/RELEASE_ENGINEERING.md) · [Development evidence](docs/DEVELOPMENT_PLAN.md)
- [Backup and restore](docs/BACKUP_RESTORE.md) · [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)
- [License](LICENSE) · [Third-party dependencies](docs/THIRD_PARTY_DEPENDENCIES.md)

Historical release packages remain available at their immutable Git commits.
The active tree retains the legacy fixtures required by native regression tests.
