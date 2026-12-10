# Changelog

## v4.1.4 / Worker v3.0.4 — 2026-12-10 (owner-managed candidates)

- Consolidate the nullable CWD hotfix and update the Serde family to 1.0.230; Gateway serde_json 1.0.157.
- Preserve Gateway contracts, SQLite, UI and Personal Go Worker bundle; use the existing pinned GNU/MUSL builders.
- Retain the independently published Updater 0.1.2 only subject to exact-artifact compatibility and advisory review; its modernization is not shipped in this release.
- Performance benchmark deferred; security and exact-candidate lifecycle gates remain subject to qualification. No Stable, signing, publication or deployment approval.

## v4.1.3 — 2026-12-10 (Personal Self-hosted patch candidate)

- Clarify MCP server instructions and tool descriptions, including actual shell and Code Mode side effects.
- Correct the check_run destructive annotation; client confirmation behavior may change.
- Preserve public error codes and audit codes while reporting known Worker diagnostic causes without exposing raw Worker messages.
- Preserve 16 tools, input schemas, authorization and uncertain-mutation handling. No database, UI, Worker or dependency changes.
- Source candidate only; publication, deployment and any Stable claim require separate qualification and approval.

## Worker v3.0.3 — 2026-12-10 (CWD hotfix)

- Fix Rust Worker 3.0.2 rejecting the gateway's nullable `cwd` in workspace
  execution and managed process starts. Missing, null and empty CWD use the
  existing configured default; explicit paths retain anchored validation.
- Add worker regression tests and gateway qualification for omitted CWD in
  `workspace_exec`, `check_run`, `process_start` and `code_mode`.
- Consolidate the existing owner-managed hotfix into DEV; no new release or deployment.

## v4.1.0-rc.1 — 2026-12-07 (Personal Self-hosted RC)

- Source tag resolves to commit `d1d1f12b64e4be6e57cb94a1becba8894072f86a`.
- Adds bounded Linux Code Mode as the sixteenth MCP tool; preserves the
  fifteen legacy contracts, OAuth, WSS, SQLite and existing Worker/UI artifacts.
- Owner-approved production cutover completed with verified local encrypted
  backup and previous Rust/Node rollback artifacts retained.
- Final source regression: 668 passed, zero failed or ignored (70 suites);
  strict all-target Clippy passed. Actual ChatGPT integration: six of seven
  gates passed; independent automatic tool selection remains unverified.
- Personal Self-hosted only. No public binary release or Stable approval.
  Off-host recovery remains blocked. See [release evidence](docs/DEVELOPMENT_PLAN.md).

## v4.0.0-personal-rc.1 — 2026-12-06 (historical Personal Self-hosted candidate)

- Source commit `9b8aef7537c29b3db236c3c09e92cb06fe5bbb1d`.
- Rust-only active gateway, fifteen MCP tools, SQLite and pinned Personal
  Worker distribution; retained independent Node rollback.
- Superseded in the reviewed owner deployment by 4.1 RC1. Historical
  qualification remains separate from the current release.


## v2.0.0-rc.2 — 2026-11-15 (public Docker image candidate)

- Published Linux/amd64 Docker image `mathew15604/mcp-worker:2.0.0-rc.2` from
  source commit `b237d156ff49669127bfafdf700d4886746f29a5`.
- Immutable OCI index digest: `sha256:001bb9642fd5b5098c29cecc15dc466f29c66e3a5d6d7725be84b9565134ca3b`.
- Simplified source: retired Railway deploy/CI assets, stale reports,
  global npm from the running image, and legacy Node Worker agent/CLI.
  The Go Worker is the only shipped Worker implementation.
- Verified locally: 169 Node tests passed (0 failed, 9 skipped), real Go
  Worker WSS/OAuth 3/3, Chromium 16/16, Go unit/race/vet, Docker provenance,
  non-root HTTP health, and Trivy app/MySQL 0 HIGH/CRITICAL.
- Existing enrolled identities are not changed. Public signed Worker
  distribution remains disabled (HTTP 503); external ChatGPT HTTPS and
  offsite restore are not yet release-certified. Linux/amd64 only.
- No Railway deployment, CI/CD or `latest` Docker tag.

## v2.0.0-rc.1 — 2026-11-15 (historical Docker image candidate)

- First public standalone Linux/amd64 Docker RC, sourced from
  `ee27c57b5bba0d9e71693efeeb4702c4f1a839ea`.
- Image digest: `sha256:d520acbefafc64f45f6217e95e35271c1be716c2c2c37f0b12295cae8aff2bf5`.
- Includes the initial Worker-only MCP service, OAuth, admin UI, local
  Docker quickstart and signed-distribution fail-closed controls.
- This version remains published for reproducibility; it is not
  overwritten by the `rc.2` update.
