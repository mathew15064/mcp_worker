# SQLite-only release engineering (Personal Self-hosted)

The artifact-runtime workflow distributes locally built application files
independently of one pinned official Debian runtime and one persistent SQLite
volume. No custom application image, GHCR or GitHub Actions build is required.
The earlier image-based release artifacts remain available for recovery.

## Source checks

Use locked Rust build/test and strict Clippy, locked React build/lint and Go
module verification, tests, vet and reviewed cross-builds. Run actual HTTPS,
MCP, browser, Worker and SQLite migration/rollback gates using synthetic
fixtures. Keep the historical Node baseline separate from the active checkout.
No root npm server package or Node runtime build is required.

## Package an isolated candidate

Build the optimized Rust binary and React assets locally, and retain the
reviewed Personal Worker bundle. For RC2, reuse the already qualified artifacts:
mcp-worker, ui/ and worker-personal/ (unchanged pinned 2.4.3 bundle). Do not include
source, private environment, credentials, SQLite, or recovery keys. Owner-managed
2.4.4 Worker executables are separate artifacts, not canonical signed distribution.

Create a private staging directory containing only those application files.
Normalize directory permissions to 0755, binary mode to 0555, and readable
UI/manifest files to 0644; retain Worker executable modes. Generate a canonical
SHA256SUMS of regular files with relative paths (no leading ./), for example from
inside the staging directory:

```sh
find mcp-worker ui worker-personal -type f -print | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
sha256sum SHA256SUMS
```

Archive the staging contents and record the archive and manifest SHA-256 in
independently reviewed release metadata with exact source commit and runtime pin.
By default upload via GitHub Release only after explicit publication approval;
do not commit binaries unless the owner explicitly approves immutable Git-tracked
owner-managed artifacts as a separate distribution. Never publish private material. Do not reuse an existing version for
different content.

Use the pinned Debian Bookworm Slim runtime in Quick Setup. Qualify the exact
artifact bytes mounted read-only with host CA, UID 1000, fresh synthetic SQLite,
readiness, restart, login, OAuth PKCE, 16 tools, Code Mode, WSS and distribution.
Test installer lifecycle and preservation of the existing synthetic volume.
Retain prior image evidence; the root Dockerfile is legacy packaging, not a
requirement for this workflow. The existing offline Trivy/CycloneDX image scan
does not scan mounted application artifacts; do not claim a new scan was run.

## Reusable owner-managed rollout and rollback

Use the exact qualified artifact for each target platform. Build once per release,
record source commit, artifact SHA-256 and manifest pin; verify both published
and locally staged bytes. Do not rebuild per host or use mutable branch URLs as
provenance. Previously approved immutable owner-managed Git artifacts are separate
from the canonical signed distribution; any future publication requires explicit
approval. Never make an unsigned artifact eligible for the signed updater.

Before cutover, verify target UUID, account, service model, current binary and
recovery path; check disk/RAM and active workloads. Stage before stopping; do not
interrupt unrelated workloads without explicit scope. Retain configuration, state,
identity, permissions, previous executable and service settings. Use a bounded
local transaction with rollback that does not depend on the upgraded connection.
For Linux Type=simple services, allow bounded PID-file readiness (up to 20 seconds)
and verify the actual /proc executable; a premature PID-file check caused a prior
rollback. Require external authenticated MCP confirmation within a bounded window
(90 seconds in the qualified rollout); preserve the local rollback trap and
ExecStopPost recovery where applicable. Do not replace transient scopes with a
new service model without approval; record their reboot limitations.

For Windows, use the existing account/session and native Limited/Interactive
scheduled-task mechanism where applicable, retain the previous binary, use atomic
File.Replace, wait for process/child termination and verify the executable and
identity. Remove the one-shot maintenance task after acceptance; keep the existing
PowerShell policy and access controls unchanged. Never substitute a privilege or
execution-policy bypass for a platform-specific recovery procedure.

Accept only after authenticated MCP execution on the exact Worker UUID and checks
of identity, version/hash, service state and rollback evidence. Roll out sequentially
with one qualified lifecycle pilot per exact relevant artifact; stop on a blocker,
record the failed transaction and diagnose before any retry. Do not replay an
uncertain mutation. Roll back Workers before Gateway when needed; preserve current
SQLite and never blindly restore a stale snapshot. Stop writers before an offline
exclusive WAL checkpoint, fail closed on residual WAL or busy readers, and verify
integrity, foreign keys and encrypted recovery evidence. Keep the independent
backup/Gateway RAM and disk guards unchanged. Local recovery is not off-host recovery.

## Release boundary

A passing local build is a **source candidate**, not a deployment or publication approval. RC1 has actual HTTPS/ChatGPT OAuth evidence for the reviewed owner deployment; off-host recovery, full redistribution notices, signing and native installer acceptance remain separate gates. Stable requires an exact candidate qualification after any version/source change. See [current release evidence](DEVELOPMENT_PLAN.md). Until independent release-signing approval, `/worker/install*` and `/worker/dist/*` remain HTTP 503. A new immutable tag/digest requires explicit release authorization; do not rewrite `v2.0.0-rc.2`.
