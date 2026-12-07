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
Upload via GitHub Release only after explicit publication approval; do not commit
binaries or publish private material. Do not reuse an existing version for
different content.

Use the pinned Debian Bookworm Slim runtime in Quick Setup. Qualify the exact
artifact bytes mounted read-only with host CA, UID 1000, fresh synthetic SQLite,
readiness, restart, login, OAuth PKCE, 16 tools, Code Mode, WSS and distribution.
Test installer lifecycle and preservation of the existing synthetic volume.
Retain prior image evidence; the root Dockerfile is legacy packaging, not a
requirement for this workflow. The existing offline Trivy/CycloneDX image scan
does not scan mounted application artifacts; do not claim a new scan was run.

## Release boundary

A passing local build is a **source candidate**, not a deployment or publication approval. RC1 has actual HTTPS/ChatGPT OAuth evidence for the reviewed owner deployment; off-host recovery, full redistribution notices, signing and native installer acceptance remain separate gates. Stable requires an exact candidate qualification after any version/source change. See [current release evidence](DEVELOPMENT_PLAN.md). Until independent release-signing approval, `/worker/install*` and `/worker/dist/*` remain HTTP 503. A new immutable tag/digest requires explicit release authorization; do not rewrite `v2.0.0-rc.2`.
