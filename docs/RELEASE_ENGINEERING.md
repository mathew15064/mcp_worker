# SQLite-only release engineering (Personal Self-hosted)

This branch builds **one application image and one SQLite app-data volume**. There is no MySQL image, MySQL driver, online database conversion or dual database mode. The earlier `v2.0.0-rc.2` image/tag is historical and is **not** evidence for this source commit.

## Source checks

Use locked Rust build/test and strict Clippy, locked React build/lint and Go
module verification, tests, vet and reviewed cross-builds. Run actual HTTPS,
MCP, browser, Worker and SQLite migration/rollback gates using synthetic
fixtures. Keep the historical Node baseline separate from the active checkout.
No root npm server package or Node runtime build is required.

## Package an isolated candidate

Build the optimized Rust binary and React assets independently. Prepare a new
private context containing exactly the reviewed root Dockerfile, mcp-worker,
ui/ (web/dist contents) and worker-personal/ (the reviewed manifest and eight
binaries). Verify hashes before and after the Docker build. Use a new local tag
and the pinned local base image; never send the full source checkout or a
database to Docker. Example:

```sh
docker build --network=none --pull=false -t mcp-worker-local:review /private/reviewed-context
```

Run isolated fresh init, readiness, stop/restart, Admin login, OAuth PKCE,
16 MCP tools, Worker identity and distribution gates. Preserve exact source and
image inventory, gate exits and independent maintenance/rollback artifacts.
A local dirty workspace fingerprint is not immutable release provenance.

The separately approved offline Trivy / CycloneDX gate now accepts only the application image:

```sh
T5_ALLOW_LOCAL_TRIVY_SCAN=1 MCP_WORKER_TRIVY_CACHE=/private/scanner-cache \
  sh scripts/release-scan.sh mcp-worker-local:review /private/evidence
```

The scanner image, vulnerability DB and application image must already be cached. This command never pulls, pushes or signs; check vulnerability DB freshness and findings explicitly.

## Release boundary

A passing local build is a **source candidate**, not a deployment or publication approval. RC1 has actual HTTPS/ChatGPT OAuth evidence for the reviewed owner deployment; off-host recovery, full redistribution notices, signing and native installer acceptance remain separate gates. Stable requires an exact candidate qualification after any version/source change. See [current release evidence](DEVELOPMENT_PLAN.md). Until independent release-signing approval, `/worker/install*` and `/worker/dist/*` remain HTTP 503. A new immutable tag/digest requires explicit release authorization; do not rewrite `v2.0.0-rc.2`.
