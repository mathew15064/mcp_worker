# Rust 4.1 release readiness checklist

Scope: standalone Docker application from a **clean and reviewed source commit**; actual existing-data cutover needs separate authorization. An older `v2.0.0-rc.2` image/tag remains a distinct historical build.

## Current RC1 disposition (2026-12-07)

RC1 is deployed and qualified for Personal Self-hosted use; Stable is HOLD.
The [release evidence index](DEVELOPMENT_PLAN.md) records the exact source,
artifacts, 668/668 final regression, scoped security and remaining gaps.
The checklist below is for a new candidate, not a claim that Stable exists.

- [ ] Verify independent off-host encrypted backup, separate recovery key
  custody and isolated restore before Stable.
- [ ] Prepare the Stable version only after the recovery gate; synchronize
  Cargo.toml/Cargo.lock and the runtime-version assertion without changing
  Worker version or execution behavior.
- [ ] Qualify the exact Stable binary/image: locked regression, strict Clippy,
  runtime identity, full catalog, isolated smoke and focused HTTPS/Go checks.
  Recheck dependency scan freshness; reuse unchanged UI/Go artifacts by hash.
- [ ] Obtain separate release and deployment approval.

## Candidate checklist

- [ ] Source tree clean, Cargo.lock, web/package-lock.json and worker-go/go.sum match reviewed manifests, one SQLite runtime adapter and no MySQL library/image/importer; record the exact Git SHA.
- [ ] Locked Rust regression, strict Clippy, React typecheck/build/lint, Go tests and cross-builds, and no unexpected skips; verify the fifteen unchanged legacy schemas and the full sixteen-tool catalog.
- [ ] Build a fresh local single-app Docker image and verify its commit/tree labels, non-root runtime and private SQLite volume and Rust runtime.
- [ ] Run isolated fresh `./setup.sh --init` with three generated secrets, Admin login, User/OAuth PKCE, Worker registration, WSS, audited tool calls, restart persistence and permission guards.
- [ ] Confirm unauthenticated MCP requests are rejected, retired Dev/Hosted routes return 404 and public signed Worker distribution returns HTTP 503. Verify authenticated pinned Personal distribution. Do **not** disable the gate to claim a release pass.
- [ ] Run available Go test/race/vet and native signed installer negative/rollback tests. Record unavailable native OS/browser tests as NOT_TESTED.
- [ ] Scan the single image and generated Worker binaries for dependencies, licenses and vulnerabilities; document the scanner DB recency and third-party notices.
- [ ] For external client use: separately certify HTTPS reverse proxy, OAuth discovery/consent/PKCE, WSS transport, cookie security and exact public origin.
- [ ] For stable Worker distribution: separately approve production signing material and target-platform native installer acceptance.
- [ ] If real users/data will be retained, obtain separately approved backup/restore and rollback proof; no backup/restore gate is required to **reset a disposable development database**.

No Git push, deployment, production signing, registry publication or existing-data deletion is implied by this checklist. See [local release engineering](RELEASE_ENGINEERING.md), [quickstart](QUICKSTART.md) and [signed Worker policy](WORKER_SIGNED_RELEASE_POLICY.md).
