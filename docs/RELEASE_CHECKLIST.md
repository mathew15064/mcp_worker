# Rust 4.0 release readiness checklist

Scope: standalone Docker application from a **clean and reviewed source commit**; actual existing-data cutover needs separate authorization. An older `v2.0.0-rc.2` image/tag remains a distinct historical build.

- [ ] Source tree clean, Cargo.lock, web/package-lock.json and worker-go/go.sum match reviewed manifests, one SQLite runtime adapter and no MySQL library/image/importer; record the exact Git SHA.
- [ ] Locked Rust regression, strict Clippy, React typecheck/build/lint, Go tests and cross-builds, and no unexpected skips; verify the 15-tool MCP schema hash against baseline.
- [ ] Build a fresh local single-app Docker image and verify its commit/tree labels, non-root runtime and private SQLite volume and Rust runtime.
- [ ] Run isolated fresh `./setup.sh --init` with three generated secrets, Admin login, User/OAuth PKCE, Worker registration, WSS, audited tool calls, restart persistence and permission guards.
- [ ] Confirm unauthenticated MCP requests are rejected, retired Dev/Hosted routes return 404 and public signed Worker distribution returns HTTP 503. Verify authenticated pinned Personal distribution. Do **not** disable the gate to claim a release pass.
- [ ] Run available Go test/race/vet and native signed installer negative/rollback tests. Record unavailable native OS/browser tests as NOT_TESTED.
- [ ] Scan the single image and generated Worker binaries for dependencies, licenses and vulnerabilities; document the scanner DB recency and third-party notices.
- [ ] For external client use: separately certify HTTPS reverse proxy, OAuth discovery/consent/PKCE, WSS transport, cookie security and exact public origin.
- [ ] For stable Worker distribution: separately approve production signing material and target-platform native installer acceptance.
- [ ] If real users/data will be retained, obtain separately approved backup/restore and rollback proof; no backup/restore gate is required to **reset a disposable development database**.

No Git push, deployment, production signing, registry publication or existing-data deletion is implied by this checklist. See [local release engineering](RELEASE_ENGINEERING.md), [quickstart](QUICKSTART.md) and [signed Worker policy](WORKER_SIGNED_RELEASE_POLICY.md).
