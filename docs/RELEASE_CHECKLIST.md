# Rust 4.1 release readiness checklist

Scope: Rust Gateway 4.1.5, native Worker 3.0.6, Updater 0.1.4 candidates and unchanged React UI.
Use verified Direct Git artifacts and retain the independently pinned legacy
Personal Go bundle. Existing-data cutover needs separate authorization.
Historical archive/image/tag releases are distinct.

## Current repository disposition

Source checkpoint `8b9ab1badc207f3fb9a4109a7de9022d31beed95`; manifest SHA-256
`5534ab36da532ca08257a3a855c141212b11a55f26e0e6a0b8c81530e3a9d150`. Smart Build and targeted regression passed: Gateway 253/0/1
(passed/failed/ignored). Native compatibility/lifecycle, dependency review
and release approval remain pending. Production and Quick Install pins
are unchanged.

Previously, main and DEV were synchronized at cleanup commit `109c7dfa91a8f2cdfa6184925bd0770dfccd7eb6`.
Smart Build verified all component inputs and manifests; only Web was rebuilt.
The independent installer pin shell contract passed 8/8 simulated cases.
Browser regression and clean-host installer qualification remain deferred.
The updated Web has not been deployed. See [current evidence](DEVELOPMENT_PLAN.md).

## Historical RC2 and Worker 2.4.5 disposition (2026-12-07)

Gateway RC2 was deployed and accepted for Personal Self-hosted use. Separate
owner-managed Worker 2.4.5 Linux/Windows amd64 artifacts are published and accepted
on the reachable fleet within the recorded scope. One offline target remains
pending. Stable is HOLD; no new signed release, GitHub Release or tag exists.
The [release evidence index](DEVELOPMENT_PLAN.md) records scoped qualification
and limitations; [immutable artifacts](RELEASE_ENGINEERING.md#current-immutable-artifacts)
records the exact commits and checksums. The RC2 archive still contains the pinned
Personal Worker 2.4.3 bundle. The checklist below is for a new candidate, not a
claim that Stable exists or all gates have passed.

- [ ] Verify independent off-host encrypted backup, separate recovery key
  custody and isolated restore before Stable.
- [ ] Prepare the Stable version only after the recovery gate; synchronize
  Cargo.toml/Cargo.lock and the runtime-version assertion without changing
  Worker version or execution behavior.
- [ ] Qualify the exact Stable artifact and pinned runtime: locked regression, strict Clippy,
  runtime identity, full catalog, isolated smoke and focused HTTPS/Go checks.
  Recheck dependency scan freshness; reuse unchanged UI/Go artifacts by hash.
- [ ] Obtain separate release and deployment approval.

## Candidate checklist

- [ ] Source tree clean, Cargo.lock, web/package-lock.json and legacy/go/go.sum match reviewed manifests, one SQLite runtime adapter and no MySQL library/image/importer; record the exact Git SHA.
- [ ] Locked Rust regression, strict Clippy, React typecheck/build/lint, applicable legacy Go tests and cross-builds, and no unexpected skips; verify the fifteen unchanged legacy schemas and the full sixteen-tool catalog.
- [ ] Build application artifacts once from the reviewed source; record immutable source/artifact identities, outer and inner manifests, pinned runtime digest, non-root access and private SQLite volume. Verify provenance limitations and published bytes; no custom application image is required.
- [ ] Run isolated fresh legacy archive setup (`sh scripts/setup.sh --init` in the restructured checkout; `sh quick-setup.sh --init` at the original pinned commit) with independently reviewed manifest pin, Admin login, User/OAuth PKCE, Worker registration, WSS, audited tool calls, restart persistence and permission guards. Verify update/rollback against synthetic data; do not initialize an existing volume.
- [ ] Confirm unauthenticated MCP requests are rejected, retired Dev/Hosted routes return 404 and public signed Worker distribution returns HTTP 503. Verify authenticated pinned Personal distribution. Do **not** disable the gate to claim a release pass.
- [ ] Run available Go test/race/vet and native signed installer negative/rollback tests. Record unavailable native OS/browser tests as NOT_TESTED.
- [ ] Scan the pinned runtime and application/Worker artifacts for dependencies, licenses and vulnerabilities; document scanner DB recency, notice coverage and SBOM limitations. An image-only scan does not cover mounted binaries.
- [ ] For external client use: separately certify HTTPS reverse proxy, OAuth discovery/consent/PKCE, WSS transport, cookie security and exact public origin.
- [ ] For stable Worker distribution: separately approve production signing material and target-platform native installer acceptance.
- [ ] If real users/data will be retained, obtain separately approved backup/restore and rollback proof; no backup/restore gate is required to **reset a disposable development database**.

No Git push, deployment, production signing, registry publication or existing-data deletion is implied by this checklist. See [local release engineering](RELEASE_ENGINEERING.md), [quickstart](QUICKSTART.md) and [signed Worker policy](WORKER_SIGNED_RELEASE_POLICY.md).
