# Signed Go Worker — local-only release candidate and trust-root policy (T2)

> **Historical T2 policy snapshot.** The NO-GO below applies to the
> MCP **server-hosted** Worker binary distribution routes, which remain HTTP 503.
> The independently published GitHub signed Worker v2.0.0 is described in
> `worker/README.md` and is a separate distribution. The original T2 restriction
> on *all* account-user enrollment was superseded by the reviewed Hosted v3
> Personal Worker policy: approved users may receive hashed, short-lived,
> one-use **account-bound** enrollment tokens through the authenticated API
> while Admin permits it. Issuance cannot override signing, publish unsigned
> server-hosted binaries, change a trust root, or mark a Worker Hosted/attested.


**Status: NO-GO.** No production signing key, approved version/commit, or approved
release artifacts exist. Public routes `/worker/install*` and `/worker/dist/*`
must continue to return HTTP 503 `WORKER_SIGNED_RELEASE_PENDING`.
This document defines a future owner-operated process; it authorizes **no**
public tag, GitHub Release, installer, binary, deployment or key creation.

Authenticated Admin may separately generate a one-use token to enroll a
**manually built development Worker** from reviewed source. This is not a
signed release approval, does not make any public download available, and
must not be treated as permission to distribute prebuilt unsigned binaries.
Remote Worker connectivity requires trusted HTTPS; avoid plaintext HTTP over
the public Internet. Ordinary account-user token issuance stays fail-closed.

## Trust model and enforced invariants

- The owner independently authenticates the installer script and its embedded
  `APPROVED_WORKER_RELEASE` pin. An installer downloaded from an untrusted
  endpoint is **not** a root of trust, even if it verifies its subsequent
  artifacts. Transport HTTPS is required for public distribution.
- Installer artifact downloads require HTTPS without protocol-downgrade
  redirects; only disposable loopback verification fixtures permit HTTP. The
  Windows script disallows redirects. The release origin must be separately
  reviewed and controlled by the owner.
- The reviewed pin supplies **all** of: strict `x.y.z` version, full 40-character lowercase
  source SHA, base64-encoded PEM RSA public key and independently approved
  RSA SPKI DER SHA-256 fingerprint, and (only for an explicit
  rotation) `previousPublicKeySha256`. None is configurable by an environment
  trust-key override. Missing pins fail closed. Each semantic version component
  has no leading zero except `0`. Git review and offline signing require exact full SHA equality, never an
  abbreviated commit prefix.
- The detached RSA/SHA-256 signature authenticates the **exact bytes** of
  `SHA256SUMS`. That manifest authenticates `WORKER_RELEASE` (exact
  `version=...\ncommit=...\n`) and every platform binary. Installers verify
  signature, checksum, metadata and chosen binary before installation. The
  **executed downloaded binary** must print a single-line identity with
  `worker_mcp x.y.z commit=<sha> runtime=...`, matching signed metadata before
  replacement; merely exiting successfully on `version` is insufficient.
  The release signer and installers require the exact canonical sorted nine-entry
  manifest, with lowercase checksums, LF endings and no missing, additional,
  reordered or signer-symlink artifacts. No signing workflow is permitted in public CI.
- After first successful install, the installer records the SPKI DER SHA-256
  fingerprint in `release-key-sha256` alongside `release-version` and
  `release-commit` and `release-manifest-sha256`. Subsequent releases must
  match that key, never downgrade semver and never reuse the version for
  different source or manifest digest. Missing/corrupt key records fail closed; migration requires a
  dedicated reviewed procedure rather than silent adoption.
- An **authorized one-way key rotation** requires a newly reviewed installer
  pin signed by the **new** key, plus the exact **old** SPKI SHA-256 in
  `previousPublicKeySha256` and a strictly **higher** release version.
  Any other key replacement fails; after rotation, the previous key is not
  trusted again automatically. Changing the public key without this explicit
  owner-reviewed link is **unauthorized replacement**, not rotation.
  Key compromise is a security incident: revoke distribution, investigate
  identity and artifacts, and obtain a separate owner-approved recovery plan.
- Unix **and Windows** installer semantic versions are compared as exact
  decimal-component strings, avoiding floating-point, JavaScript number, or
  Windows `[version]` integer limits for large version components. The signer
  and both installer implementations compare the **exact canonical
  `WORKER_RELEASE` bytes** (`version=x.y.z\ncommit=<40-hex>\n`) including
  LF endings and EOF; two visually equivalent lines with CRLF, missing final
  newline, extra newline or trailing NUL are not accepted even when resigned.
  Manual rollback (even with a locally saved checksum) remains forbidden.
  Automatic restoration of the previous binary following failed start is
  operational recovery only; it does not authorize installation of an older
  signed release. The recorded version/commit/trust root remain unchanged on
  failed replacement. A deliberate downgrade requires separate security
  review, a new policy and a new signed migration path.
- An approved release signature is **necessary, not sufficient**: the applicable
  approval model still requires review of source provenance, built binary
  behavior, HTTPS origin, artifact inventory, native lifecycle tests and
  explicit release owner consent, with independent technical verification.

## Key custody and rotation approval

The **owner**, not CI or a coding agent, selects and holds the production
private key in an offline signer/HSM or access-controlled signing host.
Never commit a private key, store it in the repository/worktree, expose it in
Docker build contexts, Actions variables/logs, or upload it as an Actions
artifact. The signer accepts only an absolute path to a regular, non-symlink
RSA private-key file **outside** the checkout with permission `0400` or
`0600`. Do not copy the key to a CI runner or paste key contents into logs,
PR descriptions or chat. Use an owner-controlled independent channel to
approve the SPKI fingerprint and exact public key bytes before any pin change.

For a proposed rotation, record an owner-approved change ticket documenting
old and new fingerprints, reason, custodians, target version/commit, artifact
digests, tester results, incident/rollback plan, and the approval model below.
A different new key without the approved old fingerprint is denied by
installers. Do not accept an environment variable, HTTP header, user input or
self-signed manifest as authority to change roots.

### Approval models

The default multi-maintainer model requires **two distinct people** to approve
rotation (key custodian and release reviewer).

For a genuinely single-owner project, the owner may explicitly adopt a
single-owner model through a separately reviewed policy change on the canonical
branch, before approving a rotation under that model. Record the owner's
identity, policy revision, effective date, reason and accepted residual risk:
there is no independent second human to catch a mistaken or compromised owner
approval. Never describe this model as two-person review. Do not apply the
change retroactively to an already published release. The model does not apply
when ownership is shared, authority is disputed, or suspected key compromise
requires a separate incident recovery review.

In the single-owner model, record two separate, dated owner decisions:

1. Key-custody decision: confirm the old fingerprint from a previously trusted
   release, independently derive and compare the new SPKI fingerprint on an
   owner-controlled channel, verify custody and offline backup recovery, and
   authorize the proposed rotation scope. Loss of a key is not proof that it
   has not been compromised.
2. Release decision: review the exact immutable source, version, all nine
   artifact hashes, new and previous fingerprints, signed manifest digest,
   pinned installer bytes and origin, required native test evidence, and
   recovery plan. Record explicit authorization to publish and deploy the
   reviewed tuple separately from the custody decision. Never treat the first
   decision as approval of a future artifact or signature.

Use independently executed verification of public-key fingerprints, signatures,
checksums and installer pins; retain the verification evidence in the change
record. A coding agent, a successful automated test or a repeated approval
message is not a second human reviewer. For either approval model, a missing
required gate remains NO_GO. The approval model changes governance only; it
never weakens RSA verification, old-root linkage, monotonic version checks,
canonical manifests, native acceptance, the server-hosted HTTP 503 gate,
credential custody, or recovery restrictions.

## Reproducible offline RC procedure — **requires prior owner authorization**

1. Check out exactly the owner-reviewed immutable 40-character commit in an
   isolated, clean workspace; confirm `git rev-parse HEAD`,
   `git status --porcelain` (empty), commit ancestry and review of source
   dependencies. Pick a unique never-reused semver without leading zeros,
   and independently record the full 40 characters of the commit.
   The signer checks exact approved 40-character commit equality to `git rev-parse HEAD`,
   refuses dirty sources and symlink manifest/metadata. Do **not** create a tag.
2. Build locally using the approved exact values, e.g.
   `VERSION=X.Y.Z COMMIT="$(git rev-parse HEAD)" ./scripts/build-worker-go.sh`
   (replace examples with approved real values). Check
   `cat worker/bin/WORKER_RELEASE`, verify the commit matches the checked-out
   source, `(cd worker/bin && sha256sum -c SHA256SUMS)`, and inspect all nine
   manifest entries. Execute `worker/bin/worker_mcp-linux-amd64 version`
   and compare **both** embedded version/commit to metadata. Independently
   verify macOS/Windows binary version output in native environments.
3. Run `npm ci --prefer-offline --no-audit --no-fund` **on the PC**,
   then `./scripts/test-signed-worker-local.sh`. This runs Node typecheck,
   build, loopback signed-fixture/negative tests, Go tests with a Go >=1.24
   toolchain, and a temporary local Linux/amd64 Go build with an embedded
   test-only identity. The PC verifier also runs Go 1.24 race/vet and checks two matching
   SHA-256 builds for each of the eight target architectures in a temporary
   deleted directory. A cross-build is not a native installer execution. Run all
   other required Node/integration and native installer tests on each real
   target OS **locally** before release; otherwise mark each unavailable
   target **NOT_TESTED**, never PASS. Store private local test logs and hashes;
   do not execute, rely on or upload anything via GitHub Actions/CI.
4. In the owner-only signing environment, obtain the private key securely
   **outside** the repository, verify permission `0600` or `0400`, and run
   `WORKER_RELEASE_EXPECTED_VERSION=X.Y.Z WORKER_RELEASE_EXPECTED_COMMIT="$(git rev-parse HEAD)" WORKER_RELEASE_EXPECTED_PUBLIC_KEY_SHA256=<independently-approved-64-char-SPKI-sha256> ./scripts/sign-worker-manifest.sh /absolute/outside-source/private.pem`.
   The signer rejects stale signatures and refuses any private key whose derived
   SPKI SHA-256 differs from the separately approved fingerprint. Sign only
   after a fresh unsigned build. The three expected fields are manual
   owner-provided **confirmation inputs**, not a substitute for approval.
   This is an offline manual action, **never** an Actions job.
5. Independently derive and out-of-band compare the public-key fingerprint:
   `openssl pkey -pubin -in public.pem -outform DER -out public.der` followed
   by `sha256sum public.der`. Validate
   `openssl dgst -sha256 -verify public.pem -signature worker/bin/SHA256SUMS.sig worker/bin/SHA256SUMS`.
   Recheck all hashes after signing. Do not upload the signature, key or
   binaries while release approval is pending.
6. Present the owner a review packet: exact source SHA, release version,
   public-key SPKI SHA-256, nine artifact hashes, manifest signature digest,
   local test command/log digests, explicit Linux/macOS/Windows native results
   (including NOT_TESTED), supply-chain provenance, distribution HTTPS address,
   rotation record (if any), and maintenance/restore procedure.
   The owner explicitly approves the exact tuple and pinned installer code,
   then separately approves a narrowly scoped publication/deployment change.
   The existing unconditional Worker HTTP 503 must **not** be removed by
   this task or implicitly by a key update.

## Server distribution storage — opt-in, does not authorize release

The standalone Docker image bundles only the Linux/amd64 runtime Worker; it is
**not** the eight-platform signed distribution. After a separate, approved offline
release/signing process, the owner may place the eleven **public-only** files
(eight binaries, `WORKER_RELEASE`, `SHA256SUMS`, `SHA256SUMS.sig`) in a dedicated
canonical absolute host directory and supply its path via
`MCP_WORKER_SIGNED_DIST_DIR` when creating the Quick Setup container. Quick
Setup validates file presence, canonical checksums, lack of symlinks and
non-root readability, then mounts that directory **read-only** at
`/app/dist/worker/bin` for the existing Express distribution routes.

This is a **storage path, not a release gate or signing approval**. A checksum
match is not signature authentication. Never store the private key in this
directory, source checkout, image or container. An existing Quick Setup
container cannot gain/change this mount with `--start`; use an explicitly
reviewed, backed-up, recoverable container replacement procedure. Once
mounted, subsequent `--start` and `--rebind` invocations must supply the
same `MCP_WORKER_SIGNED_DIST_DIR`; differing or omitted paths are refused
rather than silently removing the approved data mount. Until separate owner
approval of exact release tuple, native QA and a reviewed distribution gate
change, all public routes remain HTTP 503 and this storage option must not be
used to publish unapproved binaries.

## Read-only status contract for Admin/onboarding consumers (T5)

Use `workerSignedReleaseReadiness()` for an immutable NO_GO contract,
`WORKER_SIGNED_RELEASE_PENDING` and HTTP 503;
use `workerDistributionBlocked()` for route suppression. Both are
exported from `src/services/workerReleaseGate.ts`. The gate is **always true**
until a separately approved source change, on every server. Every `/worker/install*`
and `/worker/dist/*` route responds 503 with `Cache-Control: no-store`.
Do not infer approval from any runtime flag, HTTP HEAD response, local build,
or connected Worker. No environment variable authorizes signing, a trust-root
change, or public release.

## Verification and separation of duties

For this T2, **all verification is performed on the local PC**. GitHub
Actions/CI is excluded: do not trigger jobs, use hosted runners, collect
Actions artifacts or use Actions as approval evidence. The dedicated
`./scripts/test-signed-worker-local.sh` operates without production secrets,
uses disposable in-process cryptographic fixtures on loopback, and deletes
all temporary Go test binaries. It refuses to run if a signature already
exists in `worker/bin` and never publishes a release.

On the present **Linux/amd64 PC**, a shell installer lifecycle with a
**test-only signed stub** and disposable synthetic `systemctl` and `id`
commands exercises activation failure, sustained MainPID readiness failure,
exact unit/binary/signed-state restoration, and idempotent retries **without**
writing or controlling real systemd files. This is an **unprivileged
simulation**, not native privileged systemd evidence. Actual service
installation, sudo boundary, kernel process behavior, reboot and recovery
require a disposable privileged Linux VM and remain **NOT_TESTED**.
Windows PowerShell parsing and large-component semver need native Windows
execution evidence; static source review is not a substitute.
Cross-compiling macOS and Windows variants (when enabled) establishes only
compilation, not native execution. Until actually exercised on those operating
systems with local test evidence, macOS/Windows native installer and service
lifecycle results are **NOT_TESTED**, not PASS; production authorization remains
blocked. The signer currently uses GNU `stat` and `sha256sum` on Linux; do
not assume it is portable to a macOS signing host without separate validation.

Review local logs, `git ls-files`, build contexts and artifact inventories for
private keys or unapproved binaries. Automated absence checks cannot prove a
signing host is clean; require manual owner review and out-of-band trust-root
approval before any release. Never store signing material or test artifacts in
public repositories or artifact services.

### Owner approval record (currently all pending)

| Gate                                   | Required evidence                                                                          | Status  |
| -------------------------------------- | ------------------------------------------------------------------------------------------ | ------- |
| Immutable source & complete provenance | Reviewed 40-char SHA, unambiguous prefix, native version output                            | PENDING |
| Key custody                            | Owner-held external RSA key, SPKI fingerprint independently verified                       | PENDING |
| Root policy                            | Old/new fingerprint and separate rotation approval if applicable                           | PENDING |
| Signed package                         | Nine hashes, detached signature, independent verification                                  | PENDING |
| Security                               | Local Node and Go verification, three-OS native negative/lifecycle tests, failure recovery | PENDING |
| Distribution & ops                     | HTTPS origin, isolation, owner recovery runbook and explicit release decision              | PENDING |
| Publish authorization                  | Separate explicit owner approval; no automatic release or deployment                       | PENDING |

**Current decision: NO-GO** — no key, public binary, tag, Release or production
installer can be published based on this document alone.

## Owner production signing approval checklist — PENDING

The owner must sign a separate review record binding the exact 40-character
source commit, unique strict semver, independent RSA SPKI DER SHA-256
fingerprint, approved HTTPS origin, full nine-item canonical manifest,
signature digest, native acceptance results, and the rollout/freeze plan.
T2 creates no production key, binary, signature, tag, deployment or publish.

- [ ] Independently review source provenance, exact SHA, clean checkout,
      dependencies and local-only deterministic build inputs.
- [ ] Select a never-reused version and approve complete release tuple
      (version, 40-character source SHA, SPKI fingerprint, nine artifact digests,
      signed manifest digest, canonical origin and tested installer source).
- [ ] Record the effective approval model and authorized owner-only key
      custody, offline/HSM custody and recoverable offline backup. Require
      two-person access in the multi-maintainer model. Prefer RSA-3072+ subject
      to security review; no key may be stored in git, Actions/CI, containers,
      Drive or chat.
- [ ] Under the effective approval model, review key SPKI DER fingerprint and
      pinned base64 PEM, detached signature, hashes, build logs and all native
      results using independent technical verification. Record distinct human
      reviewers for the multi-maintainer model or the separate owner decisions
      for the single-owner model. Authenticated HTTPS alone does not
      authenticate an untrusted installer.
- [ ] Confirm GitHub Actions disabled before any later push; obtain distinct
      approvals for signing, source push, registry digest, billing, deployment
      and template publish. No env var substitutes for source-controlled approval.
- [ ] The authorized owner explicitly approves or rejects the exact tuple,
      rollout ring, monitoring/freeze triggers and rollback contact, with the
      required custodian/reviewer decisions recorded under the effective model.
      Only a later separately reviewed code change can remove the Worker 503.

## Native acceptance requirements — NOT_TESTED means no native evidence

| Target                        | Native tests required before publication                                                                                                   | T2                          |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------- |
| Linux/amd64 PC                | Signed loopback shell fixture plus real compiled Go version, identity, tamper, replay, upgrade, downgrade, rotation, failed-start recovery | PASS (local only)           |
| Linux arm64/386/armv7         | Actual CPU/VM run, signed installer lifecycle and safe recovery                                                                            | NOT_TESTED (cross-compiled) |
| macOS Intel and Apple Silicon | Native sh install, curl/OpenSSL/shasum, permissions, signed upgrade, tamper, identity preservation, interrupted install and TLS failures   | NOT_TESTED                  |
| Windows x64 and ARM64         | Native PowerShell and OpenSSL, path/ACL/reparse protection, signed installer, reboot, wrong-key, redirects, rollback and recovery          | NOT_TESTED                  |
| Privileged Linux systemd      | Disposable native service install, enable/reboot, user/unit isolation, crash-restart, upgrade, interrupted failure and recovery            | NOT_TESTED                  |

Record exact hardware/VM, OS, architecture, command, toolchain version,
UTC timestamp, exit code and sanitized logs for each case. Cross-builds do
not substitute for native execution. No Windows/macOS PowerShell or native
privileged systemd run was performed in this T2 task.

## Freeze, revoke, rollback and trust-root recovery

On suspicion of compromise, immediately freeze public distribution, keep
/worker/install* and /worker/dist/* returning HTTP 503, preserve
cryptographic evidence, notify operators and revoke affected endpoints.
Never bypass with env flags, unsigned artifacts or unreviewed public keys.

For a managed systemd upgrade, the installer captures the previous local and
service-installed binaries, unit bytes, enabled/running state, CLI alias
existence, prior rollback slot and signed identity/metadata records before
mutation. It then stages the signed binary and new unit, performs
daemon-reload/enable/start or restart, and requires a stable nonzero MainPID
across repeated active checks when enrolled. A failed activation, readiness
check or signed-state write triggers compensation restoring the captured
files, records and prior running/enabled state; incomplete compensation is
reported as critical and leaves recovery copies for the operator.
This is an operational rollback of a failed transaction, **not** authorization
to install an older signed release. Manual rollback remains forbidden.
An automatic failed-start recovery may restore the _previous verified local_
binary while retaining its old version, full commit, key fingerprint and
manifest digest. Manual downgrade remains prohibited. To recover from a
defective release, obtain separate owner approval for a higher unique semver
built from a reviewed known-good full source commit, sign offline with the
approved uncompromised key, then run native recovery acceptance again.

If the trust root is compromised, do not treat the old key as recovery
authority. Require incident-specific owner approval of a new custodian/root,
out-of-band review of old/new SPKI fingerprints and controlled re-enrollment
or manual recovery. Rotations are one-way with strictly higher semver.
Legacy records lacking a signed manifest digest fail closed and require
separate audited migration; never silently inherit prior trust.

**NO-GO remains in effect:** no production key, approval, binary or artifact
has been published, and the Worker installer HTTP 503 must remain active.
