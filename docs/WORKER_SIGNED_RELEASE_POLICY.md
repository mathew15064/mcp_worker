# Signed Worker release and trust-root policy

The public gateway signed distribution routes /worker/install* and
/worker/dist/* remain HTTP 503 WORKER_SIGNED_RELEASE_PENDING, no-store.
The historical independently published signed Worker v2.0.0 is distinct.
No new production signing key, signed release, source publication or
deployment is approved. The Personal self-hosted channel uses authenticated
HTTPS and mandatory commit/manifest pins without changing signed trust.
Hosted provisioning and unsigned Dev distribution are retired.
The active server gate is gateway/src/worker_distribution_gate.rs.
There is no supported ENV override or old signed-distribution storage mount.

## Independent signed Updater contract — DEV qualification

The approved independent-component DEV trial has a separate RSA-signed
Updater inventory, trust root and strictly increasing Updater version
floor. It does not change the public Worker inventory, bundled Experimental
contract or distribution gate. The exact two entries are
`mcp-worker-updater-linux-amd64` and `UPDATER_RELEASE`, in that order.
The latter contains exactly three LF-terminated lines:
`component=updater`, `version=<canonical x.y.z>`,
`commit=<40-hex>`. See updater/README.md for the exact local input and
trust-record bindings, separately authorized acceptance and qualification
scope. The owner-provisioned maintenance helper remains independently
pinned and is not replaced by an Updater-only transaction. Signed
acceptance is component-bound and does not advance the other agent's
version floor. No production key, publication or deployment is authorized
by synthetic DEV acceptance.

## Experimental Linux amd64 signed contract — deferred

The owner subsequently selected unsigned owner-managed immutable Git
artifacts for the first Rust Experimental publication, as documented in
RELEASE_ENGINEERING.md. The following signed Experimental contract is
retained for the separate signed channel only; signing is not a prerequisite
for owner-managed artifact publication. Unsigned artifacts are not eligible
for the signed installer or updater. All signed trust invariants and the
public HTTP 503 gate remain in force.

Owner approved an owner-managed one-Worker Experimental canary scope:
Worker 3.0.0, Updater 0.1.0 (proposed unique versions), Linux amd64 only.
This is not approval of a key, signature, source publication or deployment.
The existing nine-entry public release contract below and HTTP 503 gate
remain unchanged. No remote automatic update or live credentials.

The separate Experimental package has exactly four manifest entries in this
order, with lowercase SHA-256, two spaces, filename and LF, including EOF LF:

- EXPERIMENTAL_RELEASE
- mcp-worker-updater-linux-amd64
- worker-maintenance-linux-amd64
- worker_mcp-linux-amd64

Use a separately named EXPERIMENTAL_SHA256SUMS and detached
EXPERIMENTAL_SHA256SUMS.sig, never a partial public SHA256SUMS. The independently
reviewed RSA SPKI SHA-256 and manifest digest pin the exact bytes; no placeholders.
The maintenance executable is a byte-identical copy of the reviewed Worker
binary in an independently provisioned owner tool directory, not the active
Worker slot. Its hash, the Updater hash and Worker hash are all signed.

EXPERIMENTAL_RELEASE is exactly six LF-terminated lines, in order:

    channel=experimental
    platform=linux/amd64
    worker_version=<strict x.y.z>
    worker_commit=<reviewed full 40-hex source SHA>
    updater_version=<strict x.y.z>
    updater_commit=<reviewed full 40-hex source SHA>

Both source commits must come from reviewed clean immutable checkouts (they
may be the same when the crates are consolidated). The Worker and helper
must execute `version` and emit the same canonical line. Updater executes
`release-version` and reports its own version, full source SHA, actual
rustc version and linux/amd64. DEV labels are not accepted by this contract.
Build-time labels alone are not source provenance. Verify real executable
identities after signed-byte checks, using an independently approved bounded
execution environment. The Experimental verifier is integrated into the
owner-managed signed-slot engine for isolated qualification only. The
experimental-* maintenance commands require embedded release identity, use
the existing DEV containment scope, and require a distinct installation
channel from first install. They cannot adopt a DEV record or existing
Personal trust implicitly. Positive signed activation remains unqualified
until an owner-approved immutable release bundle is available.

For an independently enrolled disposable target, the owner provisions the
reviewed tools in a private 0700 directory disjoint from the Worker home and
all MCP allowed roots. Executables are private 0500 files named updater and
worker-maintenance. The owner supplies the independently verified helper
SHA-256 to experimental-owner. The initial Go recovery bundle must match
the pinned 2.4.5 identity and be authenticated under the independently
approved trust key; existing Personal trust migration is not implemented.
The experimental-update and experimental-recover-stage operations take
the Worker version, commit, manifest and binary pins plus the Updater
version, commit and absolute owner-tools directory. The bundle directory
uses the existing private binary, public.pem, manifest, signature and
metadata filenames, with the Experimental manifest and metadata contents.
All three binaries must match the signed inventory before bounded tool
identity probes and Worker staging. Updater versions cannot decrease or
reuse the same version for changed source or executable hash. The selected
Worker rechecks canonical identity at startup; fixture entrypoints cannot
run an Experimental record. Runtime recovery still uses the existing
dev-recover-runtime operation before trial recovery after an abrupt stop.
No cross-boot recovery or service/network policy expansion is authorized.

Before signing, review the exact release tuple (both clean source commits,
versions, all four hashes, manifest digest, owner-selected SPKI pin,
approved origin, installer/helper hashes, native lifecycle evidence). Key
custody remains offline owner-only. No actual key selection or signing here.
The existing public signer remains unchanged; the separate Experimental
signer/installer integration requires review against this contract.

Before canary, require an independently accessible disposable Linux machine,
a bounded nonroot service/cgroup scope, approved Gateway network and TLS
origin, an independently verified initial Go recovery artifact and an
owner-approved migration from its existing trust. Do not treat synthetic DEV
trust as canonical or silently replace an existing trust root. Verify
selected installed binary identity and real MCP health before owner accept;
recover only the last accepted signed release for an unaccepted trial.
A missing/damaged inactive candidate may not run, but its authenticated
metadata and version pin are retained. Do not overwrite/delete an unknown
damaged file. Fail closed on unresolved ownership, changed boot identity,
or unverifiable last-known-good. Reboot and non-loopback readiness must be
established in the actual isolated target before a release canary. The current
DEV entrypoint and unit are not an authorized production service.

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
- An approved release signature is **necessary, not sufficient**: independent
  review must still verify source provenance, built binary behavior, HTTPS
  origin, artifact inventory, native lifecycle tests and release owner consent.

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
digests, tester results, incident/rollback plan, and **two distinct approvals**
(key custodian and release reviewer). A different new key without the approved
old fingerprint is denied by installers. Do not accept an environment variable,
HTTP header, user input or self-signed manifest as authority to change roots.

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
   `cat legacy/go/bin/WORKER_RELEASE`, verify the commit matches the checked-out
   source, `(cd worker/bin && sha256sum -c SHA256SUMS)`, and inspect all nine
   manifest entries. Execute `legacy/go/bin/worker_mcp-linux-amd64 version`
   and compare **both** embedded version/commit to metadata. Independently
   verify macOS/Windows binary version output in native environments.
3. Run the current locked Rust/React/Go gates and actual signed update negative
   and recovery tests. Run native installer acceptance on each real target OS;
   cross-build and container simulations do not establish native execution.
   Keep local test logs and hashes. Do not use CI or public artifact services
   as approval evidence.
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
   `openssl dgst -sha256 -verify public.pem -signature legacy/go/bin/SHA256SUMS.sig legacy/go/bin/SHA256SUMS`.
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
- [ ] Appoint owner-only key custodians with two-person access, offline/HSM
      custody and backup escrow. Prefer RSA-3072+ subject to security review;
      no key may be stored in git, Actions/CI, containers, Drive or chat.
- [ ] An independent reviewer checks key SPKI DER fingerprint and pinned
      base64 PEM, detached signature, hashes, build logs and all native results.
      Authenticated HTTPS alone does not authenticate an untrusted installer.
- [ ] Confirm GitHub Actions disabled before any later push; obtain distinct
      approvals for signing, source push, registry digest, billing, deployment
      and template publish. No env var substitutes for source-controlled approval.
- [ ] Owner and key custodian explicitly approve or reject the exact tuple,
      authorized rollout ring, monitoring/freeze triggers and rollback contact.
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

**NO-GO for new signed distribution remains in effect.** Public gateway signed routes remain HTTP 503.
