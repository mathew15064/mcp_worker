# SQLite-only release engineering (Personal Self-hosted)

## Development-first workflow and release boundaries

The goal during development is fast, evidence-driven iteration, not repeated
release ceremony. Choose safeguards by the actual target, data and impact,
not by the branch name or candidate version alone.

### DEV / isolated test environments

- Edit, build changed inputs only, run focused checks and try the candidate
  directly in an authorized isolated environment with disposable data and test
  Workers. A full release qualification is not a prerequisite for DEV testing.
- Deploy to an isolated DEV fixture before completing its integration tests
  when that is the simplest way to obtain real evidence. Reuse existing
  artifacts, test helpers and rollback paths; rebuild only changed inputs.
- The owner may defer supplemental tests, broad regression matrices and
  nonessential release documentation during iteration. Record deferred checks
  as NOT RUN, not PASS. Reuse relevant passing evidence for unchanged inputs.
- Keep ordinary reversible DEV edits free of routine backups, duplicate
  staging, repeated approvals and production maintenance proofs. Back up
  irreplaceable data and retain proportionate recovery for destructive changes.
- An execution error or an assistant-created draft marker is not by itself
  proof of a platform policy denial. Record the actual operation, error and
  scope; resolve technical failures through the supported path. Do not extend
  an established restriction to unrelated authorized work, and do not retry
  or circumvent a confirmed denial without legitimate clearance.

### Live owner deployment and release

A development branch or a private self-hosted service is not automatically an
isolated DEV target. A Gateway serving enrolled Workers and persistent real
SQLite data is a live deployment even when its artifacts are DEV candidates.
Use the accepted production procedure and its applicable qualification,
artifact identity, data protection, rollback and authenticated MCP acceptance
requirements. Owner-approved maintenance may permit remote workload interruption
as documented below; do not represent unknown workloads as idle. Optional
post-deployment checks may be deferred when they are not prerequisites for
safe cutover. Do not repeat approvals or preflight work without a material
change or a freshness requirement.

Signed distribution, native activation, authorization, credential handling,
OS/client execution policies and public release remain separate boundaries.
These DEV simplifications neither authorize a live cutover nor clear an
existing execution restriction.

### Owner-operated Make workflow

The normal private development cycle is:

1. AI/developer changes code, runs `make build` and
   `make test TEST_COMMAND='...'` with the actual focused checks for the
   change. On failure, fix and repeat. The test target verifies artifact
   freshness and integrity and propagates the selected test's exit status;
   it is not full release qualification.
2. With the owner's Git approval, commit and push the tested source and
   changed artifacts on the agreed development branch. Reuse the checked-in
   Makefile; do not generate a new deployment engine for each change.
3. Prepare or select the exact approved manual transaction using the existing
   release procedure. No automatic production activation by AI.
4. From the independent Interdata root console, use a trusted copy of the
   Makefile and the exact prepared transaction directory:

   ```sh
   make deploy DEPLOY_DIR=/absolute/prepared/manual
   ```

   Alternatively set `DEPLOY_DIR` in the operator's environment once for this
   specific transaction and run `make deploy`. This target explicitly
   requests owner-approved remote workload interruption and calls the
   transaction's existing `owner-run.sh --deploy --allow-worker-interruption`.
   It does not select the latest commit, prepare new candidates, waive a
   release gate, or replace backup, cutover or rollback. The launcher and
   transaction still enforce their own preconditions. Never invoke the
   target for an unqualified or blocked transaction; the Makefile does not
   qualify it.
5. The independent authenticated MCP client verifies the live candidate
   within the transaction's acceptance window. The developer then checks
   affected functionality. On failure, retain the rollback result, fix in
   DEV, build/test, commit/push and let the owner deploy the next approved
   candidate.

The Makefile is a thin operator interface, not a new deployment mechanism.
The accepted owner-console flow and the unqualified reusable deploy driver
are separate. Do not rebuild for scripts/docs/Makefile-only changes when
build inputs are unchanged.

### Accepted manual owner-console flow

Gateway 4.1.7 was accepted on 2026-12-15 after a fresh manual transaction,
encrypted backup verification, independent console cutover and authenticated
MCP acknowledgement. An earlier attempt timed out without ACK and rolled
back to 4.1.6; never reuse its transaction or proof. The manual foreground
EXIT trap invokes the existing rollback on failure. It is not an independent
watchdog: a hard kill or host failure may require the separate recovery
console. Retain both transaction records and the previous artifact.

Before arming a new, independently approved manual transaction:

- Verify fresh artifact, candidate/container, workload and backup pins.
  Observe the deployment Worker's idle cgroup from the independent console,
  not from a task inside that same Worker. Remote workload remains unknown
  unless actually observed; interruption requires explicit owner approval.
- Stage the reviewed `scripts/submit-ack.py` as `manual/cutover/submit-ack.py`
  beside the transaction-specific `verify-proof.py`. The prepared layout
  has `candidate.json` one level above `manual/`, and the owner-reviewed
  `manual/DRAFT_SHA256SUMS` must cover both scripts and the transaction
  launch/switch/rollback helpers. Never copy old markers or proof. The
  verifier must bind the exact approved commit, manifest, candidate ID,
  Worker UUID, Gateway version, source fingerprint and **production**
  tool schema hash (not the DEV catalog), and check actual runtime and
  observation freshness. Keep the switch's own independent proof check.
- Confirm the ACK path is ready before stopping Gateway. From the authorized
  root context, `python3 -I -B cutover/submit-ack.py --check` (working
  directory `manual/`) checks the staged manifest without submitting proof.
  Keep the independent authenticated MCP client and recovery console ready.

After HTTPS READY, obtain actual `runtime_info` and a successful authenticated
smoke on the exact deployment Worker through the independent MCP client.
Submit only the resulting observation JSON through the prepared transaction's
authorized root evidence path, within 180 seconds of candidate start:

```sh
python3 -I -B cutover/submit-ack.py < /absolute/current-observation.json
```

Required JSON fields: commit, manifest, candidate_id, worker_id, app_version,
source_fingerprint, tool_schema_hash, tool_count (16), runtime_id (UUID),
runtime_started_at (timezone-aware ISO 8601), checked_at (Unix seconds),
authenticated_mcp (true only after actual authenticated execution).
Never substitute expected pins for observed runtime values or embed
credentials. The helper rejects blocked, non-ready, expired or resolved
transactions; checks candidate/old container state, serializes submissions,
runs the pinned verifier and atomically publishes the commit ACK only after
retaining verified proof. The helper does not authenticate a client itself,
start or stop services, or accept a cutover. A missing or invalid ACK must
leave the existing rollback in effect. Confirm the transaction's final
accepted or rolled-back marker and independent recovery evidence; never
retry an uncertain submission or overwrite existing evidence.

This reusable helper is a DEV script change derived from the accepted
manual transaction. Keep the prepared directory and its reviewed manifest
root-owned and inaccessible to untrusted writers. For focused DEV checks,
run `python3 -B scripts/test-submit-ack.py` from the repository root.
These synthetic tests do not qualify a new live cutover, the separate
`deploy.sh` driver, signed distribution or Stable.

## Direct Git deployment (owner-managed DEV workflow)

The owner-approved Direct Git layout supersedes manual per-change Gateway/UI
release packaging for the private deployment. Historical artifacts and the
signed/public and native owner-managed Worker trust policies below remain
intact. Direct build is implemented; the reusable deployment driver is a
DEV candidate. Continue using the previously accepted production transaction
until real fixture cutover/rollback and authenticated MCP are qualified and
the new production workflow is explicitly authorized.

On Arch, with the existing pinned builder images, locked frontend dependencies
and populated offline Cargo registries:

```sh
./scripts/build.sh auto --plan
./scripts/build.sh auto
./scripts/build.sh auto --verify
```

- `dist/mcp-worker` and `dist/ui/` are direct runtime files. Vite builds on
  DEV only. Unchanged input fingerprints reuse the existing files. The
  existing Personal Go bundle stays independently pinned and mounted.
- `dist/worker/` retains the exact native owner-managed binary names,
  SHA256SUMS, RELEASE_METADATA.json and redistribution inventory. Keeping
  this nested bundle avoids duplicate binaries or changing the existing
  startup contract. Existing per-host approvals still refer to the old
  immutable package and are not replaced by this DEV operation.
- `dist/BUILD_INPUTS` records component input fingerprints (source,
  lockfile, relevant builder configuration and image), binary/index hashes,
  historical source/artifact pins and candidate status. The historical initial retained Updater 0.1.2 had an older source lock than
  DEV. Accepted Updater 0.1.3 and candidate 0.1.4 have separate package provenance.
- `dist/SHA256SUMS` binds the exact inventory including nested manifest and
  build inputs. `--verify` checks integrity and input freshness, not
  deployment authorization. Pin its digest independently when approving a
  full Git commit. New builds are pending qualification; dependency changes
  require advisory and notice review, not automatic acceptance.
- Cargo uses existing `scripts/build.sh`/`verify.sh` with pinned GNU/MUSL
  images, offline registries and non-root source snapshots. The optional
  internal fourth argument is an embedded owner source commit supplied by
  the direct driver from clean committed inputs, never an authorization.
  The default cache is ignored `.direct-build/` with `gnu-registry/` and
  `musl-registry/`; an existing dedicated cache may be selected through
  `MCP_BUILD_CACHE`. Populate registries using the existing approved cache
  process. Cached dependencies are reused; changed root crates recompile.
  The pinned UI image validates installed lock inventory; run locked npm ci
  on DEV if dependencies are missing or stale. No production compiler.
- Worker/Updater source changes require clean committed inputs and a higher
  canonical technical version. The driver builds the changed native binary,
  checks embedded identity, and generates candidate bundle metadata; it
  reuses notices only for unchanged dependency inventories. If dependencies
  differ, stop for the existing owner-managed notice/qualification process.
  New candidate compatibility/lifecycle and per-host approval are required
  before deployment. Never grant signed trust or fabricate approval files.
- Commit source and `dist/` only under explicit owner authorization (native
  source commit must precede its build). No per-UI/Gateway release version,
  archive, notes or separate release approval. Do not commit cache,
  node_modules, credentials, database or private evidence.

### Repository layout migration (DEV)

The restructured candidate uses Gateway 4.1.5, Worker 3.0.6 and Updater 0.1.4.
Only package versions change in the dependency lock inventories. The built
owner-managed bundle is a local candidate until independently reviewed and
qualified. Quick Install retains the previous immutable 3.0.5 / 0.1.3
package and manifest pins; do not repoint it to an unapproved candidate.

The active Rust crates are now gateway/, worker/ and updater/. Legacy Go
source and fixture bundles are under legacy/go/ and legacy/fixtures/. Older
immutable commits retain their original paths. Historical lockfiles are
resolved at the recorded artifact source commit. Path changes invalidate
Rust build-input fingerprints; the authorized M4 build produced new candidate
Rust bytes and records, leaving Web unchanged. Prior immutable pins remain valid.
Worker/Updater rebuilds still require higher technical versions and clean
committed source. The pinned builder image declarations now live at
`scripts/Dockerfile.builder`, still included in the Rust input fingerprint.

### Direct deployment (DEV candidate)

On Arch, build only changed components, test, commit and push source and dist
when explicitly approved. On Interdata, the intended operator workflow is:

```sh
git pull --ff-only
./scripts/deploy.sh APPROVED_GIT_SHA APPROVED_MANIFEST_SHA256
```

The deploy command uses the existing private Interdata profile, not a generic
deployment engine. Provision the root-owned 0700 /root/mcp-direct-deploy
directory once under a separate production authorization. There is no new
per-release configuration file, version, archive or metadata. Shell stages
the approved Git tree independently of the mutable checkout, verifies
source freshness and SHA256SUMS, and skips restart when bytes are unchanged.
Existing Docker image, environment and persistent mounts are retained.
Database source changes require a separate migration/recovery plan.
The independently approved top-level manifest binds the native bundle,
including its nested manifest and metadata. Gateway deployment verifies
these bytes without selecting or mounting the native Worker/Updater.
A Worker-only dist change needs no Gateway restart. The existing Personal
mount is retained. Native activation still requires separate per-host
owner approval, dependency review, compatibility and rollback evidence;
a Direct Git manifest pin is not that approval.

For a changed Gateway/UI, the authenticated operator records the actual
fleet workload check in root-owned 0600 /root/mcp-direct-deploy/workloads.json
(commit, manifest, checked_at Unix seconds, and workers array of id, status,
idle; offline idle is null). By default all online Workers must be observed
idle. For a specifically owner-approved Gateway maintenance window, the
operator may additionally record `allow_worker_interruption: true` in that
same commit/manifest-bound proof. Preserve the observations: idle is true
only if observed, false for an active workload, and null if unverified.
Remote Workers may be interrupted under this approval; the deployment Worker
must still be online and observed idle. The approval is not a Worker task
authorization or a reason to retry a refused operation. It expires with
the proof after 180 seconds. No persistent bypass or fabricated observations.
The driver rechecks freshness, fleet presence, local workload, DNS, backup
and runtime profile before cutover. It reuses the accepted maintenance helpers
and systemd ExecStopPost rollback. This policy change does not qualify the
Direct Deploy driver or native Worker/Updater releases.

For manual maintenance, the DEV candidate supports
`deploy.sh --manual --allow-worker-interruption APPROVED_SHA MANIFEST_SHA`
from the independent Interdata root console after qualification. The flag
records explicit approval for this operation only. The script reads enabled
Worker presence, records remote workload as unknown, and verifies the
local systemd Worker cgroup contains only its main PID. It rechecks that
local observation at prepare and activation. Without the interruption flag,
manual mode requires the ordinary workload proof. Manual mode stages the
verified artifact, takes and verifies an encrypted backup, and creates a
stopped candidate; it does not schedule or restart Gateway. It retains the
prepared transaction and refuses overlapping preparation. After qualification
the operator uses the existing transaction switch, ack and rollback actions
from the independent console; no new cutover implementation, no automatic
rollback in manual mode. Keep the recovery console available and explicitly
run rollback after any failed switch. A canceled or rolled-back transaction
cannot be activated. The existing freshness and authenticated MCP acceptance
requirements still apply.

For one-command foreground maintenance **after qualification and explicit
deployment approval**, use the independent interactive Interdata root console:

```sh
./scripts/deploy.sh --manual-run --allow-worker-interruption APPROVED_SHA MANIFEST_SHA
```

This DEV candidate mode prepares and immediately invokes the existing switch
without a scheduling timer, using the same fresh backup, workload proof,
artifact pin, and preflight. The interruption flag retains its existing meaning.
Keep an independent recovery console and authenticated MCP client available.
The command uses a unique transaction ID for candidate, checkpoint and rollback
names, checking collisions before backup and again before stopping Gateway.
An unchanged Gateway/UI exits before creating a maintenance proof or backup.
With explicit interruption approval, the same foreground run records a fresh
local workload observation after backup and retains the initial proof.
The command prints the transaction directory, HTTPS readiness and expected MCP
identity as JSON, then waits for the existing independent ack. On failed switch, it calls the existing
rollback and returns a nonzero exit status even if rollback succeeds. A hard
kill, host failure, or lost recovery console can still require manual rollback.
An earlier pending transaction must be reconciled first. Use the full approved
commit containing the script change and the unchanged artifact manifest; no
Gateway rebuild is needed for this script-only change. This mode does not
qualify the driver or clear the previous fixture restriction.

After https-ready, the external authenticated MCP client verifies runtime_info
and executes a smoke on the exact Interdata Worker, checks candidate identity,
then submits the independent proof using:

```sh
./scripts/deploy.sh ack TRANSACTION_DIRECTORY ACK_JSON_FILE
```

The root-owned proof contains transaction directory basename, commit, manifest,
worker_id, candidate_id, source_fingerprint, runtime_id, runtime_started_at
and checked_at (Unix seconds), tool_count=16 and authenticated_mcp=true only
after successful actual checks. The driver retains the verified fields in
`mcp-proof.json` before publishing `mcp-confirmed`; the expected identity printed
at HTTPS readiness is not an authentication proof. An independently configured
client may submit the proof through the existing ack action without a second
owner approval. No standalone authenticated client or credential is provisioned
by this driver. Absent or invalid proof causes rollback.
No automatic database restore or deletion of existing recovery material.
Check the systemd result and accepted/rolled-back marker; reconcile failures
before retry.

The shell workflow replaces the previous Python deployment engine; the
small check helper retains Docker, SQLite and security checks. DEV syntax,
artifact integrity and targeted non-mutating checks do not qualify a real
cutover. The existing execution restriction on the previous fixture remains;
do not retry it or adopt the new script in production until authorized and
qualified. Continue using the previously accepted production procedure.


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
2.4.4 Worker executables in the RC2 release directory and the subsequent 2.4.5
artifacts are separate, not canonical signed distribution.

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
Retain prior image evidence; `legacy/packaging/Dockerfile` is the unchanged
legacy packaging recipe, not a requirement for this workflow. Copy that recipe
as Dockerfile and the root .dockerignore into a reviewed isolated context
containing only the approved application files; never build from repository root.
The archive setup entrypoint is `scripts/setup.sh`; manual Compose is
`scripts/compose.yml` (explicit project directory and saved identity). The existing offline Trivy/CycloneDX image scan
does not scan mounted application artifacts; do not claim a new scan was run.

## Current immutable artifacts

The restructured repository candidate uses source checkpoint
`8b9ab1badc207f3fb9a4109a7de9022d31beed95` and manifest SHA-256
`5534ab36da532ca08257a3a855c141212b11a55f26e0e6a0b8c81530e3a9d150`. Native bundle manifest SHA-256:
`cf2cb35dd94769bb9edbbeb9bb893d6fb6d8800b6dca136e254d93033a25f073`. Pin the artifact-bearing Git commit separately.
The candidate is not approved for native distribution or deployment.

The previous repository cleanup and Web security candidate was
`109c7dfa91a8f2cdfa6184925bd0770dfccd7eb6`, manifest SHA-256
`e252a4bcc51fcc5127ed9ba47049820b924915222e5e7730b5c265c911881a9f`.
The new Web remains undeployed; browser regression is deferred.

The accepted owner-managed Interdata Gateway 4.1.7 (2026-12-15) uses
artifact commit `64de7ffe27e0747d11516551e917ca2f6745a222` and top-level
manifest SHA-256
`b3d444af3b42a03c72b8d49337fff3b450d20618c75ecebd3a23c3070537006c`.
The previous 4.1.6 artifact commit
`fb83c894a22010077b3bfe0f6f9c0365b4629e59` remains rollback evidence.
Arch Worker 3.0.8 / Updater 0.1.7 were separately accepted from that
artifact commit, with nested manifest SHA-256
`26cb37638e890a378dfcca5d0d6eccf7db6314cb4a9d2219ea7f16bb63ea0f41`.
This is per-host owner-managed acceptance, not signed lifecycle or fleet
qualification. Actual-image dependency disposition, strict lint, independent
clean reproducibility and production signed lifecycle remain open.

The historical Gateway 4.1.4 / Web pin
`91278d9672a765f95a565308cff09bc5067bcb45` (manifest
`406a4e169fe281af5355f9f9430747050eb312379d33f90d91b5ceb9533b54ea`)
and Worker 3.0.5 / Updater 0.1.3 pin
`aa0392e4d81e2901c1781c63f240da99cd17fcb2` (nested manifest
`64563359d05ca64f6167e287810a608b479b86a117cfd92813867587cdf273ad`)
remain valid for their retained scope and recovery; do not change
Quick Install or other host pins implicitly. Direct Git replaces repeated
archive publication for this owner workflow; independent approval and
cutover/rollback remain required.

The following historical archive pins remain valid for their reviewed scope.
Gateway RC2 contains Personal Worker 2.4.3 and historical owner-managed 2.4.4
binaries; Worker 2.4.5 is a separate Linux/Windows amd64 artifact set.
Historical packages are retained at their immutable Git commits rather than
duplicated in the active tree. Keep the 4.1.2 and 2.4.5 native test fixtures.

| Distribution | Immutable artifact commit | Outer SHA256SUMS digest |
| --- | --- | --- |
| [Gateway RC2](https://github.com/mathew15064/mcp_worker/tree/b2c5add5fbf3afc9596464ad26f23fb76503b203/artifacts/4.1.0-rc.2) | `b2c5add5fbf3afc9596464ad26f23fb76503b203` | `7fb960dd61a18c0bfcfa4add726006b83516a739793b3790fdb86cf81649ebaf` |
| [Worker 2.4.5](https://github.com/mathew15064/mcp_worker/tree/618a54ed313a816314181e79cdb249a240939406/artifacts/worker-2.4.5) | `618a54ed313a816314181e79cdb249a240939406` | `66287a191d4524724409450df11e7836e711c267ac15570225a36af1f0d056fa` |

Gateway source is correlated with commit
`bac44c00952f63881434d43af338458a3cd5904d` by the qualified runtime fingerprint,
not an embedded Git SHA or signed reproducible-build attestation. The reviewed
installer source is `e1ac13a2b039eeb15bc3010adc4111d3a91d8de0`.
Worker 2.4.5 was built once with embedded source commit
`3ee78b4c254a767911bd81e30a663146192a599e`.

### Download and verify Gateway RC2

Independently authenticate the reviewed pins above before downloading; a
checksum obtained solely from the download is not a trust root. Use a new
private download directory and a separate new release directory. On Linux,
with curl, GNU coreutils and tar:

```sh
set -eu
umask 077
base=https://raw.githubusercontent.com/mathew15064/mcp_worker/b2c5add5fbf3afc9596464ad26f23fb76503b203/artifacts/4.1.0-rc.2
download_dir=$(mktemp -d)
cd "$download_dir"
for file in SHA256SUMS gateway-linux-amd64.tar.gz RELEASE_METADATA.json RELEASE_NOTES.md LICENSE THIRD_PARTY_NOTICES.tar.gz; do
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --output "$file" "$base/$file"
done
printf '%s  %s\n' 7fb960dd61a18c0bfcfa4add726006b83516a739793b3790fdb86cf81649ebaf SHA256SUMS | sha256sum --strict -c -
printf '%s  %s\n' b13c74536e7d8d47f245943f2e7064f503d508095e45ed40ee2b1671492e411f gateway-linux-amd64.tar.gz | sha256sum --strict -c -
sha256sum --strict -c --ignore-missing SHA256SUMS

# Inspect archive paths and types before extracting the verified archive.
tar -tvzf gateway-linux-amd64.tar.gz
# Choose a new owner-controlled absolute path with traversable parent directories.
release_dir=/absolute/path/releases/4.1.0-rc.2
mkdir -m 0755 "$release_dir"
tar --extract --gzip --file gateway-linux-amd64.tar.gz --directory "$release_dir" --no-same-owner --same-permissions
chmod 0755 "$release_dir"
cd "$release_dir"
printf '%s  %s\n' 8cc7ec34f4e945cf9e4adb49b8b4ed4efad0012901e040e58ffa4eb7de2b474c SHA256SUMS | sha256sum --strict -c -
sha256sum --strict -c SHA256SUMS
```

The outer manifest also lists the two separate historical 2.4.4 binaries,
which this Gateway-only download intentionally omits. The inner manifest
covers all 21 payload files; the installer additionally validates the exact
inventory and non-root runtime access. Pass the **inner** manifest digest
`8cc7ec34f4e945cf9e4adb49b8b4ed4efad0012901e040e58ffa4eb7de2b474c`
to Quick Setup as `MCP_WORKER_RELEASE_SHA256`, never the outer digest.
Keep the license and notices with the downloaded release, outside the
installer payload directory. See [Quickstart](QUICKSTART.md) for installation
and migration boundaries. The immutable RC2 notes describe publication-time
state; the current deployment disposition is in [DEVELOPMENT_PLAN.md](DEVELOPMENT_PLAN.md).

### Download and verify owner-managed Worker 2.4.5

Download SHA256SUMS, metadata, notes, LICENSE, THIRD_PARTY_NOTICES.tar.gz
and the target binary from the pinned Worker artifact directory above (not a
mutable branch URL). The raw base is
`https://raw.githubusercontent.com/mathew15064/mcp_worker/618a54ed313a816314181e79cdb249a240939406/artifacts/worker-2.4.5/`.
Verify the independently approved outer manifest digest before checking every
downloaded file. The expected target digests are:

| Target binary | SHA-256 |
| --- | --- |
| `owner-managed-2.4.5-worker_mcp-linux-amd64` | `626f1be14bbadb3bdf1a97031cffe3ebcfeac46e7e9cd568f524290ee1c0e3ba` |
| `owner-managed-2.4.5-worker_mcp-windows-amd64.exe` | `d003057862523057d207bcff04739436011fa4590c566f9c5c2a91a6c2bb45b6` |

For example, to verify the full distribution on Linux (download only;
no installation or execution):

```sh
set -eu
umask 077
base=https://raw.githubusercontent.com/mathew15064/mcp_worker/618a54ed313a816314181e79cdb249a240939406/artifacts/worker-2.4.5
download_dir=$(mktemp -d)
cd "$download_dir"
for file in SHA256SUMS RELEASE_METADATA.json RELEASE_NOTES.md LICENSE THIRD_PARTY_NOTICES.tar.gz owner-managed-2.4.5-worker_mcp-linux-amd64 owner-managed-2.4.5-worker_mcp-windows-amd64.exe; do
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --output "$file" "$base/$file"
done
printf '%s  %s\n' 66287a191d4524724409450df11e7836e711c267ac15570225a36af1f0d056fa SHA256SUMS | sha256sum --strict -c -
sha256sum --strict -c SHA256SUMS
```
For a single-platform download, verify each downloaded file against its
manifest entry and explicitly verify the chosen binary digest. On Windows,
use `Get-FileHash -Algorithm SHA256 -LiteralPath <file>` and compare the full
digest before execution. Keep existing signed trust files and Personal bundle
pins unchanged; do not use an unsigned owner-managed binary with the canonical
signed updater or silently replace the Personal bundle. Follow the maintenance
and rollback requirements below only for an explicitly approved target.
No native macOS/ARM 2.4.5 artifact is provided.

## Rust Worker Experimental — owner-managed immutable artifacts

Owner decision: publish Worker 3.0.0 and Updater 0.1.0 for Linux amd64
through the existing owner-managed immutable Git artifact workflow, without
RSA signing. This is an artifact distribution choice, not permission to
deploy, adopt signed trust, or execute an unsigned automatic update.

Use the existing immutable release pattern: review both crate source trees
and lockfiles, record their exact clean full Git source commits, build once
with the actual compiler and locked dependencies, and execute the binaries'
release identity commands. Worker uses `version`; Updater uses
`release-version`. Never substitute a DEV fingerprint or the parent HEAD
for the source commit of uncommitted code.

The owner-managed artifact directory follows the Worker 2.4.5 layout:
the two Linux amd64 executables, LICENSE, third-party notices,
RELEASE_METADATA.json, RELEASE_NOTES.md and SHA256SUMS. Metadata includes
both source commits, toolchain, exact binary hashes, platform, dependency
and qualification scope, and canonical_signed_release=false. The owner
independently approves the immutable artifact commit and manifest SHA-256;
a checksum retrieved only alongside the download is not a trust root.
Use HTTPS and the pinned immutable commit, verify all bytes before execution,
and do not rebuild per host. Source commit, artifact publication and target
deployment remain separately authorized. A local dirty-source DEV packet
may carry exact fingerprints and hashes but must not be labeled immutable
release output.

The Rust signed installer and signed Updater remain signature-requiring.
The separate owner-managed channel is implemented in the shared native
slot transaction engine, not a signature-verification override. The
`owner-managed-*` operations require embedded release provenance and
a distinct fresh installation channel; signed, Personal and DEV trust
cannot be adopted implicitly. The independent Updater exposes
`owner-managed`, separate from `dev-owner` and `experimental-owner`.

For every release (including initial Go 2.4.5 recovery), the OS owner
independently verifies the immutable artifact commit and complete manifest,
then provisions a separate approval JSON outside the Worker home, download
and MCP writable paths. The file must be regular root-owned mode 0444,
single-linked, with root-owned non-group/world-writable directory ancestors
and no symlinks. Supply its independently verified SHA-256; the Worker UID
cannot create or replace that approval. Retain approvals for all recorded
fallback, candidate and retired releases. Missing or changed approvals fail
closed. This is a local OS-owner trust model, not a public signature or
a sandbox against arbitrary commands running as the Worker UID.

Approval JSON has exactly the fields `channel` (owner-managed),
`platform` (linux/amd64), `worker_id`, `config_sha256`,
`public_key_sha256` (enrollment key digest), `artifact_commit`,
`version`, `commit` (source), `manifest_sha256`, `binary_sha256`,
and `updater` (null for pinned Go 2.4.5; otherwise object containing
`version`, `commit`, `binary_sha256`). Commit fields must be actual
independently reviewed immutable full Git SHAs, not DEV labels. The
approval's existence does not replace the owner's Git/source review.
The Rust metadata must have `canonical_signed_release=false`,
`platform=linux/amd64` and `source.worker` / `source.updater` objects
containing version and source_commit. The existing Go 2.4.5 metadata
uses its historical top-level version and source_commit. The exact
approved SHA256SUMS binds metadata, Worker, Updater and remaining
distribution inventory. Verify all downloaded bytes before staging.

The XU-01 dual-agent preflight is a read-only development step. It requires
two distinct, independently approved enrollments, disjoint private homes and
external approval files, plus the same exact immutable initial Worker/Updater
bundle. The candidate Worker checks each enrollment with its existing approval
verifier. For the maintenance enrollment it also requires the existing
non-shell maintenance role and a canonical artifact root disjoint from its
home. The local Updater entrypoint is `compat-check-dual-pair` (see its usage).
This preflight does not enroll, start, stop, provision privileges, or approve
either service. Existing DEV runtime and fixture restrictions are unchanged.
XU-01 also provides the independent foreground Updater entrypoint
`owner-maintenance-service HOME WORKER APPROVAL APPROVAL_SHA256 WORKER_SHA256 UPDATER_SHA256`.
It requires the dedicated existing non-root account and the exact
`mcp_worker_updater.service` cgroup. Provision the unit only under independent
OS-owner approval, with a numeric non-root User, a separate private home,
root-controlled readable immutable package and external 0444 approval,
Type=simple and KillMode=control-group. No unit is installed or enabled by
the entrypoint. The supervisor starts only the pinned Worker transport helper
and reports the approved Updater parent image. The owner-managed maintenance observation connection defaults to loopback.
A separate non-root `owner-maintenance-enroll` entrypoint uses a one-use
Gateway enrollment token on stdin and the existing HTTPS enrollment route;
it does not start services. To connect to an external HTTPS origin, its
independent owner approval must explicitly include `maintenance_origin`
matching the enrolled config exactly. That pin is rejected by execution-role
compatibility startup and native installation. The observation agent retains
only artifact collection; no shell, pair-proof, cross-update grant or service
control is enabled. The DEV enrollment and trial transport guards remain
unchanged.

The local `compat-check-service` command uses the same approval and pair
verification to observe the fixed Worker or Updater unit, exact process images,
account, cgroup and parent/helper relationship. Its Lifecycle observer cannot
start or stop either service or prove authenticated workload drain. A separately
authorized OS service-control adapter, authenticated admission and durable
owner-managed recovery remain prerequisites for live cross-update. The
existing DEV admission gate rechecks both original live generations, the
durable blocked fence, outstanding Gateway jobs, streams and logical mutations
at challenge admission and authorization. Missing or expired observations and
unknown or terminal transactions fail closed. Quiescent Gateway accounting
is not local drain evidence: timed-out jobs, managed processes and escaped
descendants may still exist. It must never be used to sign an OS drain grant.
Native cleanup retains and revalidates the original delegated parent identity
through owner join; it must not adopt a replacement scope after cleanup.
Owner-managed process-group cleanup is not independent kernel drain proof.
For owner-invoked sequential maintenance, retain the existing rollout and
rollback procedure below: check the peer is online and target workloads are
idle, update only the approved target, and confirm its exact version and
authenticated reconnect before moving to the peer. If confirmation fails,
retain or restore the previous approved image. The observation-only Updater
does not acquire service-control authority through this workflow.
The existing loopback grant now carries the verified local pair approval into the
paired recovery contract, which rechecks the locked identities and artifact.
Signed activation and rollback also require explicit stopped-state evidence
after requesting a stop, before replacing the executable. Unconfirmed stop
retains the recovery journal and current image; it is not a successful rollback.
These checks do not confer OS authority. No policy, service unit, approval
file or live enrollment is created by these commands.

The proposed local authority is a dedicated root-owned
`mcp_worker_maintenance_controller.service`, not direct systemctl access for
either agent. The source-level `OwnerServiceController` lifecycle primitive
is intentionally not routed from the CLI or MCP. It only stops and restores
the same independently approved image; selector changes and candidate
activation still require owner-managed recovery integration. The owner must
review an immutable root-owned 0444 policy and approve provisioning separately.
The policy contains a canonical transaction UUID, boot_id, target (worker or
maintenance), worker and maintenance records, gateway_key_hex (independent
32-byte Ed25519 public key), and root-owned private 0700 state_dir. Each
endpoint record specifies home, worker, updater, approval, approval_sha256,
worker_sha256, updater_sha256 and unit_sha256 (digest of the exact
`systemctl cat --no-pager UNIT` output with NeedDaemonReload=no).
Only worker_mcp.service and mcp_worker_updater.service are eligible.

A separate domain mcp-owner-service-drain-v1 receipt must be signed by the
independently pinned Gateway key, bind the policy digest, transaction, both
enrollments, live process IDs, image hashes, connection generations and blocked
phase, and expire within 30 seconds. DEV receipts are not accepted. The
controller checks both live OS images and owner approvals, serializes access,
and fsyncs a create-once transaction journal before requesting a stop.
A stopped observation is required before restoring the same approved image.
Ambiguous results retain the journal for independent owner reconciliation,
not automatic retry. No signer or live receipt issuance route, controller unit,
policy file, or privilege delegation is provisioned here. The authenticated
owner-managed drain issuer and candidate activation integration remain
required before cross-update activation.

For the existing independent root console workflow, the compatibility
selector transitions now write an atomic, create-once 0600 recovery record
before changing the selector. The record lives beside the selector as
.owner-managed-selector-recovery.json and contains the exact previous and
attempted selector bytes, unit and home. It is removed only after a successful
daemon-reload, stopped-state recheck and exact selector verification.
If interrupted, the owner may invoke `compat-recover-selector HOME JOURNAL_SHA256`
under the existing stopped-service and owner-lock guards, after reviewing the
journal and independently checking its digest. Unknown selector bytes are
not overwritten; new selector operations refuse a pending journal. This
recovers the stopped selector transition, not a running candidate trial,
and neither starts a service nor releases a Gateway maintenance fence.

The isolated installation uses the existing private bundle directory with
regular files binary, manifest and metadata (the latter two are the exact
SHA256SUMS and RELEASE_METADATA.json bytes). No RSA material is required.
The owner provides the independent tools in a private 0700 directory
disjoint from the home and allowed roots, containing 0500 executables
updater and worker-maintenance. The helper is byte-identical to the
approved Worker; both tool hashes and native identities are checked.
The helper entrypoints accept the following argument shapes, with
absolute paths and exact independently approved pins:

    owner-managed-install HOME BUNDLE APPROVAL_FILE APPROVAL_SHA256
    owner-managed-update HOME BUNDLE APPROVAL_FILE APPROVAL_SHA256 TOOLS_DIR

Use the independent Updater's owner-managed wrapper with the separately
reviewed helper SHA-256 followed by the selected operation and arguments.
The corresponding recover-install and recover-stage operations use the
same argument shapes; selected, accept, rollback, recover-trial, unit and
uninstall take HOME. Runtime journal recovery continues to use the existing
dev-recover-runtime operation before recovering an abruptly stopped trial.
The owner stops the exact service safely, verifies authenticated MCP health,
and accepts only after clean stop and existing trial proof. The same durable
record preserves the last accepted Rust or initial Go fallback, refuses
downgrade and changed same-version artifacts, and does not overwrite unknown
damaged files. Keep approvals and independent recovery access available.

No remote automatic update, trust downgrade, fixture identity substitution,
or change to the public HTTP 503 gate is included. Code and focused
verification are complete, but positive activation of a release-provenance
owner-managed Rust bundle and actual unsigned update/recovery are not yet
qualified. The current binaries have DEV identity and require GLIBC_2.39
symbols; the existing Arch host is compatible, but older Linux targets
require an independently reviewed compatible build and qualification.
Until the isolated target is qualified, prepared DEV artifacts are for
inspection only. The existing containment and loopback network restrictions
remain. Non-loopback operation and reboot recovery are not established.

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

A passing local build is a **source candidate**, not a deployment or publication approval. RC1 has historical actual HTTPS/ChatGPT OAuth evidence and RC2 is a historical reviewed archive; the accepted manual Gateway 4.1.7 rollout is recorded above. Off-host recovery, redistribution notice scope, signing and native installer acceptance remain separate gates. Stable requires an exact candidate qualification after any version/source change. See [current release evidence](DEVELOPMENT_PLAN.md). Until independent release-signing approval, `/worker/install*` and `/worker/dist/*` remain HTTP 503. A new immutable tag/digest requires explicit release authorization; do not rewrite `v2.0.0-rc.2`.
