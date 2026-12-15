# Rust Worker Updater — 0.1.4 candidate

The accepted package remains 0.1.3. The 0.1.4 candidate requires native
compatibility/lifecycle qualification and independent owner approval.

Independent owner-invoked maintenance executable. The accepted Linux AMD64
package supports reviewed local enrollment, compatibility checks and updates
with rollback procedures. It does not run continuously, discover new versions
automatically or authorize remote activation. Windows native rollout is not
fully qualified. Keep the existing enrollment, approval and rollback files.

See [current maintenance and immutable pins](../docs/RELEASE_ENGINEERING.md)
and [Rust Worker](../worker/README.md). Signed remote distribution remains
separate and disabled. The sections below preserve earlier DEV design and
qualification records; statements about pending implementation describe those
batches, not a claim that the current CLI only prints its version.

## Dual connection (DEV candidate)

The Linux-only `dev-maintenance-enroll HOME HTTPS_ORIGIN NAME WORKSPACE`
uses the existing one-time enrollment flow with a fresh private home and
key. It requests only `artifact.collect`, disables shell, and accepts only
loopback HTTPS. The owner provisions a dedicated read-only evidence workspace
disjoint from both agent homes. The existing Worker executable provides the
transport via `dev-maintenance-daemon HOME` in a separate approved DEV
service scope; it is not a second implementation of WSS. The local DEV
owner can start the endpoint through the Updater itself:
`mcp-worker-updater dev-owner HELPER_SHA256 dev-maintenance-daemon HOME`.
The existing private, pinned `worker-maintenance` sibling is required.
The Updater remains the foreground process and supervises one pinned
helper child in the same DEV cgroup. SIGINT/SIGTERM request the helper's
existing cleanup and the Updater waits for it to exit. The helper reports
the actual supervising Updater's PID, version and image digest in the
authenticated heartbeat after checking its parent, same DEV scope and live
image. Its local connection receipt still identifies the helper process.
The helper independently requires the DEV slice, loopback TLS and
artifact-only dispatch. No remote service control or production activation
is enabled. Existing signed-release paths are unchanged.

## Owner-managed component pair check (DEV source)

The Linux root-owner-only `compat-check-pair HOME WORKER UPDATER APPROVAL
APPROVAL_SHA256 WORKER_SHA256 UPDATER_SHA256` command verifies both immutable
component paths against the same independently provisioned owner approval
and explicit digests before executing either candidate. It delegates the
complete manifest, Worker provenance and enrollment binding to the existing
Worker `compat-check`, then runs the pinned Updater's `release-version` and
checks its exact approved version/commit/platform. Both probes are bounded;
the approved files are rechecked afterwards. No service, binary selection,
identity or trust record is modified. This is a preflight, not permission
to update or a substitute for authenticated reconnect evidence.

### Restore the previous Rust selection (DEV source)

For an existing root-managed compatibility service, retain the exact prior
and candidate selector SHA-256 pins independently of the Worker. The local
owner can restore the prior approved Rust pair while the service is stopped:

    mcp-worker-updater compat-rollback-rust HOME PREVIOUS_WORKER PREVIOUS_UPDATER PREVIOUS_APPROVAL APPROVAL_SHA256 WORKER_SHA256 UPDATER_SHA256 CURRENT_SELECTOR_SHA256 PREVIOUS_SELECTOR_SHA256

Both component identities, package approval, enrollment and selector pins
must match. The restored selector must name the same Worker home and an
older version. The previous Updater need not be the currently executing
Updater. The existing owner lock, stopped-service checks and atomic selector
publication apply. The service remains stopped; independent owner start,
authenticated MCP acceptance and service-level rollback qualification remain
required. This is not a remote operation, a signed-channel downgrade or a
new service authorization.

## Cross-update transaction core (DEV only)

`Transaction::apply_paired_fixture` reuses the existing verified-artifact,
staging, lifecycle and recovery paths for two independent disposable Worker
transport installations. The caller holds both installation locks, supplies
the independently approved peer digest and the exact staged transaction and
verified artifact. The peer must be running and have no unsettled update.
Only the target is stopped and replaced. A failed local or caller-supplied
reconnect check triggers the existing recovery procedure; unknown state
remains fail-closed. A successful trial remains Verifying, never Accepted.
The existing loopback TLS/WSS fixture grant is connected to this transaction
through `FixtureSocket::apply_paired_trial`. The local controller retains
both locks and supplies the fixed lifecycle adapters. A mismatched receipt,
unexpected acceptance or disconnect rolls back the target. The synthetic socket fixture
remains a regression test; it is not proof of a native Worker reconnect.
No production service control is added. The signed manifest still covers
Worker binaries only.

### Native owner-controlled DEV pair trial

The separate owner DEV path uses the same private transaction locks,
digest-checked durable copies and phase transitions without widening the
signed release inventory. A private locally pinned approval binds the
transaction UUID, target and peer UUIDs, previous target and peer digests,
candidate digest and version. `OwnedDevAgent` can start and gracefully stop
only its own child in the already provisioned unprivileged DEV controller
scope; `DevPeer` observes the other agent in an independent service and
cannot start or stop it. Both installation identities and immutable
enrollment/CA/helper records remain bound.

The Gateway's explicit `WorkerEndpoint::serve_pair_trial` uses a separate
one-use loopback TLS listener. The local executor authenticates the locked
target through `FixtureSocket::connect_owner_dev` using its protected enrollment.
The Gateway dispatches the fixed `worker.pair_proof` control job to the original
peer WSS generation, not through generic MCP dispatch. The local DEV owner
must provision the exact approval bytes in the peer's private
`pair-approval.json` (0400 or 0600) and independently set
`MCP_WORKER_PAIR_APPROVAL_SHA256` when starting the peer. The native peer
checks the transaction, its own identity and image digest, local approval
and confirmed lifecycle before signing once with its enrolled key. The
Updater supervisor forwards only that pin to its existing pinned helper.
The peer never receives a path, shell command, or new service permission.
The local controller stages through `Transaction::prepare_owner_dev`,
then uses `FixtureSocket::apply_owner_dev_trial` to replace the owned child,
wait for a fresh heartbeat receipt, and report reconnect. The Gateway
requires the exact candidate version and image, changed target PID and
connection generation, unchanged peer PID and generation, and current
owner approval. Failed receipt or local verification triggers restoration
of the original pinned bytes and authenticated reconnect before recording
RolledBack. A successful trial stays Verifying; it is not release acceptance.

For the actual executable path, configure the private Gateway DEV directory
with an additional optional `pair_trial` object in `config.json`:

```json
{"port": 9444, "approval_sha256": "<independently supplied SHA-256>", "owner_user_id": null}
```

Null owner scope is for admin-owned enrolled agents only; otherwise provide
the exact existing owner user ID. The approval is the fixed
`pair-approval.json` in this directory (0444). Start the ordinary executable
with `dev-serve DIRECTORY`. Its optional one-shot TLS listener is loopback
only, expires after 90 seconds, and takes the current identity/generation
snapshot when the owner executor connects. Production startup never sets
this configuration.

In the separately provisioned target DEV controller service, run:

```text
mcp-worker-updater dev-pair-trial TARGET PEER PEER_PID COMPONENT HELPER_SHA_OR_DASH APPROVAL APPROVAL_SHA VERSION COMMIT MANIFEST_SHA TRIAL_ORIGIN
```

Both roots must already be private disposable installations, with the existing
fixture marker, protected enrollment and CA, and pinned `worker` image.
The target input is the fixed `candidate-input` file. Use `worker -` for a
Worker target or `updater HELPER_SHA` for an Updater target with the existing
pinned maintenance helper. Peer PID and all pins are supplied by the local
owner, not by the wire. The DEV release tuple is not signed-release evidence.
The executor keeps the selected target running in the foreground until
SIGTERM/SIGINT. A refused reconnect restores the previous image and retains
RolledBack evidence; a successful trial retains Verifying. It does not
automatically retry, accept a release, change trust, or adopt an existing
unowned target process.

The existing integration tests remain regression coverage. The executable
DEV path was separately exercised with real Worker and Updater images
(same-version, distinct digests), independently generated disposable
enrollment keys, leased disposable Gateway SQLite, local CA and the existing
unprivileged DEV services. Both directions and both approval-revocation
rollback cases passed without the test controller executing the transaction.
The MCP trigger is now qualified in DEV on both native directions, including
rollback after approval revocation. To require MCP admission, provision
`mcp_client_id` in `pair_trial` with the exact authorized OAuth client ID.
Invoke `code_mode` with only `worker` (target UUID) and `cross_update`
(transaction UUID). The client must hold terminal scope and the correct
owner identity. The listener consumes the admission once, after auditing.
The returned admitted state is not completion or acceptance. The DEV-only
schema extension does not add a seventeenth tool.

### Authenticated signed Worker DEV acceptance

For the existing signed public Worker inventory, use component
`signed-worker` and helper argument `-`. In addition to the normal
candidate-input and approval, the private target root must contain the
independently installed previous trust root, `signed-manifest`,
`signed-manifest.sig` and `signed-metadata`. The existing verifier requires
a strictly newer version, canonical signed inventory, signature and exact
platform binary. Configure `signed_acceptance_sha256` in `pair_trial`
alongside `mcp_client_id`, independently pinning the private
`pair-acceptance.json` (0444) in the Gateway directory. This approval binds
transaction, target and peer UUIDs, artifact and release tuple, trust-key
digest and trial approval digest. Gateway rechecks OAuth, live generations,
version, commit, platform and the local acceptance approval, then audits
the separate signed acceptance before returning its TLS receipt.

The target writes and syncs signed-acceptance.json before updating trust,
checks the exact new records and publishes Accepted only after durable
writes. On interrupted pre-commit recovery, only the known previous and
candidate bytes are admissible; restoration is refused on unexpected
state. An Accepted transaction cannot be rolled back through this API.
The persisted marker is local protected evidence of the TLS exchange,
not an independently verifiable offline signature. Native Worker 3.0.5
to 3.0.6 acceptance and revocation rollback passed with synthetic DEV
release labels and an isolated RSA test key. No production provenance
or signing authority is implied.

### Independent signed Updater DEV acceptance

The owner-approved DEV extension uses the same MCP admission, transaction,
TLS receipt and durable commit for `signed-updater HELPER_SHA`. The fixed
two-entry Updater inventory is separate from the existing Worker public
inventory and the bundled Experimental contract:

```text
<sha256>  mcp-worker-updater-linux-amd64
<sha256>  UPDATER_RELEASE
```

Both entries are ordered, lowercase digests, two spaces, LF including EOF.
UPDATER_RELEASE is exactly three LF-terminated lines:
`component=updater`, `version=<canonical x.y.z>`, `commit=<40-hex>`.
The detached RSA PKCS#1 v1.5 SHA-256 signature and independent manifest
digest are required. No Worker inventory entry is accepted by the Updater
verifier, nor vice versa. Use the same private signed-manifest,
signed-manifest.sig and signed-metadata input files.

Provision a separate Updater installation root and its independently
trusted `updater-release-version`, `updater-release-commit`,
`updater-release-manifest-sha256`, `updater-release-key-sha256`,
`updater-release-public-key.pem`. Mixed Worker/Updater trust records are
rejected. The signed component is bound to the recovery record and the
acceptance tuple; the pinned pair-acceptance.json requires
`"component":"updater"` for Updater (Worker remains the existing default).
The exact Updater binary must report the signed version, commit, compiler
and platform through release-version. Its existing maintenance helper
remains independently pinned, unchanged, and covered with the CA by
the transaction's protected-record hashes. The helper is not part of the
new signed Updater inventory and is not updated by this transaction.

Native DEV qualification: both Worker 3.0.5 to 3.0.6 and Updater 0.1.4 to
0.1.5 accepted and rolled back in independent trials via real MCP HTTPS
and the running peer WSS, using independent disposable RSA keys and test
release labels, not production provenance. Exact target trust and image,
unchanged peer PID/image/trust, replay/authorization rejection, and journal
reopen after stopping the executor were checked. Synthetic executable
regressions also exercise interrupted trust writes and wrong-component
receipts. Each admission is single-use. The signed path now supports
successive owner-approved transactions in the same private root using
the archive and recovery commands below. Production migration/adoption,
native Windows and physical power-loss qualification remain out of scope.
The public Worker inventory, Experimental bundle contract, and distribution
503 gate remain unchanged. No production trust or release is approved.

## Historical Batch 1 core

## Core boundaries

- `config`: canonical enrolled HTTPS origin and installed public-key PEM with
  independently trusted SPKI fingerprint. Trust input must be read from the
  protected local installation by the future native adapter, not from a job.
- `release`: strict version increase, exact source/manifest pins, RSA PKCS#1
  v1.5 SHA-256 signature, nine-entry canonical inventory, exact signed metadata.
  Ring supports 2048–8192-bit RSA for this verifier; other keys fail closed.
- `staging`: reads through a 32 KiB buffer, enforces the 150 MiB limit, checks
  SHA-256, syncs a private temporary file; failures remove the temporary file.
  No execution or replacement. Caller must own/protect the staging directory.
- `journal`: bounded JSON, exclusive initial creation, atomic replacement,
  validated phase transitions and stale-state rejection. Unix parent directory
  sync is required. Caller must hold a native exclusive transaction lock and
  use a protected directory. Windows power-loss durability is not qualified.
  On uncertain persistence errors reload/inspect, do not blindly replay.

The journal is a phase record, not a complete recovery implementation. Batch 2
must bind the previous binary and trust records, durable staged artifact path,
platform identity and exclusive lock before any mutation. HTTPS transport with
redirect refusal, bounded timeouts, approved identity/authorization, execution
of the verified binary's version command and native lifecycle are still pending.
The CLI only prints its version; all other actions fail closed.

## Extreme MVP — local Rust Quick Install (DEV)

Linux AMD64 and Windows AMD64 use the same two-step workflow. No Go
executable is needed for enrollment or foreground startup. The public
Personal installer and its signed trust policy are unchanged.

1. Independently verify the Updater executable SHA-256 before execution.
   Provision an empty private DEV home (0700 on Linux; protected current
   user/SYSTEM ACL on Windows) and an existing disjoint workspace. Run
   `mcp-worker-updater dev-enroll HOME HTTPS_ORIGIN NAME WORKSPACE` with a
   fresh DEV enrollment grant supplied on stdin only (a hidden interactive
   prompt or a secure stdin source, never a command argument or shell history).
   The command creates the key, enrolls once, and prints the Worker ID and
   config/public-key digests. An ambiguous failure retains the private pending
   key; do not retry or reset that home automatically.
2. The OS owner independently verifies the immutable release package and
   provisions approval bound to the new enrollment. Use
   `scripts/quick-install-rust-dev.sh` (Linux) or
   `scripts/quick-install-rust-dev.ps1` (Windows) with the explicit home,
   Worker, Updater, approval and independent approval/Worker/Updater SHA-256
   pins. Both launchers check the existing startup verifier before running
   the Worker in the foreground. They do not replace a binary or install
   a service. Check the exact new UUID in the DEV Gateway and run a harmless
   workspace command before accepting.

This is not the public clean-install distribution path. Native Windows
execution, actual Gateway enrollment/connection and owner-approved release
packaging remain to be demonstrated. Dirty-source DEV binaries cannot
substitute for independently approved immutable release provenance.

## Development verification

Use the existing offline Rust registry cache, then run from this directory:

    cargo test --locked --offline
    cargo clippy --locked --offline --all-targets -- -D warnings

Tests generate disposable RSA keys using OpenSSL; no production keys or
artifacts are involved. Native Windows, network integration, crash/power-loss
recovery and resource benchmarks are not established by these core tests.

## Batch 2 — local lifecycle and recovery qualification

The downloader now uses reqwest with an explicit Rustls ring provider, native
or independently supplied local CA roots, HTTPS only, no proxies/redirects,
10-second connect and 45-second request deadlines. The signed envelope is
verified before the platform binary is downloaded; existing caps apply.
This is a library path, not an enabled production update endpoint.

The transaction operates only on a private Unix disposable installation
marked with the exact fixture-only record. It holds an OS file lock, binds
the previous and candidate SHA-256, both release pins, local trust/identity
record hashes, platform and lifecycle binding to a durable recovery record.
The journal contains the recovery-record SHA-256. Durable copies are made
before stopping the fixture. Binary replacement is atomic in the same
directory; the signed candidate's version output and native process identity
are verified. A failed start or reopened Applying/Verifying journal restores
the previous verified binary. Unknown hashes, changed trust/config/state,
unexpected work or ambiguous lifecycle state refuse rather than guessing.
The ordinary local candidate remains Verifying. The separate signed Worker
DEV path described above requires authenticated Gateway acceptance and
commits trust durably. The generic journal transition still rejects Accepted.

Linux provides a fixed-argument, fixture-only systemd adapter for a unique
runtime unit under /run/systemd/system. It checks the exact unit command,
drop-ins, restart/kill policy, executable inode and cgroup membership. The
explicit native test uses a synthetic executable and cleans up only its own
unit, without manager-wide daemon reload. Run separately when the native
development environment permits this disposable fixture:

    cargo test --locked --offline --test core recovery_tests::native_systemd_fixture_transaction -- --ignored --exact

Windows AMD64 has a separate disposable fixture lifecycle and the shared
signed fixture transaction, including private ACL checks and ReplaceFileW.
These paths are cross-built, not native-qualified. Real installations must
not use the signed fixture transaction.

### Windows owner-managed trial selection (DEV)

The independent Updater has local `owner-managed activate PLAN PLAN_SHA256`
and `owner-managed rollback PLAN PLAN_SHA256` entrypoints. This is separate
from the signed release transaction and Personal installation. Both immutable
packages and the independent Updater must already have compatible embedded
release provenance and independently approved SHA-256 pins.

The independently provisioned owner-controlled JSON plan contains exactly:
`transaction_id` and `task_id` (32 lowercase hex), `home`, `journal_dir`,
`config_file_sha256`, `state_file_sha256`, `previous` and `candidate`.
Each slot contains `worker` (absolute executable path), `approval` (absolute
approval JSON path), `approval_sha256` and `worker_sha256`. Both releases must
bind the same enrollment and the current independently approved Updater;
candidate version must increase. State, journal, plan and package paths are
checked before selection. The journal is written under the separate existing
private journal directory.

The pre-provisioned manual trial task is named `MCP Worker Owner Managed
<task_id>` in the root task folder, with the current account's Limited /
Interactive principal, one action, no triggers, no restart policy and
IgnoreNew. The action must be one of the exact approved executables, with
`run-owner "HOME" "APPROVAL" APPROVAL_SHA256 "PACKAGE"` and working directory
HOME. The OS owner must cleanly stop and disable the task first; a stale
connection receipt or held Worker lock refuses maintenance. No force-stop,
registration, account change or Personal task adoption is performed.
Selection changes only the bound task action and starts the selected release.

The shared Journal retains the exact plan digest and target release. A
successful local activation remains Verifying; rollback selects the exact
previous slot from the same plan after another clean stop. Unknown state,
failed task operations or changed enrollment retain recovery evidence. There
is no automatic retry or authenticated acceptance. Native Windows task and
Gateway confirmation, power-loss durability and actual owner-approved
packages remain unqualified; do not deploy these DEV binaries.

## Batch 3 — local acceptance prerequisites

`Transaction::validate_local_acceptance` checks the Verifying journal, exact
transaction and independently verified release tuple, native lifecycle, live
and recovery binary hashes, version and unchanged installed trust/identity
records. It is read-only with respect to the installation and does not grant
acceptance. The separate signed Worker DEV path performs authenticated
acceptance and durable trust commit; a persisted Accepted journal must bind
the acceptance marker and the exact committed trust state.

`Transaction::classify_trust_state` is a diagnostic under the existing lock.
Previous requires the original record hashes, Target requires exact target
bytes for changed release fields (canonical value without a newline), and
Partial means a mixture of those two byte states. Shared release fields and
all four remaining trust/config/identity records must remain byte-identical;
other bytes are Unexpected. Unreadable records or an invalid journal/recovery
binding return an error. Classification alone does not authorize acceptance
or recovery. The signed Worker DEV recovery path additionally requires the
bound pre-commit acceptance record and exact known prior/target bytes.

## Batch 3 — native system qualification and remaining release gates

The paired Worker controller now starts the explicitly DEV-scoped
`dev-pair-daemon` entrypoint, still loopback-only. A Worker with a local
pair-proof pin also creates durable runtime ownership evidence. Ordinary
legacy `dev-daemon` fixtures retain their existing behavior. Both paired
components require the existing explicit `dev-recover-runtime` operation
after a crash (for the Updater, through its pinned maintenance helper).
Recovery refuses a live owner, a different boot or unresolved prior scope;
it does not adopt a running process or silently clear an update journal.

Native Linux AMD64 tests with real disposable services verified OAuth
PKCE enrollment and MCP, TLS rejection, authenticated WSS, heartbeat,
disable/re-enable, Gateway restart, owner revocation and sticky cleanup
quarantine. Both paired runtime crashes were recovered from retired
services, preserving enrollment and the live peer. Signed native acceptance
and revocation rollback were rerun for both components after the runtime
ownership fix; all four cases passed.

### Sequential signed transaction lifecycle

The existing local executor remains the owner of its child. After a clean
stop, the owner can archive a settled signed transaction with:

```text
mcp-worker-updater dev-pair-archive ROOT COMPONENT HELPER_SHA_OR_DASH TRANSACTION_ID RECOVERY_SHA256
```

Use signed-worker or signed-updater as COMPONENT, the same independently
pinned helper (or dash), the exact 32-lowercase-hex journal transaction ID
and the previously retained recovery SHA-256. The command requires the
existing unprivileged DEV controller scope and exclusive root lock. It
validates the terminal phase, exact current trust, enrollment and live image,
and both recovery binaries. It first publishes a private, synced history
directory `history-TRANSACTION_ID`, then persists `retiring.json` before
moving the identical original recovery files into that directory. The final
retirement marker moves to `retired.json`. An interrupted move can be
resumed with the same owner pins. Unknown bytes or incomplete evidence
are refused. Journal, recovery record, both image copies and any
acceptance evidence are retained; no journal is discarded to force rearm.
The history directory also fences reuse of that transaction UUID.
The next signed trial requires a new approval, transaction UUID and strictly
newer artifact against the installed version floor. The one-shot Gateway
listener and peer proof pin are provisioned again. The executor is not a
persistent scheduler; the DEV qualification uses clean service restarts
between trials on the same roots and enrollment.

### Interrupted executor recovery

```text
mcp-worker-updater dev-pair-recover ROOT COMPONENT HELPER_SHA_OR_DASH TRANSACTION_ID RECOVERY_SHA256
```

The new signed recovery record binds the executor PID, boot, exact unit
device/inode, private root, component and CA/helper pins. Recovery in a new
DEV service requires the original executor to be gone, the old scope absent
or the exact pinned scope empty, and the unchanged owner recovery digest.
The existing runtime-owner recovery runs only against a known image and
pinned helper. The transaction core restores previous known trust/image
and restarts the owned child before publishing RolledBack; an Accepted
journal cannot be rolled back this way. The recovery executor keeps the
restored target running until graceful stop. No automatic acceptance,
adoption, or replay of the interrupted request is performed. Earlier
records lacking the new binding cannot use cross-service recovery.

Native Linux AMD64 sequence qualification used synthetic signed Worker
3.0.5 -> 3.0.6 -> 3.0.7 and Updater 0.1.4 -> 0.1.5 -> 0.1.6, retaining
each target root inode, enrollment and trust key. Between the two
accepted updates, the executor was killed in Applying and Verifying,
and separately recovered to the prior accepted floor. Four acceptance
and four crash rollback cases passed through real MCP and WSS. Eight
archives were verified byte-for-byte after subsequent trials. The peer
remained online during each recovery. Regression also checked interrupted
archive resumption, tamper refusal, wrong pin, live-owner refusal and
archived transaction ID reuse. These are disposable DEV tests, not
production provenance or physical power-loss tests.

Native authenticated MCP qualification passed all 16 tools on Linux AMD64
with ripgrep 16.0.0 supplied only to the disposable DEV service. The Arch
package (16.0.0-1) was verified against the existing trusted package keyring
before extracting its rg binary into a private temporary directory. Its PATH
was scoped to the qualification service; no host-wide package installation,
production service restart or permission change was performed. The fixture
was removed after testing. Without that DEV dependency, code_search still
reports RIPGREP_NOT_AVAILABLE; the shared host was not changed. The
code-search parser, MCP contract and worker authentication regressions
passed 4, 28 and 44 tests respectively. Batch 3 DEV qualification is
complete for the tested scope. The owner-managed unsigned trial remains
single-use. No production adoption, Windows native qualification, external
network routing or physical power-loss qualification is implied.

## Release hardening — signed native DEV

The signed DEV target is fenced from its first start, using the local
transaction ID passed by its owner executor. The Gateway installs a
target-identity fence at signed provisioning, before MCP admission;
pending jobs, any open/closing stream, or a logical file mutation lease
from pre-read through readback and audit refuse provisioning rather than
being cancelled. The operator must allow existing work to drain before
arming the trial. The target's normal capability advertisement is empty
and ordinary jobs/streams are independently refused until the local
terminal journal, recovery digest and exact running image agree.
Accepted additionally requires the acceptance marker digest. The target
syncs the private directory before publishing a terminal heartbeat.
The Gateway checks the current authenticated identity, transaction and
image pins; a successful acceptance authorization alone cannot open
the fence. Only a matching terminal outcome releases it. It remains
closed on an uncertain outcome. Audit phases distinguish admitted,
signed_acceptance_authorized, committed_reported, outcome_unknown and
rolled_back_reported. The terminal report includes journal, recovery and
(where applicable) acceptance SHA-256 digests; it is an authenticated
observation of local evidence, not remote hardware attestation.
The terminal validator also checks the installed component trust fields,
immutable key/config/enrollment digests, and Updater helper and CA pins.
A valid Accepted journal with changed trust does not authorize work.

The DEV Gateway stores the signed transaction checkpoint under
`dev.signed_pair.UUID` in the existing SQLite system_settings table.
Admission, acceptance authorization, uncertain outcome and terminal
outcome are persisted together with their authenticated audit event.
The checkpoint contains the original principal identity, approval pins,
target key, and accepted commit, not bearer credentials. Startup restores
an active fence before serving traffic, including when the trial listener
has not been configured again. A previously provisioned UUID cannot be
re-admitted; recovery reconciles authenticated terminal evidence, not a
replay of the update. Repeated persistence of the same checkpoint is
idempotent. Local pre-admission rollback/abort is recorded in the checkpoint
without inventing a remote principal. Retain settled checkpoints for replay
protection. DEV maintenance audit entries are inserted in the same SQLite
transaction rather than through the separate ordinary audit retention
transaction. This qualification covers process restart, not physical
power loss.

Signed recovery now persists recovery.json before either named binary
copy. A crash before journal publication cannot arm activation.
The same dev-pair-recover command accepts the independently owner-verified
recovery digest and exact transaction ID even before a journal exists.
It checks prior trust and the old live image, verifies retirement of the
old executor, checks all existing recovery bytes, and reconstructs only
missing copies from the old live image and the retained exact
candidate-input. It refuses unknown or missing source bytes rather than
overwriting evidence. Recovery then publishes Staged and restores the
prior process through the existing RolledBack path. Keep candidate-input
until preparation or recovery completes; retain the recovery pin through
the trusted local owner channel. Older partial evidence without an
intent record remains fail-closed.

If signed verification fails before any recovery intent or binary copy
exists, the executor can publish a private `preparation-abort-UUID.json`
with the independently approved old image, installed trust and owner
identity. The runtime verifies those bytes and reports preparation_aborted;
the Gateway releases only the matching pre-admission fence. The abort
witness remains on disk and prevents reuse of that local transaction ID.
If intent already exists or the old trust/image cannot be verified, abort
is refused and normal recovery or owner investigation is required.

### Reproduce the qualification

The retained `updater/tests/native_signed_sequence.py` is an explicit
owner-invoked test on the existing isolated Arch DEV slice, not a
production service or a general installer. It requires a private
`/tmp/batch3-signed-*` directory containing marker fixture-only with
exact bytes `signed native DEV qualification\n`, the current ordinary
DEV gateway and executor binaries, one instrumented `executor-partial`
fixture, and six signed-label test binaries.
Build the latter from disposable source copies (src, Cargo.toml,
Cargo.lock, rust-toolchain.toml), changing only the copied package and
lockfile versions: Worker 3.0.5/3.0.6/3.0.7 and Updater
0.1.4/0.1.5/0.1.6. Use cargo build --locked --offline, unique synthetic
40-hex WORKER_RELEASE_COMMIT or UPDATER_RELEASE_COMMIT and the matching
RELEASE_RUSTC_VERSION variable. Name binaries worker-VERSION and
updater-VERSION. Do not sign or use published/production binaries.
For the instrumented executor, copy the Updater source into a separate
disposable directory and insert exactly this test-only statement after
the successful `self.replace_trust_field(index,next[index].as_bytes())?;`
inside the signed trust commit loop:

```rust
if index==0 { unsafe { libc::raise(libc::SIGSTOP); } }
```

Build that copy offline with ordinary DEV provenance and name it
`executor-partial`. The harness verifies that it is stopped with only the
first trust field changed before killing it or restarting Gateway and
resuming it. Never insert this statement into the repository source or
use that fixture in ordinary DEV or release builds.
Run from repository root:

```sh
python3 updater/tests/native_signed_sequence.py /tmp/batch3-signed-OWNER_FIXTURE
sh worker/tests/native_qualification_arch.sh worker-rust/target/debug/worker-rust gateway/target/debug/mcp-worker-v4-poc
```

The first harness keeps the same roots and enrollment through two
accepted updates per component. It exercises invalid-signature abort,
SIGKILL at Preparation, Applying, Verifying and partial trust commit,
and Gateway process restart before and after acceptance authorization.
It checks peer availability, refusal of changed/partial trust, replay
refusal, all retained archives and audit cardinality per UUID.
Sixteen cases passed on the final DEV Gateway: four Accepted, ten
RolledBack, two PreparationAborted; fourteen archives and two abort
witnesses were verified.
The second harness checks the full 16-tool catalog through real OAuth
PKCE/MCP/WSS; if rg is absent it verifies the pinned Arch package
16.0.0-1 with the existing trusted keyring and extracts only rg to a
private disposable service PATH. A bounded fallback among configured
HTTPS mirrors is permitted on download failure, never on signature failure. No system package install or production
restart is performed. The owner must remove the fixture directory
after the sequence and restore ordinary DEV builds without synthetic
provenance environment variables.

### Remaining release boundaries

The new fence/outcome handshake is qualified for signed DEV trials
only. The legacy unsigned owner-managed observation trial remains
single-use and is not a signed release authorization. Active signed
DEV Gateway process restart reconciliation now has native evidence
before and after authorization. This is not a general automatic resumption
of an interrupted executor, nor authorization to clear uncertain evidence.
A lost grant is not replayed; if no terminal proof is available, keep the
fence closed and use the existing owner recovery path. Production adoption,
cross-boot/power-loss recovery, external network and native Windows require
separate qualification.
The public signed distribution and production activation gates remain
unchanged.

## Linux fixture installation binding

`FixtureSystemd::validate_installation` is a filesystem-only diagnostic. It
requires the existing private owner-controlled fixture root and exact marker,
the same root device/inode, and the direct regular owner-owned `worker` file
with mode 0700 and no extra hard links. Existing systemd inspection retains
its unit, command, restart, process and cgroup checks. The fixture lifecycle
binding now includes root device/inode; old fixture recovery bindings fail
closed rather than being migrated automatically. Transaction entry checks
revalidate the fixture root and held lock inode before preparation or reading
recovery. No new service control or installed-service mapping is introduced.
These checks are not a complete defense against concurrent modification by
the same privileged owner.
