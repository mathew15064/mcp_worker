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
The old trust records are not committed to the new release in Batch 2.
A successful local candidate remains Verifying until a separately implemented
authenticated Gateway acknowledgement can authorize acceptance. The generic
journal transition rejects Accepted while that path is unavailable; a rejected
transition preserves the journal and leaves rollback available.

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
acceptance. A persisted Accepted label is also rejected until a verified
authenticated acceptance path and durable trust commit exist. No trust file
is updated; rollback remains available. Gateway acknowledgement, durable
trust commit and maintenance release remain unimplemented.

`Transaction::classify_trust_state` is a diagnostic under the existing lock.
Previous requires the original record hashes, Target requires exact target
bytes for changed release fields (canonical value without a newline), and
Partial means a mixture of those two byte states. Shared release fields and
all four remaining trust/config/identity records must remain byte-identical;
other bytes are Unexpected. Unreadable records or an invalid journal/recovery
binding return an error. No classification authorizes acceptance or recovery
of partially changed trust: current rollback and acceptance checks still
require the original trust records. No trust-writing path is implemented.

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
