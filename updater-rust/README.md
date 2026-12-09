# Rust Worker Updater — Batch 1 core

Standalone development crate; not an installed service or an update client yet.
The existing signed Worker policy remains authoritative. No production trust
root, network route, shell capability, Worker state or Gateway change is made.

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

Windows contains an owned-child fixture adapter only. It is not a Scheduled
Task integration, does not establish ACL/reparse protection, and has not been
compiled or run natively. Transaction::open remains Unsupported on Windows
until native installation ownership and replacement/recovery can be qualified.
No real Worker is eligible for this development transaction. The CLI remains
version-only. Full crash/power-loss and authenticated acceptance, Windows
native transaction, production installation mapping and benchmarks remain open.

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
