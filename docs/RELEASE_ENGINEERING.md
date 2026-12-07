# SQLite-only release engineering (Personal Self-hosted)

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
Retain prior image evidence; the root Dockerfile is legacy packaging, not a
requirement for this workflow. The existing offline Trivy/CycloneDX image scan
does not scan mounted application artifacts; do not claim a new scan was run.

## Current immutable artifacts

The accepted Personal Self-hosted candidate is Gateway 4.1.0-rc.2 with the
unchanged Personal Worker 2.4.3 bundle; Worker 2.4.5 is a separate owner-managed
Linux/Windows amd64 artifact set. The older RC2 release directory also contains
owner-managed Worker 2.4.4 binaries for historical recovery.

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

A passing local build is a **source candidate**, not a deployment or publication approval. RC1 has historical actual HTTPS/ChatGPT OAuth evidence and RC2 is the current reviewed owner deployment; off-host recovery, full redistribution notices, signing and native installer acceptance remain separate gates. Stable requires an exact candidate qualification after any version/source change. See [current release evidence](DEVELOPMENT_PLAN.md). Until independent release-signing approval, `/worker/install*` and `/worker/dist/*` remain HTTP 503. A new immutable tag/digest requires explicit release authorization; do not rewrite `v2.0.0-rc.2`.
