# MCP Worker 4.1 — current release checkpoint

## Current repository checkpoint — 2026-12-13

Restructure M1–M5: the source checkpoint is `8b9ab1badc207f3fb9a4109a7de9022d31beed95`.
Gateway 4.1.5, Worker 3.0.6 and Updater 0.1.4 were built offline; Web was
retained byte-for-byte. Manifest SHA-256: `5534ab36da532ca08257a3a855c141212b11a55f26e0e6a0b8c81530e3a9d150`.
Native bundle manifest: `cf2cb35dd94769bb9edbbeb9bb893d6fb6d8800b6dca136e254d93033a25f073`.
Gateway locked regression: 253 passed, zero failed, one ignored (Git fixture).
Worker selected library, dependencies, state, protocol and release suites
passed (one release-size fixture ignored); Updater 26 passed, one native
systemd fixture ignored. ELF 3/3, top manifest 19/19 and nested 6/6 passed.
Native compatibility/lifecycle, dependency review, clean-host installer,
remaining browser qualification and independent release approval are pending.
Quick Install retains the older pins; no production deployment.

## Previous repository cleanup checkpoint — 2026-12-13

The previous main and DEV contained the Rust-first cleanup and Web installer pin fix at
`109c7dfa91a8f2cdfa6184925bd0770dfccd7eb6`. The verified manifest SHA-256 is
`e252a4bcc51fcc5127ed9ba47049820b924915222e5e7730b5c265c911881a9f`.
114 historical artifact paths were removed from HEAD (not Git history); the
4.1.2 and 2.4.5 native test bundles remain. The Web cleanup and independent
installer pin contract were built and targeted-verified; Rust binaries and
Go compatibility remain unchanged. Browser and clean-host installer
qualification are deferred. The updated Web is not deployed.

## Current owner-managed baseline — 2026-12-13

Gateway 4.1.4 and the Rust Quick Install Web UI were accepted on the owner
deployment at immutable commit `91278d9672a765f95a565308cff09bc5067bcb45`.
The Linux fleet uses Worker 3.0.5 and Updater 0.1.3. Production verification
covered the 16-tool MCP catalog, authenticated execution, exact UI assets and
Rust installer bytes, retained Personal Go distribution, signed HTTP 503 gate,
SQLite integrity and enrollment preservation, and independently verified
encrypted backup. Windows and offline rollout, clean-host installer E2E,
and remaining browser legacy regression are deferred. Auto Update is not enabled.

The Direct Git build uses `dist/`; see the [current workflow](RELEASE_ENGINEERING.md).
Historical evidence below describes the exact older releases, not the current
production baseline. Preserve immutable Git pins and independent recovery
material.

Historical checkpoint, updated 2026-12-07 ICT. Owner-operated Personal Self-hosted only.

## RC2 baseline and Worker 2.4.5 disposition

RC2 is the accepted owner-managed production baseline. Prior qualification recorded
670 Rust tests passing and strict Clippy, Go regression/race and lifecycle fixtures,
and native Linux/Windows lifecycle acceptance within their recorded scope. Eight
reachable Workers were upgraded to 2.4.4; one known offline Worker remained pending.
These are historical results for the exact RC2 artifacts, not new verification.
The signed distribution remains fail-closed; owner-managed artifacts are separate.
Stable and off-host recovery remain outside this development pass.

Worker 2.4.5 is published as separate immutable owner-managed artifacts and
accepted on all eight reachable Workers (Linux and Windows amd64); one offline
target remains pending. The Gateway RC2 archive and Personal Worker 2.4.3
bundle are unchanged. See [immutable artifacts](RELEASE_ENGINEERING.md#current-immutable-artifacts)
for source/artifact commits and verification pins. These are scoped owner-managed
rollout results, not new canonical signed distribution or Stable qualification.

Worker 2.4.5 changes the task-scoped RAM emergency threshold
from 90% to 98%. At or above 98%, reject execution starts and stop active Worker-owned
workloads; idle host RAM is ignored. Below the threshold, the next task is eligible
without persistent hysteresis. The 500 ms sampling interval, operation policy,
alert codes/fields and lifecycle behavior are unchanged. The alert carries the
actual threshold; the Gateway's legacy missing-threshold fallback remains 90%.
This is not a guarantee against OOM: 2% headroom on a 960 MiB host is only about
19 MiB, and the OS can exhaust memory before the next sample. Backup and Gateway
maintenance guards are independent and must not be relaxed.

Follow the reusable workflow in AGENTS.md and RELEASE_ENGINEERING.md: context
and scope first, preserve unrelated edits, verify the affected contracts, retain
exact evidence, and report any unrun checks. Worker 2.4.5 source qualification:
Go 1.26.10 full and race suites each passed 59 tests and 28 subtests with two environment-dependent systemd skips.
The isolated WebSocket fixture verifies the 98% alert payload for both phases;
Gateway alert formatting and its legacy fallback are unchanged, not newly
exercised through a live Gateway. Module verification, vet and formatting passed.
Native Windows amd64 owner-managed 2.4.5 maintenance was accepted, but a new
native lifecycle fault-injection qualification was not run. The two systemd
environment skips remain recorded; prior RC2 native lifecycle proof is historical.
No new vulnerability scan, full SBOM, signed distribution or off-host recovery
was completed. Keep private operational evidence outside public Git. Future
publication and deployment require separate explicit owner scope; source
qualification alone is not approval.

## RC3 draft release notes — authorized administration

Status: source preparation only; not built, published, signed or deployed.
RC2 remains the accepted production Gateway. Stable remains on hold.

- Gateway 4.1.0-rc.3 documents the scoped @su administration convention;
  the prefix grants no additional authorization, OS privilege or standing approval.
- The 16-tool catalog is retained. Eight legacy run_as properties are marked
  deprecated; unsupported account switching is rejected before Worker dispatch,
  including workspace execution and the shared Code Mode dispatcher.
- Existing authenticated credential update and rotation interfaces are reused.
  Synthetic tests verify new credential authentication, old credential rejection,
  owner isolation, session/token behavior and one-time secret handoff.
  Cross-Worker secret sharing and external application administration are not
  newly implemented or qualified.
- Dev evidence before the version bump: 129 passing Rust regression tests and
  10 passing dynamic Code Mode scenarios using an isolated temporary harness.
  This is not qualification of the RC3 release binary. Re-run the applicable
  release gates against the frozen source and exact candidate artifacts.
- No database schema, Go Worker, UI, installer or signed-trust changes are
  included. Retain the Personal Worker 2.4.3 bundle and separately distributed
  owner-managed Worker 2.4.5; reuse unchanged artifacts only after hash checks.
- Preserve the immutable RC2 distribution and independent recovery material.
  New publication and deployment need separate approval; signed distribution
  remains fail-closed. Off-host recovery and exact artifact qualification
  remain open prerequisites. No production credential access or privilege
  expansion is part of this candidate.

## Historical RC1 release evidence index

Source: `dev/laravel-rust-v4`, immutable tag `v4.1.0-rc.1` at
`d1d1f12b64e4be6e57cb94a1becba8894072f86a`. All 327 original source
inventory entries matched at S02 qualification (before this docs update).
The 4.0 rollback source is `9b8aef7537c29b3db236c3c09e92cb06fe5bbb1d`.

| Evidence | Result / identity |
| --- | --- |
| RC1 source fingerprint | `729ef0b32350307c541fbb4e86c94373d0754e856953bb7a900b53196aec6a36` |
| Full catalog hash (16 tools) | `f4c92c43367155e76e6027aac834ae2d53ea70c0c469d6a65dd64e49deb7766d` |
| Arch qualified binary SHA-256 | `1ab70d3308d0d07c1ea9b5018d1b6768050058dd0bfc3ec24fccff6119530e37` |
| VPS binary SHA-256 | `848c6c8b9d4d7c4961d071b51a021ca9cb02e5a21fc00c13a1bc372920c16d4e` |
| VPS local Docker image ID | `sha256:dc873d6ff999e7887ea848ce288a1b6f3d0b4272698e7397cd4c07ce53e53449` |
| Go Worker 2.4.3 manifest SHA-256 | `174f096f7f370094ef702cdbb13ebb496dda461a92158f6e52936dfcab82b93e` |
| UI inventory SHA-256 | `60ef1cf7cc804b0572b6ef9da8a3d7474cc564290b442e9c1f2ecc87b5a35113` |
| S02 full regression | 668 passed, 0 failed, 0 ignored; 70 suites; exit 0 |
| S02 strict all-target Clippy | exit 0, warnings denied; cached check reused |
| Actual ChatGPT integration | 6/7; independent automatic selection unverified |
| Local recovery | encrypted snapshot verified; previous Rust/Node retained |
| Off-host recovery | BLOCKED: SSH authentication and independent key custody |

The VPS and Arch binaries differ in bytes; build-path differences were
observed and the owner accepted the VPS artifact for RC1. The hashes above
are not registry publication digests. Runtime Git SHA/build time are not
embedded; source and image identity are recorded independently.

Evidence paths below are relative to the Arch `rust-backend/` directory;
these local artifacts are not tracked release downloads. Preserve them
outside disposable caches before release or host migration.

| Evidence file | SHA-256 |
| --- | --- |
| `target/code-mode-b03/qualification/source-inventory.json` | `ef7856a0ba726ce85c1f84ec4fa869aaf106b35464bf69d1cfef36a99b977f97` |
| `target/code-mode-b03/qualification/qualification-record.json` | `b54a3ebc76fe1edd8450688be08574d142acecdc6feda0d55eeb1ecc6ce9b649` |
| `target/code-mode-b03/qualification/native-security-disposition.json` | `a4a99c48ee353cb121153e54dd295149d5f781c0b896d851a82e3af9d44dff80` |
| `target/stable-s02/tests.log` | `a056ffd9ce996f3d6868924d3fb5e38cf1ab340f9049bc16f138986442b5be1f` |
| `target/stable-s02/clippy.log` | `d6f14fa414f78cc9fa069b992a2381a482fd9b613d9c0482bf01a39931f158e1` |

S02 ran 2026-12-07 00:59:00–01:02:54 UTC in the pinned Rust 1.99.1
offline builder; `tests.exit` and `clippy.exit` are both zero. The earlier
668-test run predates the last queue change; the new full run closes that
gap. The original qualification and native disposition records retain
their historical HOLD wording; later owner acceptance and production
integration do not rewrite those records.

The scoped benchmark used 30 samples per mode, local HTTPS/Go WSS:
median 418.844 to 49.597 ms, response bytes 45198 to 1535. This is not
end-to-end ChatGPT latency or a VPS benchmark. The dated dependency scan
and accepted native risks are scoped, not a full security certification.

## Stable release gates

S01 disk cleanup is complete (89% to 84% VPS utilization at verification);
off-host recovery is blocked. S02 final qualification is complete for RC1.
S03 documentation and evidence are prepared; Stable version preparation
and exact candidate qualification remain on hold until recovery is verified.
No public signing/distribution, untrusted multi-tenant hosting, or automatic
tool-selection guarantee is in scope. Retain the native/platform,
redistribution-notice and external-provider limitations below.
See [release checklist](RELEASE_CHECKLIST.md) and [backup/restore](BACKUP_RESTORE.md).

---

## Historical 4.0 checkpoint (preserved verbatim)

The following text describes the previous 4.0 development checkpoint, not
the current production or release authorization.

# MCP Worker 4.0 — current development and cleanup checkpoint

Updated 2026-12-06 ICT. Isolated workspace only; deployment NOT AUTHORIZED.
Baseline HEAD 702d72bf369e47dfff446fc90a141e0ef2c763da on dev/laravel-rust-v4.
Uncommitted candidate, not immutable Git provenance. No commit/push/copyback.

## Scope and decisions

Rust is the only active backend. Personal self-hosted HTTPS/SHA256 distribution,
native Worker lifecycle and owner-initiated maintenance are the approved scope.
Preserve OAuth/PKCE, WebAuthn, CSRF, Turnstile, 15 MCP schemas, signed WSS,
SQLite compatibility, encrypted backup and independent Node rollback. Hosted
provisioning and unsigned Dev distribution are retired; public signed release
routes remain 503. Historical Hosted grants and execution are denied. No
Batch Execute, Smart Context, stronger CAS, retention automation or Code Mode.
Expected-hash file mutation remains advisory read/hash then write, not atomic CAS.
Follow AGENTS.md; no guard bypass or weakening tests.

## Historical accepted candidate (not current cleanup acceptance)

Functional development closed 658/658. Production acceptance B01-B04 closed
within the owner-approved Personal Self-hosted scope, including historical
663/663 Rust, strict Clippy, HTTPS/Go 26/26, smoke 7/7, runtime 8/8 and rollback
8/8. Exact previous image mcp-rust-prod-b04:final-candidate:
sha256:dc048c97963a96341714069bab360ef7e4ba89162210104200f00ca92ec76102.
Binary SHA256 3dc0e066d98c94786aff15985eb7f98177110ba2a21915cbef03eb465587749a.
Identity target/gates/prod-b04-final-candidate-identity.json SHA256
89acbf25b7db518fb681a59921d124bfb2f6903490b2fd36602e4f1147e2ca82.
GO applies only to that exact accepted local candidate, not the new cleanup
image or production. Historical tests, failures and owner decisions preserved.

## Deep Cleanup

| Batch | Disposition | Evidence / outcome |
| --- | --- | --- |
| 01 | CLOSED | Historical doc cleanup; 506 -> 492 active files |
| 02 | CLOSED | 150 Node legacy files removed; explicit init/start/down; encrypted maintenance; 665 Rust; rollback 8/8; 343 active files |
| 03 | CLOSED | POC removed; five canonical modules renamed; 666 Rust; 19 HTTPS/Go; smoke 7/7; rollback 8/8; 339 files |
| 04 | CLOSED | Hosted/Dev retired; Personal mandatory pins; 666 Rust; strict Clippy; 19 HTTPS/Go; Chromium/Worker update and rollback 8/8; 335 files |
| 05 | CLOSED | Eight dead helpers, 12 stale checksums, nine retired docs; Go tests 71 PASS / 2 systemd skips, 8 cross-builds, 19 HTTPS/Go, runtime update and rollback 8/8; 326 active files |
| 06 | PENDING | Final cleanup acceptance on exact candidate; no deployment |

## Preserved evidence and recovery

All paths below relative to rust-backend/ unless stated otherwise.
- target/cleanup-b05-source/manifest.json archives the exact 335-path B04
  active tree, including the full historical docs/DEVELOPMENT_PLAN.md and
  all retired documents. target/cleanup-b05-source/retired-docs.json records
  the nine moved docs with exact hashes. The original owner memos, route
  parity, prior Node dependency inventory and historical README text are
  evidence, not current instructions.
- target/gates/cleanup-b02-partial-checkpoint.json and
  target/gates/cleanup-b0{3,4}-checkpoint.json, cleanup-b0{2,3,4}-*.{log,exit}, and corresponding runtime and
  rollback fixture directories preserve prior results. B02 removal list:
  target/cleanup-b02-legacy/removed-manifest.json; exact source archive next
  to it. Independent maintenance at target/cleanup-b02-legacy/maintenance;
  independent Node runtime target/webauthn-review/node-runtime.
- Original accepted image/context and target/gates/prod-b04-final-*
  logs, exact identity and image inventory; target/prod-b04-final-data1
  resource/browser evidence; target/prod-b03-cutover3 synthetic SQLite
  backups and target/prod-b03-bench/ retained. Never use synthetic backup
  for production. Export reviewed recovery artifacts outside disposable
  build caches before release.
- Prior cleanup image B04:
  sha256:0714a6cea3a3185afcb44232f245b19a6d12601193e7e91c3ce46ae4ece9c455.
  All 21 packaged files verified; no public release.

## Remaining verification and owner decisions

Native Linux systemd boot/update/uninstall, macOS launchd, Windows Scheduled
Task/ACL/NTFS/PowerShell 5.1 and other native architectures; external
Telegram/Turnstile/WSS delivery, actual TLS issuance, crash/power-loss
recovery, older updater migration, quota 10, long-running capacity and full
matched authenticated React/MCP/Go benchmark/exact Alpine comparator remain
UNVERIFIED/NOT RUN as previously accepted. See BENCHMARK.md. Historical
OAuth scope repair remains DRY_RUN_ONLY with per-client owner evidence.
No production backup or environment examined.

Batch 06 must check exact source/artifact inventory and all required final
gates, resource targets within defined workloads, dependency/license and
advisory evidence with explicit scope, and recovery artifact retention.
Do not upgrade untested native/provider gates to PASS. Final cleanup GO
requires owner review; actual deployment needs separately approved preflight,
promotion/release provenance and cutover authorization. Stop Node before
backup/switch; Rust lease cannot coordinate Node. Rollback stop Rust and
start Node on CURRENT compatible database, never overwrite post-switch
writes with pre-cutover data. Preserve keys/credentials and verify actual
versions/pins; never reuse a published version for changed bytes.


## Batch 05 exact local verification candidate

CLOSED within approved isolated cleanup scope. No Rust implementation/test
or React implementation/lockfile changes. Eight unreferenced Go helpers
removed; legacy tmux handlers, compatibility markers, migration, native
platform and signed update paths remain. Go source module verify, vet,
71 PASS test/subtest lines, two environment-dependent systemd scope skips,
zero failed; eight cross-builds and nine manifest entries verified.
Go tidy audit would downgrade the reviewed x/crypto pin; retained it and
all selected module versions, classified x/sys direct and removed 12 stale
checksum lines. First dependency-list probe had an interpolation warning;
corrected per-platform go list ran successfully for all eight targets.
Rust cargo tree/metadata and React npm ci/npm ls offline passed; no new
vulnerability scan or native-systemd proof claimed. All eight active scripts
have documented consumers and are retained. Go builder now requires an
explicit strict version/full identity and refuses existing worker/bin.
Negative controls for short identity and existing output passed.

Nine historical documents archived with exact hashes; consolidated current
guides and development checkpoint. Full previous owner evidence remains in
target/cleanup-b05-source/docs/DEVELOPMENT_PLAN.md. Keep historical OAuth
recovery guide and audit script (DRY_RUN_ONLY), signed trust policy and
maintenance sources. React doc-only rebuild: 10/10 assets unchanged,
14 pre-existing warnings, zero errors. Prior full Rust 666/666 and strict
Clippy evidence unchanged; not rerun full Rust suite this batch.
Actual new Go HTTPS integration 3 tests / 19 PASS lines, optimized runtime
Chromium Admin/Account and actual Linux manual 2.4.1 -> 2.4.2 update,
pin/signed trust/equal/downgrade rejection, same identity/config, signed
WSS, drain and SQLite integrity; independent current-DB rollback 8/8.
Runtime harness copy changes only test version literals; prior harness
preserved. All nine recorded B05 gate exits zero.

Image mcp-rust-cleanup-b05:verification
sha256:00776085250ebf55ce69b70a99805404e82cb3f89b71682c47c91bca4f1c10d7
(139998175 bytes). 21/21 extracted files match; Rust and all 10 UI files
byte-identical to B04. Go bundle version 2.4.2, source fingerprint 5fabbfda331449ddab8be4f1dedbb74f40fa339b,
manifest SHA256 a3eb65bd375061edf05bff79696bf22d2719fd1e65ce23189cb46b3e57dbdef8.
Fingerprint is not a Git commit; 2.4.2 is an isolated unpublished test
candidate. Prior image IDs, binaries and historical archives preserved.
Gate logs target/gates/cleanup-b05-*.{log,exit}; dependency graph outputs
target/cleanup-b05-dependencies and target/cleanup-b05-go; runtime fixture
target/cleanup-b05-runtime; rollback target/cleanup-b05-rollback.
Current source inventory target/gates/cleanup-b05-checkpoint.json.
No production access, commit, push, copyback, publish, signing or deploy.
Final acceptance pending; no automatic next action.
