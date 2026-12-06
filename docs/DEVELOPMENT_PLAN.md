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
