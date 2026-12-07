# Owner-managed Worker 2.4.5

Personal self-hosted development artifact, not a canonical signed Worker release.
Gateway 4.1.0-rc.2 and its signed distribution trust policy are unchanged.

The task-scoped RAM emergency threshold is now 98% (previously 90%).
The 500 ms sampling interval, idle behavior, lifecycle, wire alert fields,
authorization and recovery operations are unchanged. The operating system can
run out of memory before the next sample; this guard is not an OOM guarantee.

Built once from the exact source commit in RELEASE_METADATA.json with Go 1.26.10.
Use the immutable Git artifact commit and independently reviewed SHA256SUMS digest.
Verify the manifest and executable before installation. Keep the previous binary,
identity, configuration and local rollback procedure. Deployment requires explicit
owner scope. Do not use these unsigned files with the canonical signed updater.

LICENSE and THIRD_PARTY_NOTICES.tar.gz accompany the files. The Go module versions
and sums are byte-identical to the prior 2.4.4 binary inventories for both targets;
notices are reused for that same toolchain and dependency set. This is not a new
vulnerability scan, full SBOM or legal certification.
