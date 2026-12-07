# Gateway 4.1.0-rc.3 — owner-managed RC candidate

**Not Stable. Runtime security gate FAIL. Not approved for production deployment.**

Frozen source: 75f3fad497e48a3e294a5a46cbb5be5e6c22dff4.

- Scoped @su administration convention; legacy run_as metadata corrected and unsupported account switching rejected before dispatch.
- Existing authorized credential workflows and 16-tool catalog retained; no privilege expansion or new secret transport.
- Gateway built once from frozen source. React UI and pinned Personal Worker 2.4.3 bundle unchanged; separate owner-managed Worker 2.4.5 release unchanged.

## Qualification and limits

669 Rust tests passed, one pre-existing ignored, strict Clippy passed. Exact Gateway artifact passed isolated HTTPS, OAuth PKCE, catalog discovery, real Worker 2.4.5 WSS, Code Mode, restart persistence and SQLite integrity checks. Synthetic RC2 to RC3 upgrade and rollback retained post-upgrade writes. Independent encrypted synthetic backup and restored Gateway startup/login passed.

Functional qualification used a local security-updated Bookworm derivative, manifest sha256:6f22b0163df30fc8c3c8a9174847024c1dce96a7ad6ca1c3d83c16990b913a5b, not included here. The unchanged installer pins the official Bookworm image; full exact RC3 functional qualification on that original image was not performed. Lifecycle testing used a disposable pin-only installer copy. The original installer refuses runtime mismatch. No production runtime migration is approved.

Raw runtime scans failed: original official Bookworm 22 HIGH / 1 CRITICAL; derived Bookworm 16 HIGH / 1 CRITICAL (seven CVEs). Ten derived-image findings remain affected, three under investigation, four proposed not affected but unapproved. No suppression or security acceptance. Image scans do not cover the mounted Gateway binary; notice archive and SBOM limitations remain. See RELEASE_METADATA.json for precise evidence and pins.

Off-host recovery and independent key custody are unverified; Stable remains HOLD. No new browser/native installer qualification in this batch. Public canonical signed installer/distribution remains fail-closed (HTTP 503); this unsigned Git artifact must not be used with the signed updater. RC2 remains the accepted production Gateway.

## Distribution

Owner-approved candidate publication only, using commit-pinned ordinary Git artifacts. Verify the independently reviewed outer and inner SHA-256 manifests before use. No deployment, runtime replacement, GitHub Release, tag or signing is implied. No production installation instructions are authorized by this candidate.
