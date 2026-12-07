# MCP Worker 4.1.0-rc.2 — Public development candidate

Local builds, ordinary Git-tracked artifacts, official pinned Debian runtime.
No GitHub Release, custom image, Git LFS, CI build or server-side compilation.

- Gateway RC2 includes the temporary Disable/Enable lifecycle fix.
- The archive retains the existing React UI and Personal Worker 2.4.3 bundle.
- The separate owner-managed Worker 2.4.4 executables are not a canonical signed release.
  Signed distribution routes remain fail-closed; this does not change installer trust policy.
- Binary source correlation: bac44c00952f63881434d43af338458a3cd5904d.
  Installer source: e1ac13a2b039eeb15bc3010adc4111d3a91d8de0.
- Use the immutable artifact commit and independently reviewed SHA256SUMS digest.
  Verify the archive before extraction; set the extracted root to 0755 and retain
  executable and read-only mount permissions. Follow the pinned installer docs.
- Keep LICENSE and THIRD_PARTY_NOTICES.tar.gz with downloaded binaries.
  See metadata for notice coverage and qualification limitations.
- This is an RC, not Stable, not signed reproducible-build provenance, and not
  authorization to deploy or migrate an existing database.

Production RC1 remains unchanged.
