# Gateway 4.1.0 — Stable (owner-managed)

Version-only promotion of Gateway 4.1.0-rc.4. No business-logic or dependency changes. One locked offline optimized build and focused exact-artifact startup/HTTPS/OAuth PKCE/MCP identity and catalog smoke passed. Prior RC4 functional qualification retained; no new full regression or Worker WSS test.

Includes opt-in MCP audit retention (default unlimited; explicitly configure MCP_AUDIT_MAX_RECORDS=200 if desired), compact onboarding evidence preservation and unchanged terminal audit. No startup pruning or VACUUM. Exact RC4 React UI and Personal Worker 2.4.3 payloads retained; Worker 2.4.5 is a separate owner-managed artifact set. Rust Updater excluded.

Unsigned immutable Git distribution, separate from legacy canonical signed distribution (fail-closed). Owner-approved software-only Git publication; not approved for production deployment. Existing runtime security findings and off-host recovery gaps are outside the software-only release scope; no infrastructure security clearance is claimed. Full browser and native installer qualification remains incomplete.
