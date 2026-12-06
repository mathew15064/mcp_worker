# Passkey authentication

Actual isolated ES256/EdDSA/RS256, virtual Chromium Node-to-Rust credential migration, counter/replay and session revocation checks passed historically. Real-device acceptance remains separate.

## Architecture

The Rust gateway uses passki and the React frontend uses SimpleWebAuthn browser 13.3.0. SQLite holds public credential keys, owner bindings,
sign counters and expiring challenges. No Redis, private key, biometric
data, or new service is required.

The feature is disabled unless MCP_WORKER_PASSKEYS_ENABLED is exactly 1.
The configured MCP public base URL must be a trusted HTTPS origin with a
DNS hostname. The production passkey policy requires HTTPS.
The RP ID is that exact hostname. Origin and challenge are validated
during the ceremony. The challenge has a five-minute lifetime and is
atomically consumed for the matching session and operation. The WebAuthn
verification requires user verification, and enrollment requests a
discoverable credential.

Password login, Cloudflare Turnstile, the existing CSRF middleware,
role-specific redirects and OAuth consent remain in place. The login options
request validates the existing Turnstile policy. Both authentication
methods use a regenerated server session, not a separate token mechanism.

## Management and recovery

Admin and active personal accounts can manage only their own Passkeys via
the account menu, Passkeys & Security. Adding and deleting require the
current password; renaming requires an authenticated owner. The list exposes
metadata, not credential public keys or account bindings.

The infrastructure Admin uses environment-backed credentials. Its Passkeys are
bound to the configured Admin credentials using a keyed fingerprint.
The personal account binding includes the user's session version.
Admin credential rotation or personal password/status changes invalidate
the corresponding existing Passkeys; re-enabling a user does not restore
previously invalidated credentials. Revocation invalidates sessions created
using that credential. Password recovery remains available. Credential
records that are invalidated remain visible to the owner for removal.
This does not revoke unrelated password-authenticated sessions or existing
OAuth tokens. The established recovery policies for those remain separate.

The schema change is additive. Before deployment validate migration from
a copy of the current SQLite database, the complete backup/restore workflow,
and older-server rollback behavior. Use the existing deployment process,
retain backups, and explicitly verify password recovery before enabling
the feature. Do not use a production account or production credentials as
test fixtures.

## Release acceptance

- Positive cryptographic registration and discoverable login for both roles.
- Negative tests for malformed assertions, expired/replayed challenges,
  cross-session requests, wrong origin/RP, missing CSRF and Turnstile.
- Cross-account ownership, disabled/pending/rejected users, counter
  behavior and simultaneous requests.
- Password reset, Admin rotation, deletion and session invalidation.
- OAuth returnTo, mobile Chromium and WebKit, real device acceptance.
- Existing regression suite, dependency audit, exact image validation,
  backup and rollback.

No production activation is authorized solely by a successful TypeScript
build or an existing regression suite.

