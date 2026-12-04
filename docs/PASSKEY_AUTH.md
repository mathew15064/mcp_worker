# Passkey authentication — development candidate

Status: implementation candidate; operator-supervised real-device acceptance requested on 2026-12-04. Not a fully verified authentication release.
Dedicated WebAuthn registration/authentication, replay, account-recovery,
origin validation and browser authenticator acceptance tests remain outstanding.
General rollout remains subject to those tests and migration/rollback validation. The owner explicitly requested a real-environment acceptance release; an opt-in image may be prepared for that supervised pilot.

## Architecture

The implementation adapts the Class Management Laravel/Vue design to the
existing Express/React control plane. It uses SimpleWebAuthn server 13.3.3
and browser 13.3.0. SQLite holds public credential keys, owner bindings,
sign counters and expiring challenges. No Redis, private key, biometric
data, or new service is required.

The feature is disabled unless MCP_WORKER_PASSKEYS_ENABLED is exactly 1.
The configured MCP public base URL must be a trusted HTTPS origin with a
DNS hostname. Non-production HTTP localhost is supported for development.
The RP ID is that exact hostname. Origin and challenge are validated
during the ceremony. The challenge has a five-minute lifetime and is
atomically consumed for the matching session and operation. The WebAuthn
verification requires user verification, and enrollment requests a
discoverable credential.

Password login, Cloudflare Turnstile, the existing CSRF middleware,
role-specific redirects and OAuth consent remain in place. The login options
request validates the existing Turnstile policy. Both authentication
methods use a regenerated Express session, not a separate token mechanism.

## Management and recovery

Admin and active personal accounts can manage only their own Passkeys via
the account menu, Passkeys & Security. Adding and deleting require the
current password; renaming requires an authenticated owner. The list exposes
metadata, not credential public keys or account bindings.

The environment-backed Admin is not a database user. Its Passkeys are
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

## Recorded development evidence

- TypeScript and production web build: PASS.
- Existing regression suite: 53 Node tests and 22 Chromium tests passed
  with Passkeys disabled.
- Dedicated tests: tests/passkey-challenge.test.ts and
  tests/passkey-policy.test.ts passed. These cover the challenge lifecycle,
  trusted-origin configuration, public login options, required user
  verification, CSRF, anonymous management denial, password-authenticated
  management and registration options for both Admin and User, wrong
  confirmation passwords, and the feature-off gate.
- Disposable SQLite additive schema, idempotence, snapshot integrity and
  old schema compatibility: PASS. Production migration and full deployment
  recovery have not been exercised.
- Backend and frontend production npm audits: zero reported vulnerabilities
  in the checked dependency sets.
- A physical authenticator is not a prerequisite for release, provided
  equivalent functional WebAuthn verification is established. Positive
  credential registration/assertion verification remains unverified.
  Earlier attempts to author the Chromium virtual authenticator test were
  blocked by the execution tool. No successful ceremony is claimed.

Ordinary builds retain MCP_WORKER_PASSKEYS_ENABLED disabled. For the owner-requested
real-device acceptance pilot, Docker build arg MCP_WORKER_ENABLE_PASSKEYS=1
sets the image default explicitly, without changing the production environment
file or authentication controls. The pilot must pass exact-image checks,
backup and rollback preflight before any cutover. Record its scope and
outstanding positive ceremony tests; do not claim acceptance until the
operator verifies registration, login, and password fallback. The build
argument is not a substitute for WebAuthn verification or owner approval.
