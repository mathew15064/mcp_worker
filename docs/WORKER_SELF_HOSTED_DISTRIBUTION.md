# Self-hosted Worker distribution — private implementation candidate

Goal: use https://mcp.locallhost.shop for installation, login and updates without
creating a GitHub Release for each Worker build. This is a transport change,
not a new root of trust. Existing v2.0.0 installations and production Server
remain unchanged. The public installer and distribution gate stays HTTP 503.

## Current implementation

- Reuses the signed updater from the earlier private candidate. The origin
  comes from the enrolled Worker config, must be HTTPS with no credentials,
  path, query or fragment, and redirects are forbidden. No arbitrary URL flag.
- For a stopped, unmanaged Unix installation with a verified local RSA public
  key and complete install records, the command is:
  `worker_mcp update --version X.Y.Z --commit FULL_SHA --manifest-sha256 FULL_SHA256`.
  The reviewed manifest digest, signature, exact source metadata and platform
  checksum are checked before executable replacement. The version must
  strictly increase. Windows and service-managed installations require an
  approved native installer. Update does not start the Worker automatically.
- The offline staging helper verifies a signed nine-entry bundle and prepares
  private Linux/macOS/Windows installer scripts with the reviewed hostname and
  public key pin. It needs no private signing key, does not execute any binary,
  and does not write to the live distribution directory.

After building the Server source, the owner can prepare private review data:

```sh
node scripts/prepare-hosted-worker.cjs \
  /absolute/signed-bundle /absolute/public.pem \
  /absolute/review.json /absolute/private-parent/new-review-directory
```

The existing parent must be owned by the invoking user, mode 0700 or more
restrictive. The destination must not exist. The review JSON supplies the
exact approved origin (https://mcp.locallhost.shop), version, full commit,
publicKeySha256, manifestSha256, signatureSha256, and, only for separately
approved rotation, previousPublicKeySha256. A JSON file is not evidence of
actual owner approval; use the review procedure in WORKER_SIGNED_RELEASE_POLICY.md.
The helper verifies all bytes before exposing a completed private review
directory, including installer SHA256 digests in REVIEW.json.

## Remaining work and activation gates

- Implement a reviewed deployment of an immutable signed package distinct
  from the unsigned Docker runtime-only Worker; the public gate remains
  unchanged. Update Dashboard download URLs only after approval.
- Existing v2.0.0 installations may lack release-public-key.pem. The migration
  must establish that file from the verified installer and matching recorded
  fingerprint, not from an arbitrary server response. A new signing key
  requires the explicit one-way root transition and a strictly newer version.
  Do not recreate enrollment state, reset UUIDs, or edit trust records manually.
- Finish native systemd/Windows/macOS lifecycle and updater migration tests,
  key custody and owner review. No signing key is stored in the Server or
  build environment. GitHub Release is not a technical prerequisite for
  hosting signed bytes, but the existing signed release policy still applies.
- Future UX may generate a single copyable exact update command after review;
  bare update without pins, unattended server-driven updates, same-version
  replacement, and automatic trust-root change are not enabled.

No production signing, publication, endpoint activation or Worker replacement
is authorized by these private implementation files.

## Admin Update Manager — observation and readiness phase

The authenticated connection broker now accepts bounded version/platform
reports from legacy heartbeat messages. New Workers also report full build
commit, uptime and read-only check protocol support. Runtime reports are
connection-local (not durable audit records); after disconnect or Server
restart the UI shows unknown until the next heartbeat. These reports are
self-reported metadata, not proof of binary authenticity.

Admin can request a fixed, argument-free worker.update_check job for an
online, enabled, admin-owned Worker advertising protocol support. The broker
revalidates the Worker identity and ownership. It never grants execution
capabilities based on runtime reports. CSRF applies. Legacy Workers receive
no unsupported control job; the UI reports that migration is required.
Personal-account UI does not offer Admin update controls.

The check reads local public trust records only, reports a bounded readiness
code and performs no download, binary replacement, restart, or key change.
The Update button remains disabled. No approved target package exists and
this phase does not implement a supervised live update transaction, durable
update history or batch rollout. Those require separate native verification
and a reviewed signed migration for the existing fleet.
