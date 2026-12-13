# Go Worker lifecycle

The standalone Go executable needs no Node.js, npm, Go, Python or Docker
runtime on the target machine. Outbound HTTPS/WSS uses the enrolled gateway
and a local Ed25519 identity. Builds cover Linux amd64/arm64/386/armv7,
macOS amd64/arm64 and Windows amd64/arm64.

## Personal installation

Use Workers -> Install Worker on the trusted HTTPS gateway. Generate a
short-lived one-use enrollment token; paste it at the hidden prompt, never
in a command or URL. Both commit and manifest SHA-256 pins must match the
reviewed Personal bundle. Do not use a Dev download or Hosted provisioning
workflow; those are retired. Existing enrolled Workers do not need to
re-enroll. Preserve config and identity; an older updater-incompatible
installation needs a separate reviewed migration.

Linux manual install runs under the current OS user. The explicit Linux
systemd option requires the supported root/home and service-manager
configuration; do not confuse it with unprivileged manual mode.
macOS uses a non-root per-user LaunchAgent and Windows uses a limited
current-user Scheduled Task. Those start at user login. Native lifecycle
acceptance is still incomplete. Cross-build is not native execution.

## Local operation

```sh
mcp_worker version
mcp_worker status
mcp_worker connection
mcp_worker logs
mcp_worker start
mcp_worker stop
mcp_worker restart
```

Use the installed CLI alias (mcp_worker or worker_mcp). For first enrollment
follow the dashboard login command and hidden token prompt. A local process
alone does not prove signed WSS authentication. Managed services have their
own verified service commands; native Personal maintenance uses the installed
script. Uninstall only verified installer-owned paths. Removing a server
record alone is not proof of local uninstall.

Personal update is owner-initiated: stop active work first. Copy the exact
dashboard command with a strictly greater version, reviewed commit and
manifest digest. Linux uses personal-update; macOS/Windows use installed
maintain.sh / maintain.ps1 and personal-stage. Download grants are checked
without consuming or replacing enrollment identity. Preserve trust markers;
a signed installation cannot use the Personal updater. Wrong pins, equal
versions and downgrades are refused. Failed replacement may restore the
previously running verified binary; this is not manual downgrade permission.

## Compatibility and security

Legacy JSON identity/config and PKCS#8/SPKI Ed25519 formats remain compatible.
Legacy local-install markers and migration code remain in use. Old tmux
protocol/config fields are kept for compatibility; current terminal workflows
use persistent PTYs with shell.attach, not a tmux dependency. Existing local
root/shell policy must not be silently broadened. Allowed roots constrain
path operations; shell access inherits OS privileges and is not a sandbox.
Use a dedicated trusted account. Revocation stops managed workloads and
requires deliberate reauthorization; do not bypass it by repeated login.

For independent historical signed releases and signed-update trust, see
[Signed release policy](../../docs/WORKER_SIGNED_RELEASE_POLICY.md). The public
gateway signed routes remain HTTP 503; Personal HTTPS/SHA-256 is distinct.

## Build and verify

Use the pinned reviewed Go toolchain and locked cached modules. In a fresh
isolated build tree, set explicit VERSION and full 40-character COMMIT:

```sh
VERSION=x.y.z COMMIT=FULL_40_CHARACTER_ID ./scripts/build-worker-go.sh
(cd legacy/go/bin && sha256sum -c SHA256SUMS)
```

Replace placeholders with reviewed values; a local candidate source fingerprint
is not a Git commit. The builder refuses any preexisting legacy/go/bin path.
Do not reuse a published version for different bytes. See
[Release engineering](../../docs/RELEASE_ENGINEERING.md).
