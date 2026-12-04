# Authenticated development channel

This opt-in channel is for new, trusted development machines. It is not a
signed release and never changes the public signed distribution gate or
existing Worker enrollment keys, OAuth, WSS, or signed trust records.
The normal distribution default remains disabled.

The owner authorized Git HTTPS fetch and direct build on Interdata for this
development channel. Verify the exact checked-out commit and tree and set
the build origin to interdata-git rather than claiming a PC build.
The existing signed-release policy and default local-PC verification remain
unchanged for signed releases.

For a reviewed Dev candidate use the Docker build arguments
MCP_WORKER_BUILD_DEV_BUNDLE=1, MCP_WORKER_ENABLE_DEV_DISTRIBUTION=1,
MCP_WORKER_BUILD_ORIGIN=interdata-git and exact MCP_WORKER_GIT_SHA,
MCP_WORKER_TREE_SHA and MCP_WORKER_BUILD_TIME. The runtime opt-in can be
disabled with MCP_WORKER_DEV_DISTRIBUTION=0. Verify the image using the
explicit interdata-git expected origin. Build labels are not independent
cryptographic attestations. Do not claim that a cross-build is native QA.

Admin and approved active personal accounts can download through separate
authenticated POST routes. Personal downloads additionally require the existing
personal-enrollment setting. Both require the HTTPS session, CSRF protection,
matching commit, allowlisted filename, and exact SHA256. Enrollment remains
owner-scoped and no user gains admin privileges. Public signed routes remain 503.
Use a private persistent folder on a fresh trusted machine, verify the
downloaded bytes before running, and enroll using a one-time token. Do not
replace an existing signed Worker with this path. SHA256 verifies integrity,
not independent authenticity against compromise of the server or administrator.

Remote auto-update, signed migration, native service lifecycle and fleet
upgrade are not part of this implementation. Use backup and rollback for
server cutover, and never substitute the development channel for signed
release authorization.


## Linux local lifecycle (2.4.0 Dev candidate)

Download the Linux binary through the existing authenticated Dev download,
verify its SHA256 against the dashboard before execution, and run its
`install --sha256 SHA256` command as the intended OS user. This is a local
copy/install operation, not a signed update. It creates
`~/.local/share/mcp_worker/current/mcp_worker`, CLI links in
`~/.local/bin` (`mcp_worker` and compatibility alias `worker_mcp`), and
private `~/.mcp_worker` state. Add `~/.local/bin` to PATH if necessary.
Use `mcp_worker login --server https://YOUR_MCP_HOST` with the hidden token prompt.

An explicitly selected root-owned Linux installation may append
`--systemd` (root with HOME=/root) to create `mcp_worker.service`; manual
user installation is the default. Prefer the manual non-root mode when
full OS privileges are not required. No enrollment or service start occurs
on install. With a previously retained identity, use `mcp_worker start`
instead of logging in again.

`mcp_worker connection test` waits for a fresh authenticated heartbeat
acknowledgement from the Server on the existing connection (up to 26 seconds).
It verifies the same local PID, enrolled Worker ID and running configuration.
A stopped Worker, changed configuration or missing acknowledgement fails;
this command never opens a duplicate connection or restarts the daemon.
For release acceptance also independently verify Server Online state,
runtime report and an actual MCP round trip.

`mcp_worker stop` stops either recorded Linux unit. `stop --disable`
also disables autostart; a subsequent start does not enable it again.
`mcp_worker uninstall` asks for confirmation. `--yes` provides explicit
noninteractive confirmation; `--keep-config` retains state for a later
local Dev install. The new local installer only removes its own verified
paths; unexpected files or modified units require operator review.
Dashboard record removal is separate; the remote uninstall guard remains.

The historical artifact names and signed version-output format remain
unchanged for compatibility. An existing legacy state directory is still
recognized by the runtime. New install refuses legacy identities,
existing binaries, custom state paths, and unrelated unit files. Do not
use this command to migrate signed installations or the prior fleet's
separate Dev service overrides. Existing-instance migration and native
systemd, macOS and Windows lifecycle acceptance are separate gates.


For a stopped, unsigned legacy **manual** Dev installation in the standard
home, run the verified new download with `migrate --check`. If it reports
READY_OFFLINE_UNSIGNED_MANUAL, use `migrate --sha256 SHA256 --yes`.
Migration renames the private state to the canonical home, preserves the
identity/configuration bytes, archives the old installer-managed runtime
and alias, and installs the new runtime. It does not start the Worker:
start and run connection test locally, then verify the same ID and an MCP
round trip on the Server. If installation fails, it attempts to restore
the original paths and reports any rollback failure. Retain the migration
archive until acceptance.

Signed records, systemd units/overrides, custom directories and active
legacy processes block automatic migration. For the already enrolled fleet
with preserved signed records and separate Dev overrides, a separate
reviewed native migration is still required; do not delete trust records
to make the check pass. Keep production 2.3.4 until the migration and
real-systemd release gate have passed.
