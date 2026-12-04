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
