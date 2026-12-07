# Quick Setup — Rust 4.1 artifact runtime

RC1 remains deployed in the reviewed Personal Self-hosted environment. The
artifact-mounted runtime is a development candidate, not release or cutover approval.
Existing image-based installations require explicit migration; do not run --init
against existing data. Stable remains on hold.

## Fresh installation

Use Linux amd64, Docker Engine, OpenSSL, flock, GNU coreutils/findutils and a
host-maintained readable CA certificate bundle. Pull the reviewed official image
once, independently of application releases:

```sh
docker pull --platform linux/amd64 docker.io/library/debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
```

Obtain the reviewed release archive through an owner-authorized GitHub Release
(or local build), verify the archive digest against independently approved release
metadata before extraction, and extract only expected regular files into a new
owner-controlled version directory. See [Release engineering](RELEASE_ENGINEERING.md).
Do not overwrite an existing release or use writable/untrusted artifact directories.
The manifest lists exactly the binary, UI and Personal Worker files relative to
the release root. Set the independently reviewed manifest SHA-256, not a digest
calculated from an untrusted download alone.

```sh
MCP_WORKER_RELEASE_DIR=/absolute/path/releases/4.1.0-rc.2 \
MCP_WORKER_RELEASE_SHA256=<reviewed-manifest-sha256> \
MCP_WORKER_PUBLIC_URL=https://mcp.example.com \
MCP_WORKER_TRUSTED_PROXY_IP=<verified-immediate-peer-ip> \
sh quick-setup.sh --init
```

Configure and verify the external TLS proxy independently. The backend is bound
to loopback only. Explicit loopback development may use http://127.0.0.1:3333
without proxy settings or Personal distribution pins. The host CA path defaults
to /etc/ssl/certs/ca-certificates.crt; set MCP_WORKER_CA_FILE at initialization
if a different trusted bundle is required. Never substitute a trust bypass.
The release root and directories must be traversable by UID 1000 inside the
read-only mounts, mcp-worker executable (0555), manifest and UI readable (0644).
The installer initializes ownership only on a newly created empty named volume.

The private .env.setup holds installation identity, runtime and release pins,
CA path and credentials. Preserve it and the original volume. Automatic TLS
provisioning, if explicitly selected with MCP_WORKER_TLS_MODE=auto, retains its
checksum-pinned helper; actual certificate issuance requires separate verification.

Source mode uses the same installer with its own named volume and container.

## Lifecycle

```sh
sh quick-setup.sh --down
sh quick-setup.sh --start
```

For an approved compatible update, verify the new release and recovery first,
stop the existing Gateway, then select a new immutable artifact directory:

```sh
sh quick-setup.sh --down
MCP_WORKER_RELEASE_DIR=/absolute/path/releases/NEW_VERSION \
MCP_WORKER_RELEASE_SHA256=<reviewed-new-manifest-sha256> \
sh quick-setup.sh --update
```

Rollback uses the same procedure with --rollback and the previous verified
directory and manifest pin. Both commands refuse a running managed container,
preserve the existing volume and credentials, and recreate only the stopped
container. No automatic rollback or schema downgrade: verify compatibility first.
If readiness fails, stop the candidate and explicitly select the prior release;
do not initialize data again. A failed container creation can be recovered by
selecting the previous release with --rollback. Retain both artifact directories.

The Compose file expresses the same runtime contract for manually managed setups.
It requires a pre-initialized external named volume (MCP_WORKER_VOLUME) and
verified artifact directory, does not itself validate the release manifest, and
must not run alongside Quick Setup or another writer on the same volume.

Existing image-based or bind-mounted production installations are not automatically
adopted by this named-volume installer. Preserve their exact data mount, environment,
proxy and rollback container in a separately approved cutover.

Personal distribution requires authenticated HTTPS and both reviewed bundle pins.
Those pins remain unchanged across artifact updates; any bundle change needs
separate review. Public signed distribution remains fail-closed.
