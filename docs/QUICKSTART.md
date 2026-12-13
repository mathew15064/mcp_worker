# Quickstart — Rust-first deployment

## Current Direct Git workflow

Start with the [root README](../README.md) for the exact reviewed Git and
manifest pins, and [release engineering](RELEASE_ENGINEERING.md) for build
and deployment boundaries. The repository includes the Rust Gateway, React
UI and native Worker/Updater bundle in `dist/`. The Personal Go bundle is
separate. The reusable Direct Deploy driver remains a DEV candidate; do not
assume it is an approved fresh-install or production-cutover procedure.

For a fresh Linux AMD64 Worker, see [Rust Worker](../worker/README.md).
For OAuth clients see [Remote MCP](REMOTE_MCP.md).

## Historical Quick Setup archive workflow

In the restructured checkout, use one entrypoint, `sh scripts/setup.sh`,
with the same archive contract and saved state. Quick mode defaults to
`--init` and uses the caller's state directory. Source mode is
`sh scripts/setup.sh --source`, defaults to `--start`, and preserves
the previous repository-root state directory and named project identity.
For lifecycle actions pass the same explicit `--source` flag when applicable.
The old root commands remain available at their original immutable commits;
the RC2 example below intentionally uses the reviewed historical installer.

This guide retains the qualified historical Gateway RC2 archive-based fresh
installation procedure. The current owner deployment uses Gateway 4.1.4 and
Direct Git; see [release engineering](RELEASE_ENGINEERING.md) for current
build and cutover boundaries. Direct Git `dist/` is not a Quick Setup archive
with a Personal Go bundle. Do not initialize existing data or adopt a new
cutover without explicit migration and recovery approval.

## Fresh installation

Use Linux amd64, Docker Engine, OpenSSL, flock, GNU coreutils/findutils and a
host-maintained readable CA certificate bundle. Pull the reviewed official image
once, independently of application releases:

```sh
docker pull --platform linux/amd64 docker.io/library/debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
```

Use the [historical immutable Gateway RC2 download instructions](RELEASE_ENGINEERING.md#current-immutable-artifacts).
The approved RC2 archive is available as Git-tracked files, not a GitHub Release.
Verify the outer manifest and archive before extraction, extract only the
reviewed payload into a new owner-controlled version directory, and verify its
inner manifest. Do not overwrite an existing release or use writable/untrusted
artifact directories. Use the reviewed installer at source commit
`e1ac13a2b039eeb15bc3010adc4111d3a91d8de0` from a separate checkout.
`MCP_WORKER_RELEASE_SHA256` is the **inner** manifest digest, not the outer
distribution manifest or archive digest.

```sh
MCP_WORKER_RELEASE_DIR=/absolute/path/releases/4.1.0-rc.2 \
MCP_WORKER_RELEASE_SHA256=8cc7ec34f4e945cf9e4adb49b8b4ed4efad0012901e040e58ffa4eb7de2b474c \
MCP_WORKER_PUBLIC_URL=https://mcp.example.com \
MCP_WORKER_TRUSTED_PROXY_IP="REPLACE_WITH_VERIFIED_IMMEDIATE_PEER_IP" \
sh quick-setup.sh --init
```

Replace the example public URL, release path and proxy IP with reviewed values
before running initialization. Configure and verify the external TLS proxy independently. The backend is bound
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
In the restructured checkout, `sh scripts/setup.sh --source --init`
replaces the old `./setup.sh --init` command. Existing installations must
retain the original .env.setup and exact container/volume identity.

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
MCP_WORKER_RELEASE_SHA256="REPLACE_WITH_REVIEWED_NEW_INNER_MANIFEST_SHA256" \
sh quick-setup.sh --update
```

Rollback uses the same procedure with --rollback and the previous verified
directory and manifest pin. Both commands refuse a running managed container,
preserve the existing volume and credentials, and recreate only the stopped
container. No automatic rollback or schema downgrade: verify compatibility first.
If readiness fails, stop the candidate and explicitly select the prior release;
do not initialize data again. A failed container creation can be recovered by
selecting the previous release with --rollback. Retain both artifact directories.

The manual Compose file is now `scripts/compose.yml`. From the repository
root, select it explicitly with
`docker compose --project-directory "$PWD" -f scripts/compose.yml`
and the existing reviewed environment/project settings. It expresses the
same runtime contract for manually managed setups.
It requires a pre-initialized external named volume (MCP_WORKER_VOLUME) and
verified artifact directory, does not itself validate the release manifest, and
must not run alongside Quick Setup or another writer on the same volume.

Existing image-based or bind-mounted production installations are not automatically
adopted by this named-volume installer. Preserve their exact data mount, environment,
proxy and rollback container in a separately approved cutover.

Personal distribution requires authenticated HTTPS and both reviewed bundle pins.
RC2 retains the Personal Worker 2.4.3 bundle. Those pins remain unchanged;
any bundle change needs separate review. The separate owner-managed Worker 2.4.5
Linux/Windows amd64 downloads are not a Personal bundle or canonical signed
release. See [immutable artifacts](RELEASE_ENGINEERING.md#current-immutable-artifacts)
for verification and the owner-managed maintenance boundary.
Public signed distribution remains fail-closed (HTTP 503).
