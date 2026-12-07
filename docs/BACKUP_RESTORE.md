# Backup, migration and recovery — SQLite

Preserve the original .env.setup, application encryption key and Worker identities.
Never delete a volume or replace an existing database with an empty database.
Stop all writers for offline migration; a Rust gateway lease does not coordinate
a legacy Node writer.

## Independent maintenance tools

The local cleanup checkpoint preserves the independently built maintenance
artifact at rust-backend/target/cleanup-b02-legacy/maintenance. It contains
backup-db.js, migrate-db-filename.cjs, migrate-public-origin.cjs and the reviewed
SQLite native runtime dependencies. Sources remain in scripts/; the retired
Node lockfile and source snapshot are preserved in the adjacent source archive.
Retain the artifact and its checksum manifest outside disposable build caches
before release or host migration. No Node server is needed for maintenance.

Run the artifact with the pinned local Node 22.22.3 image
node@sha256:2d178f2785b96dfbf62a416ca2e40f50e30150b4ff3320d706f0d96e90600eb3,
network disabled, UID/GID 1000 and read-only root filesystem. Mount the
maintenance directory read-only at /tool, the selected database at /data,
and a distinct private export mount at /export. Set DATABASE_PATH to
/data/mcp_worker.sqlite and BACKUP_EXPORT_DIR to /export. Invoke
node /tool/backup-db.js. For encrypted backup additionally mount an independent
private 32-byte key at /keys/key, set BACKUP_ENCRYPTION_KEY_FILE=/keys/key,
and mount a private UID-1000 tmpfs at /staging with BACKUP_STAGING_DIR=/staging.
The helper uses SQLite online backup, validates schema and integrity, encrypts
with AES-256-GCM and authenticates the manifest. Never copy a live SQLite main
file without WAL. Verify the manifest MAC, ciphertext and plaintext hashes,
GCM tag, integrity and foreign keys in a private restore drill. Keep the key
separate; local exports are not offsite backups.

## Explicit offline maintenance

Stop and verify every writer is stopped. Take and validate an independent backup.
Use the same isolated maintenance container and canonical private data mount.
For an older filename, invoke node /tool/migrate-db-filename.cjs --offline
with MCP_WORKER_DATA_DIR=/data. The original database remains intact.
For an origin change, use the backup/export settings above and invoke
flock -n /data/gateway.lock node /tool/migrate-public-origin.cjs --offline
OLD_ORIGIN NEW_HTTPS_ORIGIN. Review the lock file and private volume before use.
The command validates the expected persisted origin, performs a verified
backup and updates only that setting transactionally. It does not update host
configuration, proxy certificates, credentials or containers. Keep a private
copy of the old ENV, set the matching new origin and reviewed proxy settings,
then recreate only the verified stopped container using the preserved volume,
image pin and reviewed ENV. A restart of the old container does not reload
ENV. Verify startup under separately approved deployment procedures. Expect
OAuth reauthorization; assess Worker endpoint reconfiguration separately.
If recovery is needed, stop every writer and use the verified backup or an
explicit reverse migration with an approved origin. No automatic cutover.

## Rollback

For the artifact-mounted installer, retain the previous verified version directory,
manifest pin and pinned official runtime. After independently verifying the
current database is compatible with the previous binary, stop the managed
container and select the prior artifacts with --rollback as described in
[Quick Setup](QUICKSTART.md). Keep the current database and setup credentials.
Do not restore a stale snapshot merely to roll back executable files. The existing
image-based production deployment requires its own explicitly approved cutover;
never convert its bind mount into a fresh named volume.


Keep the independently verified Node rollback runtime and previous accepted
Rust image. Stop Rust before starting Node against the CURRENT compatible
database to preserve post-cutover writes. Keep the verified backups.
Check integrity, OAuth, Passkey, encrypted settings and Worker identity.
The isolated current-database rollback drill passed. For the reviewed 4.1 RC1
production cutover, the local online encrypted backup passed HMAC, AES-GCM,
both SHA-256 checks, SQLite integrity and foreign-key verification. Previous
Rust and Node rollback runtimes were retained. This does not authorize
another cutover or a post-acceptance rollback. Use the current compatible
database; do not overwrite newer writes with the pre-cutover snapshot.

Off-host recovery remains blocked: a dedicated SSH host pin is verified,
but existing SSH authentication was denied and independent recovery key
custody is unverified. No off-host backup transfer or restore has occurred.
Retain all existing backups and keys privately. Stable requires a verified
off-host encrypted snapshot and independent recovery material, followed
by an isolated restore check.
