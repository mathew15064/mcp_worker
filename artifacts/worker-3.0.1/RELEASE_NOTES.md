# Rust Worker 3.0.1 / Independent Updater 0.1.1 — owner-managed experimental

Linux amd64. Both executables embed the same exact source commit. The existing 3.0.0 artifacts are unchanged. This is an unsigned, owner-managed Git distribution, not the canonical signed/public installer. Authenticate the exact immutable Git commit and manifest SHA-256 independently; do not learn approval pins from the download alone. Verify every SHA256SUMS entry before use. Public hosted distribution remains gated.

## Scope

- `worker_mcp run` supports the existing Go Worker home and enrollment over enrolled HTTPS, with an independently approved release and package. It publishes the Go PID/receipt contract and preserves the shared owner lock. No unified cgroup v2, separate account or DEV slice required in compatibility mode. Process groups do not contain descendants that escape the group. Existing isolated DEV path remains separate.
- The independent Updater's `compat-check HOME WORKER APPROVAL APPROVAL_SHA256 WORKER_SHA256` checks the candidate and enrollment without starting it. `compat-install` and `compat-update` take the same arguments and require the service stopped, shared owner lock, and existing root-managed systemd unit with KillMode=control-group. `compat-rollback-go HOME` removes only the Rust selection drop-in; original Go service/drop-ins/binary and signed metadata are retained. Start the existing service explicitly after selection. The owner must stage each immutable package and independent approval before selection. No self-update, remote activation, signing, or new service is introduced.
- Do not confuse the original CLI on PATH with the selected executable; inspect the running service and receipt. Legacy configured tmux session, non-root/user service installers, non-systemd installation, Rust-to-Rust rollback and other OS platforms are not qualified by this release.

Both builds and the focused source checks passed. Exact-artifact runtime qualification is reported separately. Company/live management Gateway cutover and Rust-to-Rust update have not been performed at packaging time. Do not treat the package as a completed production cutover.
