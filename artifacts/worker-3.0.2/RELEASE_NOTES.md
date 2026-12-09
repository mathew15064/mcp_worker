# Rust Worker 3.0.2 / Independent Updater 0.1.2 — owner-managed experimental static MUSL

Linux amd64, x86_64-unknown-linux-musl, static PIE. Both executables embed the same exact source commit. No PT_INTERP, DT_NEEDED or GLIBC version dependencies. This does not imply compatibility with every kernel or OS: the existing Linux openat2, shell, CA trust, DNS and root-managed systemd requirements still apply. No Cargo dependency changes; two libc ABI type conversions and version bumps only. Existing GNU release 3.0.1 remains intact.

This is an unsigned owner-managed immutable Git artifact, not the canonical signed/public installer. Verify the independently approved exact Git commit, manifest SHA-256 and every manifest entry before use. The public hosted release gate is unchanged.

The existing compat-check, compat-install, compat-update and compat-rollback-go interfaces remain unchanged. Install/update require the existing service stopped and owner lock held. Preserve existing Go metadata and binary. No live cutover or Rust-to-Rust update is claimed at packaging time. Exact-artifact runtime qualification is reported separately. Windows, ARM64, configured tmux, non-systemd and old kernels are not qualified.
