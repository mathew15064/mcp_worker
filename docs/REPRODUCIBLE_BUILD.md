# Reproducible build

See [DEPLOY.md](DEPLOY.md#3-build) for the exact build command and pinned
toolchain (Rust 1.100.1, musl static, `WORKER_RELEASE_COMMIT` /
`WORKER_RELEASE_RUSTC_VERSION`).

The builder pins were:
- worker / updater: Rust 1.100.1, `x86_64-unknown-linux-musl`, static CRT
- gateway: Rust 1.99.1, `x86_64-unknown-linux-gnu`
