# Worker signed release policy

Not part of the current workflow. The signed distribution routes
(`/worker/install*`, `/worker/dist/*`) return HTTP 503 by design and this
branch does not use them.

What is actually used: the owner-managed local build + `mcp-peer` deploy, see
[DEPLOY.md](DEPLOY.md).

The detailed key-custody, rotation and manifest-signing rules that used to be
here were collapsed on 2026-12-21. The code gate remains at
`gateway/src/worker_distribution_gate.rs` and was not changed.
