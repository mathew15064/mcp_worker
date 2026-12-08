# Gateway 4.1.1 — Stable (owner-managed)

Instruction-only patch of Gateway 4.1.0. MCP initialize instructions and Code Mode description now recommend related multi-tool batching, compact evidence, reuse of verified context and avoidance of redundant discovery. Existing authorization, audit, limits, approvals, isolation and uncertain-outcome warnings remain intact. All 16 tool names, input schemas, annotations and execution behavior unchanged; full catalog hash changes due to description. Client adoption depends on metadata refresh and client behavior.

One locked offline optimized build and exact unpacked artifact startup/HTTPS/OAuth PKCE/initialize/catalog/runtime smoke passed. Prior focused DEV tests 3/3 passed; no new full regression, Clippy, Worker WSS, installer or browser test. Exact 4.1.0 React UI and Personal Worker 2.4.3 payloads retained. Worker 2.4.5 remains separate. No database migration, Rust Updater or signing changes.

Unsigned immutable Git distribution, separate from legacy signed distribution (fail-closed). Existing runtime security and off-host recovery limitations remain separate. Publication does not attest production acceptance.
