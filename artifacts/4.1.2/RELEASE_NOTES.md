# Gateway 4.1.2 — Stable (owner-managed)

Instruction-only patch of Gateway 4.1.1. MCP initialize instructions explain the existing @su convention for explicit, scoped administrative intent. It grants no privilege, changes no authentication or authorization, and is not a plugin, sudo implementation or standing approval. Credential safety and existing approvals remain mandatory. All 16 tools, input schemas, annotations, catalog hash, execution behavior and Lean Ultra guidance are unchanged. Client recognition depends on metadata refresh and client behavior. No interactive password mechanism is added.

One locked offline optimized build and focused exact unpacked artifact startup/HTTPS/OAuth PKCE/initialize/catalog/runtime smoke passed. No new full regression, Clippy, Worker WSS, installer or browser run. Exact 4.1.1 React UI and Personal Worker 2.4.3 payloads retained. Worker 2.4.5 remains separate. No database migration, Rust Updater or signing changes.

Unsigned immutable Git distribution, separate from legacy signed distribution (fail-closed). Existing runtime security and off-host recovery limitations remain separate. Publication does not attest production acceptance.
