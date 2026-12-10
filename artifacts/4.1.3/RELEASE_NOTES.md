# Gateway 4.1.3 — Personal Self-hosted patch candidate (owner-managed)

Clarifies MCP server instructions and tool descriptions to reflect the actual authenticated Worker scope, existing OS account and side effects. Corrects the check_run destructive annotation; client confirmation behavior may change. Retains all 16 tool names and input schemas, authorization, authentication, audit, resource limits and existing approvals.

Preserves public error codes and audit codes while reporting recognized Worker diagnostic causes using locally authored static text; arbitrary Worker messages and unknown codes are not exposed. Uncertain file mutations remain uncertain and are not automatically retried. No change to database schema, dependencies, UI, Worker binaries, updater or signed trust.

Qualification: 83 locked Rust regression tests, strict all-target Clippy, a single locked offline optimized build, and three actual HTTPS integration tests using the exact optimized binary and unchanged Go Worker. Pinned Debian runtime as UID 1000 passed readiness and graceful shutdown. Synthetic SQLite rollback to Gateway 4.1.2 preserved integrity, foreign keys, schema and user count. All 21 candidate payload hashes verified; 20 reused files are byte-identical to 4.1.2.

Publication is unsigned owner-managed immutable Git distribution, not a signed release, Stable declaration or production acceptance. Full repository test suite, browser automation, native installer, new vulnerability scan and independent off-host recovery were not requalified. Production deployment requires separate owner approval; OpenAI false-positive rates have not been measured.

Rollback: retain verified 4.1.2 artifact and runtime; stop the candidate before starting the previous Gateway on the verified compatible current database. Never restore an older database merely to roll back the executable.
