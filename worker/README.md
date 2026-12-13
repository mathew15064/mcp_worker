# Rust Worker — 3.0.6 candidate

The candidate is not approved for deployment. Quick Install and the accepted
Linux fleet retain Worker 3.0.5; native compatibility and lifecycle
qualification for 3.0.6 remain outstanding.

Native agent for authorized MCP operations. Connects to the Rust Gateway over
authenticated outbound WSS using its existing enrollment identity. The Worker
executes under its operating-system account; it is not a shell sandbox.

## Install and operate

Linux AMD64 with systemd is the accepted owner-managed target. For a fresh
machine use the Rust Quick Install guide in the authenticated Workers page,
following [independent installer and package pins](../README.md#2-worker).
Do not run the fresh installer over an existing Worker. Windows AMD64 rollout
and other native targets require separate qualification. The
[Go compatibility guide](../legacy/go/README.md) remains available.

Use the exact approved executable's `version` command to inspect its embedded
release identity. On Linux, inspect the actual installed systemd unit
(`mcp_worker.service` or `worker_mcp.service`) and its journal; confirm
authenticated presence and a harmless MCP operation for the same Worker UUID.
A running process alone does not prove successful WSS authentication.

## Maintenance

[Updater](../updater/README.md) is independent of the Worker. The accepted
maintenance bundle uses 0.1.3; 0.1.4 is a candidate.
Use the reviewed local maintenance procedure and immutable release pins in
[release engineering](../docs/RELEASE_ENGINEERING.md). Preserve the existing
UUID, configuration, key, approval and previous binary. Stop active workloads
before changing the selected executable. No automatic update is enabled.

## Development

Follow [AGENTS.md](../AGENTS.md), [protocol contracts](CONTRACTS.md) and
[locked build and verification](../docs/REPRODUCIBLE_BUILD.md).
Use isolated fixtures; never run installer tests against a real enrolled
Worker or production database. The retained legacy artifacts support native
regression tests. See [dependency inventory](DEPENDENCIES.md).
