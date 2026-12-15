# mcp_worker

### Your AI. Your machines. Your rules.

**Connect your favorite MCP-compatible AI assistant to the computers and servers you own — without installing a separate AI coding agent on every machine.**

mcp_worker is a self-hosted **Model Context Protocol (MCP)** gateway. A small native Rust Worker connects each trusted machine to your gateway over an authenticated outbound WebSocket. From a compatible AI client, you can explore a repository, inspect a server, run checks, edit files and manage processes through authorized tools.

**Bring your preferred AI client. Keep your execution infrastructure under your control.**

[![MCP](https://img.shields.io/badge/Protocol-MCP-6366f1)](https://modelcontextprotocol.io/) [![Rust](https://img.shields.io/badge/Runtime-Rust-dea584)](gateway/) [![Self-hosted](https://img.shields.io/badge/Deployment-Self--hosted-0f766e)](#get-started) [![MIT](https://img.shields.io/badge/License-MIT-blue)](LICENSE)

> **AI-client compatibility:** mcp_worker is *model-agnostic*, not *universally plug-and-play*. It can connect to chat or agent applications that support a **remote MCP server** and a compatible **OAuth 2.0 authorization-code / PKCE** flow. ChatGPT is one example; other clients can work when they implement the necessary protocol and authentication features. Availability, connector setup, tool approval, and OAuth support differ by product and plan. A chat app without compatible MCP support cannot connect directly.


---

## Why mcp_worker?

You shouldn't have to set up a coding assistant on every VPS just to ask your AI to inspect a deployment.

Instead of managing a separate agent runtime and its credentials on each machine, run **one MCP gateway** and enroll a **native Worker** on each trusted host. Use your existing MCP-capable AI client to work with those machines through centrally managed permissions.

| | mcp_worker |
| --- | --- |
| **AI experience** | Use a compatible chat, IDE or agent client you already prefer |
| **Target-machine footprint** | Native Rust executable; no separate coding-agent runtime or container required on the Worker host |
| **Connectivity** | Outbound authenticated HTTPS/WSS; no inbound SSH dependency |
| **Access control** | Admin and user accounts, Worker ownership, scoped OAuth and revocable credentials |
| **Visibility** | React dashboard, Worker presence, MCP request audit and tool activity |
| **Hosting** | One Rust Gateway and one persistent SQLite database; no Redis or MySQL |
| **Operations** | Files, repositories, commands, checks and managed processes |

This is a **remote tool gateway**, not another AI model. The AI client handles conversation and reasoning; mcp_worker checks authorization and routes requests; the Worker performs operations under its actual OS account.

## How it works

```mermaid
flowchart LR
    AI["Your AI chat / agent<br/>Compatible MCP client"] -->|"HTTPS · OAuth 2.0 + PKCE"| HUB["Rust MCP Gateway<br/>Policies · routing · audit"]
    ADMIN["Administrator / User<br/>React dashboard"] -->|"Login + permissions"| HUB
    HUB <--> DB[("Persistent SQLite")]
    W1["Rust Worker<br/>Linux AMD64"] -->|"Outbound authenticated WSS"| HUB
    W2["Legacy Go Worker<br/>Supported older platforms"] -->|"Outbound authenticated WSS"| HUB
    W1 --> F1["Files · Git · commands · processes"]
    W2 --> F2["Files · Git · commands · processes"]
```

1. Deploy a reachable HTTPS Gateway and configure its web dashboard.
2. Install and enroll a Worker on each trusted machine you want to operate.
3. Create an OAuth client with the correct callback URI and permissions, then connect your AI client.
4. Select the intended Worker UUID and authorize tool use in your client as applicable.
5. The Gateway checks access, routes the request and records activity; the Worker returns the result.

## What can you ask your AI to do?

- **"Check my VPS."** Inspect an online Worker and run a targeted health command.
- **"Review this repository."** Inspect the Git state and changes without copying the whole working tree into the conversation.
- **"Find the configuration issue."** Read permitted files and search source code.
- **"Run the verification."** Trigger checks and inspect outputs.
- **"Restart the managed process."** Use process-management tools where configured and authorized.
- **"Compare my environments."** Discover multiple Workers and select the intended host explicitly.

These examples describe *available tool workflows*, not autonomous execution guarantees. Actual behavior depends on the AI client's capabilities, user approval, Worker access rights, and the permissions of the account running it.

## Features

**One gateway, many machines.** Work with your development computer, VPS and servers through one interface. Select a specific Worker by UUID rather than relying on a hostname or ambiguous machine name.

**Bring your own AI.** Remote MCP and OAuth form the integration boundary, not a particular model or vendor-specific coding-agent protocol. No Codex CLI or Claude Code runtime is required on the managed host.

**Native Rust runtime.** The Gateway, Worker and independent maintenance Updater are written in Rust. Linux AMD64 is the accepted native Worker target; legacy Go compatibility remains available for existing installations and supported older platforms.

**A real web control plane.** Manage users, OAuth clients, Workers, server settings and activity from a browser. Admin and account-owned Workers have separate access boundaries. Optional Cloudflare Turnstile protects login and registration after configuration and testing; passkeys are supported under the configured policy.

**Authorized remote operations.** Sixteen MCP tools cover discovery, repository inspection, file operations, command execution, checks and managed processes. Code Mode can combine supported operations without changing their underlying authorization.

**Simple infrastructure and explicit maintenance.** One Gateway, one SQLite database, independent Workers. Builds happen on DEV; immutable Git artifacts are verified before use. The Updater is owner-invoked, not an always-running auto-update agent.

## Get started

There are two separate installations: the **Gateway** (one central server) and a **Worker** (one per managed machine). An existing enrolled Worker does not need to be reinstalled just to connect a new AI client.

### 1. Gateway

Host the Gateway on a trusted Linux AMD64 server with Docker Engine, persistent private SQLite storage and a trusted HTTPS reverse proxy. The backend remains bound to loopback in the reviewed deployment; the proxy must support WebSocket upgrades and MCP streaming. Configure its actual trusted peer and public HTTPS origin.

The owner-managed Direct Git workflow uses an independently reviewed commit and manifest to mount the exact Gateway executable and Web assets. There is no compiler required on the production server. Existing data, encryption keys and rollback material must be preserved. The reusable Direct Deploy driver is still a DEV candidate, not an approved generic installer.

For a fresh archive-based installation, the reviewed historical Quick Setup procedure remains available separately. In the current tree its implementation is consolidated in `scripts/setup.sh`, with manual Compose at `scripts/compose.yml`. Direct Git `dist/` is not a Quick Setup archive; follow the appropriate guide rather than mixing the two workflows.

- [Quickstart](docs/QUICKSTART.md) — prerequisites and installation boundaries.
- [Release engineering](docs/RELEASE_ENGINEERING.md) — exact artifacts, verification and cutover.
- [Backup and restore](docs/BACKUP_RESTORE.md) — preserve existing data and recovery access.

Never run fresh initialization against an existing volume.

### 2. Worker

**Worker is not Server.** Install a Worker on the actual computer or server you want your AI to operate.

On a fresh trusted Linux AMD64 host with systemd, open **Admin → Workers → Install Worker** or **My Workers** and select Rust Quick Install when the enrollment policy allows it. Use the independently reviewed installer source and package pins in [release status](#release-status). The owner-managed installer is unsigned, requires explicit root authority and refuses existing Worker homes or services.

The repository Web command requires an independently approved installer SHA-256 before download or execution; the currently deployed Web does not yet enforce that prompt. Independently verify the command itself and obtain the installer and release manifest pins from an approved source, not solely from the page.

For legacy platforms, use the reviewed Personal Go installation workflow. Existing Workers should use approved maintenance procedures instead of the fresh installer.

See [Rust Worker](worker/README.md) or [Go compatibility](legacy/go/README.md) for installation, platform support and maintenance.

### 3. Enroll and verify the Worker

Generate a short-lived, one-time enrollment token from the authenticated Workers page for the intended owner. Follow the reviewed installation or enrollment flow on the target host and enter the token only at its hidden terminal prompt. Never paste a token into a URL, public command, chat or log.

Enrollment binds the Worker to a local cryptographic identity and its owner. Check the dashboard for authenticated presence, inspect the exact installed executable with its `version` command, and verify the actual service and journal. On Linux, the service may be `mcp_worker.service` or `worker_mcp.service` depending on the installation. For legacy Go, the installed CLI also supports `status` and `logs`.

A running process alone does not prove successful WSS authentication. Confirm the same Worker UUID through MCP. If already enrolled, skip enrollment; preserve the identity, configuration and keys during upgrades or troubleshooting.

### 4. Connect your preferred AI client

Use an AI chat/agent app with **remote MCP** and compatible **OAuth 2.0 + PKCE** support:

1. Create an OAuth client from **Admin → OAuth Clients**, or from the account owner's client workspace.
2. Use the **exact redirect/callback URI supplied by your AI client**; do not guess it or copy one from another platform.
3. Set the remote MCP endpoint to:

   ```text
   https://YOUR_MCP_HOST/mcp
   ```

4. Give the client its ID and one-time secret using the client's **private connector configuration**, never in the chat transcript.
5. Authorize as the intended owner. Start with `mcp_worker.read` and add `mcp_worker.terminal` only when remote command execution is actually needed.
6. Refresh the client's tools and try `runtime_info` followed by `terminal_list`. Select the appropriate Worker UUID for a harmless, read-only operation before permitting writes or shell commands.

**Examples of possible integrations:** ChatGPT or other MCP-capable assistants, desktop clients, IDEs, and agent front ends **when their specific version and account support remote MCP and this OAuth flow**. We do not claim every branded AI chat currently provides that support or has been integration-tested.

See the detailed [Remote MCP & OAuth guide](docs/REMOTE_MCP.md).

## Try a workflow

Once connected, ask your assistant to list your Workers, identify the intended machine and inspect a repository you own. Start with read-only operations: server identity, Worker presence, Git status and a scoped source search. Grant terminal access or approve writes only when the task needs them.

For example, a repository review can use `repo_snapshot`, `git_diff` and `code_search` before running a relevant check. The assistant can use the results to explain a failure rather than copying the entire project into the conversation.

## MCP tools (16)

| Category | Tools | What they do |
| --- | --- | --- |
| Discovery | `runtime_info`, `terminal_list` | Server identity, registered Workers and connection state |
| Execution | `workspace_exec`, `artifact_collect` | Authorized commands and collected artifacts |
| Files | `file_read`, `file_write`, `file_patch` | Read, replace and patch files |
| Repositories | `repo_snapshot`, `git_diff`, `code_search` | Inspect source, changes and code |
| Checks | `check_run` | Run configured checks/tests |
| Processes | `process_start`, `process_status`, `process_logs`, `process_stop` | Start, inspect and stop managed tasks |
| Code Mode | `code_mode` | Bounded synchronous JavaScript orchestration of existing tools (Linux Personal Self-hosted) |

Code Mode accepts an explicit Worker UUID, a JavaScript function body, and an optional timeout. Call tools synchronously as `tools.repo_snapshot({repo: "/workspace/project"})`, omitting the Worker/profile in subcalls, then return JSON. Each operation retains its existing authorization. For independent read-only operations, use `tools.parallel([{name:"file_read",arguments:{path:"/workspace/a.rs"}},{name:"file_read",arguments:{path:"/workspace/b.rs"}}])`: a batch of up to four calls executes in waves of at most two in flight per workflow and returns in input order; each counts toward the same 20-call budget. Other concurrent workloads may still produce backpressure; do not retry automatically. Use ordinary sequential calls for dependencies and mutations (including shell/check commands). Return only the needed fields to reduce transport size. No automatic retries or transactional rollback. Limits: 20 calls, 32 KiB script, 120 s wall time, 16 MiB engine heap, 128 KiB returned JSON. Code Mode subcalls share an in-memory per-OAuth-client rolling 60-second budget using the existing MCP rate setting. Token refresh does not reset that budget; process restart does. A global capacity cap fails closed. Legacy standalone tools and OAuth endpoint limits remain unchanged. Independent automatic client tool selection is not yet verified. See [security boundaries](docs/SECURITY_MODEL.md).

Tools accept `worker: "<UUID>"` for explicit Worker selection. Legacy `profile` arguments remain supported for compatible older workflows.

## Permissions and security model

Remote execution is powerful. mcp_worker provides **authorization and auditing**, **not an unconditional guarantee that an AI-generated command is safe**.

| Layer | Control |
| --- | --- |
| AI → MCP Server | OAuth authorization-code flow with PKCE; client permissions and revocable tokens |
| Users → resources | Admin/user ownership separation; account and Worker access checks |
| Worker → Server | Outbound WSS, signed Worker identity challenge, short-lived one-time enrollment |
| Tool invocation | OAuth scope checks and Worker ownership/selection restrictions |
| Visibility | Tool activity and MCP request audit; Admin monitoring |
| Host OS | Actual Unix/Windows account permissions, filesystem ACLs and any separate sandbox you configure |

**Recommended baseline:** use HTTPS; keep Admin credentials and encryption keys private; give each Worker a least-privileged OS account; grant terminal scope only where needed; avoid connecting compromised hosts; review audit logs and revoke lost credentials promptly.

Allowed workspace paths are **not** a complete sandbox for arbitrary shell commands. Workers running as root/Administrator inherit that authority. Do not expose Admin access to untrusted users.

Read the complete [Security Model](docs/SECURITY_MODEL.md) and [Security Reporting Policy](SECURITY.md).

## Configuration and operations

- **Admin dashboard:** Users, OAuth Clients, Workers, activity/audit and server settings.
- **Turnstile:** Optional Login/Registration protection in **Settings → Turnstile**. Configure Site Key and encrypted Secret Key, complete Test configuration, then enable. Monitoring retains aggregate results rather than CAPTCHA tokens.
- **Database:** Persistent SQLite; preserve the original application encryption key and credentials with backups. Never run two writers against the same volume.
- **Worker maintenance:** Use the independent owner-invoked Updater with reviewed approvals, exact version pins and rollback. Automatic release discovery and fleet updates are not enabled.
- **Legacy archive lifecycle:** Use the saved installation identity and state with `sh scripts/setup.sh --down` or `--start`; include `--source` for source-mode installations. These are not commands for an arbitrary Direct Git deployment.

## Repository layout

| Directory | Responsibility |
| --- | --- |
| [gateway/](gateway/) | Rust MCP Gateway, OAuth, enrollment, audit and SQLite |
| [worker/](worker/) | Native Rust Worker and protocol implementation |
| [updater/](updater/) | Independent owner-managed maintenance and rollback |
| [web/](web/) | React dashboard |
| [scripts/](scripts/) | Pinned build, verification, setup and deployment tooling |
| [dist/](dist/) | Git-tracked candidate binaries, UI and checksum manifests |
| [legacy/](legacy/) | Go compatibility, historical fixtures and packaging |
| [docs/](docs/) | Architecture, security, operations and release evidence |

Develop on DEV using the existing pinned builders and locked offline dependencies:

```sh
./scripts/build.sh auto --plan
./scripts/build.sh auto
./scripts/build.sh auto --verify
```

Smart Build rebuilds changed inputs only; native Worker/Updater changes require committed source and higher technical versions. Integrity checks are not release approval. See [Contributing](CONTRIBUTING.md) and [Release engineering](docs/RELEASE_ENGINEERING.md).

## Release status

The active repository is Rust-first. The latest built artifacts are **candidates**, not a new approved production release. The owner-managed deployment and Quick Install retain their independently reviewed older pins.

| Component | Repository candidate | Accepted owner baseline |
| --- | --- | --- |
| Gateway | 4.1.5 | 4.1.4 |
| Worker (Linux AMD64) | 3.0.6 | 3.0.5 |
| Updater (Linux AMD64) | 0.1.4 | 0.1.3 |
| React Web | Independent installer-pin command | Previous approved Web |

Gateway locked regression passed 253 tests (0 failed, 1 ignored); selected Worker/Updater suites, ELF and manifests passed. Native compatibility/lifecycle, dependency review, remaining browser regression, clean-host installation and independent release approval remain outstanding. Windows rollout and other native targets are not fully qualified. No automatic client tool selection guarantee is made.

<details>
<summary>Exact immutable commits and checksums</summary>

| Artifact | Immutable Git commit |
| --- | --- |
| [Repository candidate](https://github.com/mathew15064/mcp_worker/tree/9bd3d95c4e24a8b5c9af13df6f47c6e88164772b/dist) | `9bd3d95c4e24a8b5c9af13df6f47c6e88164772b` |
| [Candidate source checkpoint](https://github.com/mathew15064/mcp_worker/tree/8b9ab1badc207f3fb9a4109a7de9022d31beed95) | `8b9ab1badc207f3fb9a4109a7de9022d31beed95` |
| [Deployed Gateway/Web](https://github.com/mathew15064/mcp_worker/tree/91278d9672a765f95a565308cff09bc5067bcb45/dist) | `91278d9672a765f95a565308cff09bc5067bcb45` |
| [Quick Install Worker/Updater](https://github.com/mathew15064/mcp_worker/tree/aa0392e4d81e2901c1781c63f240da99cd17fcb2/dist/worker) | `aa0392e4d81e2901c1781c63f240da99cd17fcb2` |

| SHA-256 pin | Digest |
| --- | --- |
| Candidate top manifest | `5534ab36da532ca08257a3a855c141212b11a55f26e0e6a0b8c81530e3a9d150` |
| Candidate native manifest | `cf2cb35dd94769bb9edbbeb9bb893d6fb6d8800b6dca136e254d93033a25f073` |
| Deployed top manifest | `406a4e169fe281af5355f9f9430747050eb312379d33f90d91b5ceb9533b54ea` |
| Quick Install native manifest | `64563359d05ca64f6167e287810a608b479b86a117cfd92813867587cdf273ad` |
| [Deployed installer](https://github.com/mathew15064/mcp_worker/blob/91278d9672a765f95a565308cff09bc5067bcb45/rust-backend/installers/rust-linux.sh) | `6112ffcdf783866d6b5e640f9e15b7ceae08c88d9ac739d36f416e3b276996c5` |

</details>

Canonical signed distribution is separate and remains fail-closed (HTTP 503). Do not grant unsigned artifacts signed trust. Historical packages remain available at their immutable Git commits. The active tree retains legacy fixtures required by regression tests.

See [development evidence](docs/DEVELOPMENT_PLAN.md) and [release engineering](docs/RELEASE_ENGINEERING.md#current-immutable-artifacts) for the exact qualification scope.

## Documentation

| Guide | What you'll find |
| --- | --- |
| [Quickstart](docs/QUICKSTART.md) | Gateway setup, prerequisites and legacy archive workflow |
| [Remote MCP connection](docs/REMOTE_MCP.md) | HTTPS, OAuth and compatible AI clients |
| [Rust Worker](worker/README.md) · [Go compatibility](legacy/go/README.md) | Installation, enrollment and platform lifecycle |
| [Updater](updater/README.md) | Owner-managed maintenance and rollback |
| [Admin reference](docs/ADMIN_REFERENCE.md) | Users, OAuth, Workers and settings |
| [Security model](docs/SECURITY_MODEL.md) | Trust boundaries, scopes and OS permissions |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Diagnose common failures |
| [Backup & restore](docs/BACKUP_RESTORE.md) | Protect SQLite data and encryption keys |
| [Architecture](docs/ARCHITECTURE.md) | Runtime design and boundaries |
| [Release engineering](docs/RELEASE_ENGINEERING.md) | Build, verification and release policy |
| [Development checkpoint](docs/DEVELOPMENT_PLAN.md) | Current evidence and remaining gates |
| [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) | Contribute and follow changes |

Contributions welcome: integrations, portability tests, documentation, security reviews and developer experience.

**License:** [MIT](LICENSE) · [Third-party dependencies and notices](docs/THIRD_PARTY_DEPENDENCIES.md).

---

**mcp_worker — one gateway to your machines, whichever compatible AI you choose.**
