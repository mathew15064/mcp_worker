# MCP Worker — Unified UI

The browser application is a **single React + shadcn/ui frontend** for Admin,
User and login/registration/OAuth consent. It retains the original MCP Worker
dashboard palette (dark-first), sidebar layout and same-origin deployment.

## Architecture

- `src/components/ui/` — official shadcn-generated, project-owned Radix components.
- `src/components/app-shell.tsx` — shared desktop/mobile sidebar, header, theme,
  account navigation and role-specific menu items.
- `src/pages/` — Admin and User screens, Workers, Clients, Activity, Settings,
  login/registration and OAuth consent.
- `src/app-context.tsx` and `src/lib/api.ts` — read-only view state and POST
  actions with server-issued CSRF tokens.
- Rust browser controllers and UI state service provide the same-origin JSON API.

Business logic, SQLite, OAuth/PKCE, WSS and all 16 MCP tools run in the Rust
gateway. React has no direct database access.

## Development and verification

From the repository root, run npm --prefix web ci, npm --prefix web run build,
and npm --prefix web run lint. Output is web/dist/. For the approved Direct Git workflow use the root
`./scripts/build.sh auto`; it copies reviewed UI assets into `dist/ui/`.
The runtime mounts them at /app/public/ui. Use npm --prefix web run dev for hot reload with
MCP_WORKER_UI_BACKEND set to the isolated gateway address.
Use the Rust integration and Chromium fixtures for browser contract checks.
No second server or root Node backend package is required.

## Worker UI

The Workers screen has Workers and Install Worker tabs. Generate enrollment
tokens through authenticated Admin or account controls. The secret is shown
once in a masked dialog and must never be embedded in copied commands.
Personal enrollment follows the account owner and Admin policy. Existing
connections are not disabled merely by stopping enrollment issuance.

Rust Quick Install supports fresh Linux AMD64 systemd machines when allowed
by enrollment policy. The latest command requests an independently approved
installer SHA-256 before download and checks the script before execution.
It is unsigned and does not enable automatic updates. The older deployed UI
requires independent manual verification before root execution.

Legacy Personal installer commands use HTTPS with mandatory version/commit/manifest
pins. Linux manual and systemd workflows and macOS/Windows maintenance
commands remain available under their reviewed conditions. Signed public
distribution stays gated; Hosted provisioning and unsigned Dev downloads
are retired. See [Worker lifecycle](../legacy/go/README.md).

The Workers, OAuth Clients (Admin/User), and Admin Users tables use a shared **Actions** dropdown
for multi-action rows. Each action must supply a semantic icon from the existing
`lucide-react` set via the required `RowAction.icon` property; render icons at
`size-4`, `aria-hidden`, with consistent spacing and a readable text label.
Choose the icon by action semantics (e.g. History for Activity, RefreshCw for
Rotate, Ban/CircleCheck for Disable/Enable, ShieldX for Revoke, Trash2 for
Delete). Never use emoji, mixed icon libraries, or icon-only row menu entries.
Apply the same icon-and-label convention to any future Actions dropdown.
Confirmation dialogs, password/rename forms, and destructive-action warnings
remain unchanged; single-purpose buttons stay visible.
There is no manual Execution Profiles UI; copy a Worker UUID from the Workers table and pass
it to an MCP tool as `worker: "<UUID>"`. The server authorizes Worker ownership,
enabled state and current execution policy before dispatching. Historical
Hosted records do not authorize execution. The profile parameter and
auto-generated profile records remain supported for existing clients.
A Worker ID stays stable across name changes.
