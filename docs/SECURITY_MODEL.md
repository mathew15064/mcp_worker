# Security model and operating boundaries

mcp_worker exposes execution authority, not a general security sandbox.
Keep the MCP gateway, OAuth client credentials, Admin account and enrolled
Worker identities within a trust boundary you control.

- The default web listener is loopback-only, with SQLite held in a single
  app-data persistent volume and no database service or exposed SQL port. External access requires an explicit TLS
  proxy configuration, secure cookies and an accurate public origin.
- Admin is infrastructure authority. Database users own separate OAuth
  clients and Worker profiles. The server checks client ownership, scopes,
  profile ownership, token state and disabled accounts on protected calls.
  Do not give untrusted parties an Admin/global client.
- OAuth uses authorization code with PKCE, exact redirect URIs, consent,
  expiring tokens and revocation. The read scope is a starting point, not
  a guarantee that all returned information is nonsensitive. Terminal scope
  permits execution through authorized profiles. Store secrets privately.
- A Worker initiates outbound WSS (loopback HTTP/WS only for explicit local
  development). Its local Ed25519 key signs authentication challenges;
  enrollment tokens are short-lived and one-use. Do not share Worker state.
  User-issued Personal tokens are account-bound, limited and distinct from
  operator-issued Hosted tokens. The Worker mode is fixed by the server-issued
  token; it is not a client claim. A Personal Worker runs on the user's own OS
  and is **not** equivalent to an attested, isolated Hosted container.
  Old Worker identities retain legacy privileges; only independently verified
  Hosted isolation or explicit Personal mode can authorize user execution.
- Allowed roots constrain path-bearing operations, not arbitrary shell
  commands. Shell opt-in grants the OS user's command authority. Use a
  dedicated unprivileged account, restricted filesystem/network access
  and an independently configured OS/container sandbox when needed.
  Do not run untrusted commands as root. No claim of complete isolation.
- Audit records and logs may include workspace data; restrict access,
  review retention and redact before sharing. Database application secrets use encrypted envelopes at rest; the separate
  application key must be protected along with the SQLite backup.
- Disable/revoke compromised clients and disable affected Workers; isolate
  the host and rotate affected credentials. Preserve evidence privately.
  Local uninstall removes installer-managed state; server-side force removal
  does not prove local runtime deletion. Never use force removal as a
  substitute for securing a compromised host.

## Safety and reliability hardening (development branch)

- Shell checks may have side effects. Tool metadata is advisory, not an
  authorization control. `check_run` remains an arbitrary shell command,
  and a registered task name or a command allowlist is not a sandbox.
- Worker transport runs as its local OS account; the Server rejects
  unsupported `run_as` requests before dispatch, and the Worker rejects
  them independently.
- New Worker source enforces local shell opt-in for legacy `tmux.*` jobs
  as well as ordinary shell execution. This change requires a new signed
  Worker release before it protects installed older binaries.
- Serialized audit payloads include JSON encoding overhead in their byte
  budget. Truncated response fragments are omitted from body previews
  because incomplete JSON or SSE cannot be reliably redacted. Audit data
  can still contain sensitive information; restrict access.
- Connection status or Hosted isolation attestation is not a report of
  effective command permissions.

This is partial hardening, not completion of the Safety & Reliability
program. Per-client/Worker permission policy, registered isolated
development tasks, capability negotiation, explicit high-impact approvals,
and negative isolation acceptance remain release gates. Do not expand
existing permissions or deploy this branch as a complete policy solution.
No claim is made about external AI-client safety checks.

Checksums detect corruption; independently trusted manifest signatures
verify artifact authenticity. The separately distributed GitHub signed Worker
v2.0.0 is documented independently of the still-gated server-hosted download
routes. Do not treat an unsigned local artifact as an authenticated
public release. See [Worker lifecycle](../worker/README.md) and
[release engineering](RELEASE_ENGINEERING.md).

The current release candidate has passed isolated Linux tests and a
HIGH/CRITICAL image scan at the recorded database timestamp. This is
not a security certification, and does not establish native macOS/Windows
installer safety, systemd rollback, or an external HTTPS deployment.
