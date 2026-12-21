PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  email TEXT UNIQUE,
  display_name TEXT,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  status TEXT NOT NULL DEFAULT 'active',
  principal_id TEXT UNIQUE,
  profile_id TEXT UNIQUE,
  session_version INTEGER NOT NULL DEFAULT 1,
  last_login_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  sid TEXT PRIMARY KEY,
  sess TEXT NOT NULL,
  expired INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS terminal_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT,
  host TEXT NOT NULL,
  port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
  username TEXT NOT NULL,
  credential_envelope TEXT NOT NULL,
  host_key_fingerprint TEXT,
  tmux_session TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_terminal_profiles_name_nocase ON terminal_profiles(name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS terminal_connection_audit (
  id TEXT PRIMARY KEY,
  terminal_profile_id TEXT REFERENCES terminal_profiles(id) ON DELETE SET NULL,
  profile_name_snapshot TEXT NOT NULL,
  actor_id TEXT,
  event_type TEXT NOT NULL,
  outcome TEXT NOT NULL,
  detail_code TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_terminal_audit_profile ON terminal_connection_audit(terminal_profile_id, created_at DESC);

-- Worker tables are used by the v2 outbound transport. This SQLite schema is
-- the canonical single-replica SQLite schema; changes must remain additive.
CREATE TABLE IF NOT EXISTS workers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  public_key TEXT NOT NULL,
  capabilities_json TEXT NOT NULL,
  owner_user_id TEXT,
  hosted_isolated INTEGER NOT NULL DEFAULT 0 CHECK(hosted_isolated IN (0, 1)),
  execution_mode TEXT NOT NULL DEFAULT 'legacy' CHECK(execution_mode IN ('legacy', 'personal', 'hosted')),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
  status TEXT NOT NULL DEFAULT 'offline',
  last_seen_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_workers_status ON workers(status);

-- Active-active gateway ownership. One row per Worker that currently holds a
-- registered socket generation on exactly one gateway process. The generation
-- column prevents a stale process from clearing or stealing a newer socket.
CREATE TABLE IF NOT EXISTS worker_gateway (
  worker_id TEXT PRIMARY KEY REFERENCES workers(id) ON DELETE CASCADE,
  gateway_id TEXT NOT NULL,
  generation TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_worker_gateway_gateway ON worker_gateway(gateway_id);

CREATE TABLE IF NOT EXISTS worker_enrollment_tokens (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  owner_user_id TEXT,
  enrollment_type TEXT NOT NULL DEFAULT 'legacy' CHECK(enrollment_type IN ('legacy', 'personal', 'hosted')),
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_worker_enrollment_expires ON worker_enrollment_tokens(expires_at);

CREATE TABLE IF NOT EXISTS worker_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT,
  worker_id TEXT NOT NULL REFERENCES workers(id) ON DELETE CASCADE,
  tmux_session TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_worker_profiles_name_nocase ON worker_profiles(name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_worker_profiles_worker ON worker_profiles(worker_id);

CREATE TABLE IF NOT EXISTS mcp_oauth_clients (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL UNIQUE,
  client_secret_hash TEXT NOT NULL,
  is_public INTEGER NOT NULL DEFAULT 0 CHECK(is_public IN (0, 1)),
  display_name TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  profile_id TEXT NOT NULL,
  owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  redirect_uris_json TEXT NOT NULL,
  allowed_scopes_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'disabled', 'revoked')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_authorized_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_mcp_clients_status ON mcp_oauth_clients(status);

CREATE TABLE IF NOT EXISTS mcp_oauth_authorization_codes (
  id TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL UNIQUE,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  resource TEXT NOT NULL,
  scopes_json TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL CHECK(code_challenge_method = 'S256'),
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_auth_codes_client ON mcp_oauth_authorization_codes(client_id);

CREATE TABLE IF NOT EXISTS mcp_oauth_access_tokens (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  client_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  resource TEXT NOT NULL,
  scopes_json TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_mcp_access_tokens_client ON mcp_oauth_access_tokens(client_id);

CREATE TABLE IF NOT EXISTS mcp_oauth_refresh_tokens (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  token_family_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  resource TEXT NOT NULL,
  scopes_json TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  replaced_by_hash TEXT,
  created_at TEXT NOT NULL,
  last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_mcp_refresh_tokens_family ON mcp_oauth_refresh_tokens(token_family_id);
CREATE INDEX IF NOT EXISTS idx_mcp_refresh_tokens_client ON mcp_oauth_refresh_tokens(client_id);

CREATE TABLE IF NOT EXISTS mcp_request_audit (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL,
  client_id TEXT,
  principal_id TEXT,
  actor_id TEXT,
  mcp_method TEXT NOT NULL,
  tool_name TEXT,
  result TEXT NOT NULL CHECK(result IN ('SUCCESS', 'DENIED', 'ERROR')),
  http_status INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  request_payload TEXT,
  response_payload TEXT,
  request_truncated INTEGER NOT NULL DEFAULT 0,
  response_truncated INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_audit_created ON mcp_request_audit(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mcp_audit_client ON mcp_request_audit(client_id);
CREATE INDEX IF NOT EXISTS idx_mcp_audit_tool ON mcp_request_audit(tool_name);
CREATE INDEX IF NOT EXISTS idx_mcp_audit_result ON mcp_request_audit(result);

-- WebAuthn credentials are public keys, never private keys or biometric data.
CREATE TABLE IF NOT EXISTS passkeys (
  id TEXT PRIMARY KEY NOT NULL,
  owner_id TEXT NOT NULL,
  owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  owner_binding TEXT NOT NULL,
  user_handle TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  credential_id TEXT NOT NULL UNIQUE,
  public_key BLOB NOT NULL,
  counter INTEGER NOT NULL CHECK(counter >= 0),
  transports TEXT NOT NULL,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  CHECK ((owner_user_id IS NULL AND owner_id = 'env-admin') OR
         (owner_user_id IS NOT NULL AND owner_id = owner_user_id AND owner_id <> 'env-admin'))
);
CREATE INDEX IF NOT EXISTS idx_passkeys_owner ON passkeys(owner_id);
CREATE TABLE IF NOT EXISTS passkey_challenges (
  request_id TEXT PRIMARY KEY NOT NULL,
  session_binding TEXT NOT NULL,
  operation TEXT NOT NULL CHECK(operation IN ('register','login')),
  owner_id TEXT,
  owner_binding TEXT,
  user_handle TEXT,
  challenge TEXT NOT NULL,
  origin TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  UNIQUE(session_binding, operation)
);
CREATE INDEX IF NOT EXISTS idx_passkey_challenge_expiry ON passkey_challenges(expires_at);
