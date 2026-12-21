export type Role = 'admin' | 'user' | null;

export interface Identity {
  id: string;
  username: string;
  role: 'admin' | 'user';
  display_name?: string | null;
  email?: string | null;
  principal_id?: string | null;
  profile_id?: string | null;
  status?: string;
}
export interface Client {
  id: string;
  client_id: string;
  display_name: string;
  principal_id: string;
  profile_id?: string | null;
  owner_user_id?: string | null;
  status: string;
  allowed_scopes: string[];
  redirect_uris: string[];
  last_authorized_at?: string | null;
  is_public?: boolean;
}
export interface User {
  id: string;
  username: string;
  display_name?: string | null;
  email?: string | null;
  role: string;
  status: string;
  last_login_at?: string | null;
  created_at?: string | null;
}
export interface WorkerRuntimeReport {
  version: string | null;
  commit: string | null;
  platform: string | null;
  uptime_seconds: number | null;
  update_check_supported: boolean;
  reported_at: string;
  /** SHA-256 of machine-id + hostname. Grouping hint only, never authorization. */
  host_id?: string | null;
}
export interface Worker {
  id: string;
  name: string;
  owner_user_id?: string | null;
  owner_username?: string | null;
  status: string;
  enabled: boolean;
  connected: boolean;
  capabilities?: string[];
  execution_mode?: 'legacy' | 'personal' | 'hosted';
  last_seen_at?: string | null;
  runtime_report?: WorkerRuntimeReport | null;
}
export interface Profile {
  id: string;
  name: string;
  worker_id: string;
  worker_name?: string;
  description?: string | null;
  enabled: boolean | number;
  execution_mode?: 'legacy' | 'personal' | 'hosted';
  worker_status?: string;
}
export interface Audit {
  id?: string;
  request_id?: string;
  created_at?: string;
  client_id?: string;
  client_display_name?: string;
  mcp_method?: string;
  tool_name?: string | null;
  result?: string;
  http_status?: number;
  duration_ms?: number;
}
export interface TurnstileSettings {
  enabled: boolean;
  active: boolean;
  siteKey: string;
  hasSecret: boolean;
  passed: number;
  failed: number;
  lastCheckedAt: string;
  lastResult: string;
  lastError: string;
}
export interface TelegramSettings {
  enabled: boolean;
  chatId: string;
  hasToken: boolean;
}
export interface McpSettings {
  enabled: boolean;
  publicBaseUrl: string;
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  authCodeTtlSeconds: number;
  rateLimitPerMinute: number;
}
export interface Consent {
  clientName: string;
  redirectUri: string;
  scopes: string[];
  resource: string;
  state: string;
  client_id: string;
  redirect_uri: string;
  scope: string;
  code_challenge: string;
  code_challenge_method: string;
}
export interface Runtime {
  version: string;
  gitSha?: string | null;
  buildTime?: string | null;
  startedAt?: string;
  nodeEnv?: string;
  toolCount: number;
}
export interface Storage {
  state: string;
  operational?: boolean;
  lastError?: { message?: string } | null;
}
export interface PageData {
  users?: User[];
  clients?: Client[];
  workers?: Worker[];
  profiles?: Profile[];
  logs?: Audit[];
  toolNames?: string[];
  tools?: { name: string; description: string }[];
  mcp?: McpSettings;
  telegram?: TelegramSettings;
  turnstile?: TurnstileSettings;
  registrationEnabled?: boolean;
  personalEnrollmentEnabled?: boolean;
  hasWorker?: boolean;
  clientCount?: number;
  firstCall?: boolean;
  total?: number;
  perPage?: number;
  page?: number;
  filters?: { query: string; clientId: string; toolName: string; result: string };
  consent?: Consent;
  release?: { productionDistributionApproved: boolean; decision: string };
  personalDistribution?: { available: true; origin: string; version: string; commit: string; manifestSha256: string; platforms?: Array<'linux' | 'macos' | 'windows'> };
  rustDistribution?: { available: true; origin: string; platform: 'linux/amd64'; channel: 'owner-managed'; version: string; updaterVersion: string; commit: string; manifestSha256: string; installerSha256: string };

}
export interface UiState {
  role: Role;
  csrfToken: string;
  identity: Identity | null;
  endpoint: string;
  registrationEnabled: boolean;
  turnstile: { enabled: boolean; siteKey: string };
  runtime: Runtime;
  storage: Storage;
  data: PageData;
  flash?: { success: string; error: string };
  secret?: { clientId: string; clientSecret: string } | null;
  enrollment?: { token: string; expires_at: string } | null;
}
