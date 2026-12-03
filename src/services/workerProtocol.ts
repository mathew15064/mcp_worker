/** Worker v2 messages. This is a compile-time contract; wire tags and fields
 * intentionally retain historical snake_case and authorization semantics. */
export interface WorkerErrorPayload {
  code?: string;
  message?: string;
}
export interface WorkerJobEnvelope {
  type: 'job';
  job_id: string;
  operation: string;
  payload: Record<string, unknown>;
  timeout_ms: number;
}
export interface WorkerStreamOpen {
  type: 'stream_open';
  stream_id: string;
  operation: string;
  payload: Record<string, unknown>;
}
export interface WorkerStreamInput {
  type: 'stream_input';
  stream_id: string;
  data: string;
}
export interface WorkerStreamResize {
  type: 'stream_resize';
  stream_id: string;
  cols: number;
  rows: number;
}
export interface WorkerStreamClose {
  type: 'stream_close';
  stream_id: string;
}
export type WorkerOutboundStream =
  WorkerStreamOpen | WorkerStreamInput | WorkerStreamResize | WorkerStreamClose;
export interface WorkerResultEnvelope {
  type: 'result';
  job_id: string;
  ok: boolean;
  result?: unknown;
  error?: WorkerErrorPayload;
}
export interface WorkerHeartbeat {
  type: 'heartbeat';
  capabilities?: unknown[];
  version?: unknown;
  commit?: unknown;
  platform?: unknown;
  uptime_seconds?: unknown;
  update_check_protocol?: unknown;
}
export interface WorkerStreamEvent {
  type: 'stream_state' | 'stream_output' | 'stream_error' | 'stream_closed';
  stream_id: string;
  state?: string;
  data?: string;
  error?: WorkerErrorPayload;
  reason?: string;
}
export interface WorkerResourceAlert {
  type: 'resource_alert';
  code?: string;
  severity?: string;
  phase?: string;
  worker_name?: string;
  memory_used_percent?: number;
  memory_total_bytes?: number;
  memory_available_bytes?: number;
  threshold_percent?: number;
  resume_percent?: number;
  stopped?: Record<string, unknown>;
}
export type WorkerInbound =
  WorkerResultEnvelope | WorkerHeartbeat | WorkerStreamEvent | WorkerResourceAlert;
export interface WorkerConnectRequest {
  workerId: string;
  timestamp: string | number;
  nonce: string;
}
export interface WorkerStreamHandlers {
  onState?(state: string, event: Record<string, unknown>): void;
  onOutput?(data: Buffer): void;
  onError?(error: Error): void;
  onClose?(event: Record<string, unknown>): void;
}
export type WorkerPayload = Record<string, unknown>;

export function errorFields(error: unknown): WorkerErrorPayload {
  if (!error || typeof error !== 'object') return {};
  const fields = error as Record<string, unknown>;
  return {
    code: typeof fields.code === 'string' ? fields.code : undefined,
    message: typeof fields.message === 'string' ? fields.message : undefined,
  };
}

/** Unknown JSON stays untrusted until its message type and required fields are inspected. */
export function decodeWorkerMessage(data: unknown): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(Buffer.isBuffer(data) ? data.toString('utf8') : String(data));
    return value !== null && typeof value === 'object' && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}


// Runtime metadata is a bounded self-report from the authenticated socket,
// not a signature, release approval, permission grant or attestation.
export interface WorkerRuntimeReport {
  version: string | null;
  commit: string | null;
  platform: string | null;
  uptime_seconds: number | null;
  update_check_supported: boolean;
  reported_at: string;
}
export function readWorkerRuntime(message: Record<string, unknown>, now = Date.now()): WorkerRuntimeReport | null {
  const version = typeof message.version === 'string' &&
    message.version.length <= 64 && message.version.trim() === message.version &&
    /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(message.version)
    ? message.version : null;
  const commit = typeof message.commit === 'string' && message.commit.length === 40 && /^[0-9a-f]{40}$/.test(message.commit)
    ? message.commit : null;
  const platform = typeof message.platform === 'string' &&
    ['linux/amd64', 'linux/arm64', 'linux/386', 'linux/arm', 'darwin/amd64', 'darwin/arm64', 'windows/amd64', 'windows/arm64'].includes(message.platform)
    ? message.platform : null;
  const uptime = message.uptime_seconds;
  const uptime_seconds = typeof uptime === 'number' && Number.isSafeInteger(uptime) &&
    uptime >= 0 && uptime <= 315360000 ? uptime : null;
  if (!version && !commit && !platform) return null;
  return Object.freeze({
    version, commit, platform, uptime_seconds,
    update_check_supported: Boolean(version && commit && message.update_check_protocol === 1),
    reported_at: new Date(now).toISOString(),
  });
}
