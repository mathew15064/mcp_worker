import { stringifyUnknown } from '../utils/stringifyUnknown';
import crypto from 'node:crypto';
import type { Server as HttpServer, IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
import type { RawData } from 'ws';
import { decodeWorkerMessage, errorFields, readWorkerRuntime } from './workerProtocol';
import type { WorkerStreamHandlers, WorkerPayload, WorkerJobEnvelope, WorkerRuntimeReport } from './workerProtocol';
import { WebSocketServer, WebSocket } from 'ws';
import workerAuthService from './workerAuthService';
import workerRepository from '../repositories/workerRepository';
import userRepository from '../repositories/userRepository';
const { WORKER_CONNECT_PATH } = workerAuthService;
interface AlertPayload {
  code: string;
  severity: string;
  phase: string;
  workerId?: string;
  workerName: string;
  memoryUsedPercent: number;
  memoryTotalBytes: number;
  memoryAvailableBytes: number;
  thresholdPercent: number;
  resumePercent: number;
  stopped: { workspace_commands: number; managed_processes: number; shell_sessions: number };
}
interface Notifier {
  sendWorkerResourceAlert(value: AlertPayload): unknown;
}
import ownerNotificationService from './ownerNotificationService';
type WorkerRecord = NonNullable<Awaited<ReturnType<typeof workerRepository.findWorkerById>>>;
type WorkerSocket = WebSocket & {
  workerId?: string;
  worker?: WorkerRecord;
  authorizedCapabilities?: string[];
  lastHeartbeatAt?: number;
  runtimeReport?: WorkerRuntimeReport | null;
};
type WorkerRequest = IncomingMessage & { workerAuth?: { worker: WorkerRecord } };
type WorkerRepository = Pick<
  typeof workerRepository,
  'findWorkerById' | 'updateWorkerPresence' | 'touchWorker' | 'updateWorkerCapabilities'
>;
type WorkerAuth = Pick<typeof workerAuthService, 'authenticateConnect' | 'normalizeCapabilities'>;
interface PendingJob {
  workerId: string;
  ws: WorkerSocket;
  resolve(value: unknown): void;
  reject(error: Error): void;
  timer: NodeJS.Timeout;
  operation: string;
  control: boolean;
}
interface StreamRecord extends WorkerStreamHandlers {
  workerId: string;
  ws: WorkerSocket;
  operation: string;
}
interface BrokerOptions {
  authService?: WorkerAuth;
  repository?: WorkerRepository;
  notifier?: Notifier;
  defaultTimeoutMs?: number;
  maxPendingGlobal?: number;
  maxPendingPerWorker?: number;
  maxControlGlobal?: number;
  maxControlPerWorker?: number;
  maxStreamsGlobal?: number;
  maxStreamsPerWorker?: number;
  maxBufferedBytes?: number;
  ownerStatusLookup?: (userId: string) => Promise<string | null>;
}
interface DispatchOptions {
  timeoutMs?: number | null;
}
interface StreamCommand {
  type: string;
  [key: string]: unknown;
}

function brokerError(code: string, message: string, status = 503) {
  return Object.assign(new Error(message), { code, status });
}

function rejectUpgrade(socket: Duplex | null | undefined, status: number, code: string) {
  if (!socket || socket.destroyed) return;
  const reason =
    status === 401
      ? 'Unauthorized'
      : status === 403
        ? 'Forbidden'
        : status === 429
          ? 'Too Many Requests'
          : status === 404
            ? 'Not Found'
            : 'Service Unavailable';
  try {
    socket.write(
      `HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n${JSON.stringify({ code })}`,
    );
  } catch {}
  try {
    socket.destroy();
  } catch {}
}

class WorkerConnectionBroker {
  authService: WorkerAuth;
  repository: WorkerRepository;
  notifier: Notifier;
  defaultTimeoutMs: number;
  maxPendingGlobal: number;
  maxPendingPerWorker: number;
  maxControlGlobal: number;
  maxControlPerWorker: number;
  maxStreamsGlobal: number;
  maxStreamsPerWorker: number;
  maxBufferedBytes: number;
  ownerStatusLookup: (userId: string) => Promise<string | null>;
  connections: Map<string, WorkerSocket>;
  pending: Map<string, PendingJob>;
  streams: Map<string, StreamRecord>;
  wss: WebSocketServer | null;
  server: HttpServer | null;
  upgradeHandler: ((request: WorkerRequest, socket: Duplex, head: Buffer) => void) | null;
  heartbeatTimer: NodeJS.Timeout | null;
  constructor({
    authService = workerAuthService,
    repository = workerRepository,
    notifier = ownerNotificationService,
    defaultTimeoutMs = 30_000,
    maxPendingGlobal = 256,
    maxPendingPerWorker = 16,
    maxControlGlobal = 16,
    maxControlPerWorker = 4,
    maxStreamsGlobal = 128,
    maxStreamsPerWorker = 16,
    maxBufferedBytes = 8 * 1024 * 1024,
    ownerStatusLookup = async (userId: string) =>
      (await userRepository.findById(userId))?.status ?? null,
  }: BrokerOptions = {}) {
    this.authService = authService;
    this.repository = repository;
    this.notifier = notifier;
    this.defaultTimeoutMs = defaultTimeoutMs;
    this.maxPendingGlobal = maxPendingGlobal;
    this.maxPendingPerWorker = maxPendingPerWorker;
    this.maxControlGlobal = maxControlGlobal;
    this.maxControlPerWorker = maxControlPerWorker;
    this.maxStreamsGlobal = maxStreamsGlobal;
    this.maxStreamsPerWorker = maxStreamsPerWorker;
    this.maxBufferedBytes = maxBufferedBytes;
    this.ownerStatusLookup = ownerStatusLookup;
    this.connections = new Map<string, WorkerSocket>();
    this.pending = new Map<string, PendingJob>();
    this.streams = new Map<string, StreamRecord>();
    this.wss = null;
    this.server = null;
    this.upgradeHandler = null;
    this.heartbeatTimer = null;
  }

  attach(server: HttpServer) {
    if (this.server) return this;
    this.server = server;
    this.wss = new WebSocketServer({ noServer: true, maxPayload: 4 * 1024 * 1024 });
    const upgrade = async (request: WorkerRequest, socket: Duplex, head: Buffer) => {
      let url;
      try {
        url = new URL(request.url || '', 'http://worker.invalid');
      } catch {
        return rejectUpgrade(socket, 404, 'WEBSOCKET_ROUTE_NOT_FOUND');
      }
      if (url.pathname !== WORKER_CONNECT_PATH)
        return rejectUpgrade(socket, 404, 'WEBSOCKET_ROUTE_NOT_FOUND');
      try {
        const worker = await this.authService.authenticateConnect(request.headers || {});
        request.workerAuth = { worker };
        const wss = this.wss;
        if (!wss) throw brokerError('WORKER_BROKER_CLOSED', 'Worker server is unavailable.');
        wss.handleUpgrade(request, socket, head, (ws) => wss.emit('connection', ws, request));
      } catch (error) {
        const workerId = String(request.headers?.['x-br-worker-id'] || '')
          .trim()
          .slice(0, 64);
        const fields = errorFields(error);
        const status =
          typeof error === 'object' &&
          error !== null &&
          'status' in error &&
          typeof error.status === 'number'
            ? error.status
            : 401;
        console.warn(
          `[WORKER_AUTH] rejected worker=${workerId || 'unknown'} code=${fields.code || 'WORKER_AUTH_INVALID'} status=${status}`,
        );
        rejectUpgrade(socket, status, fields.code || 'WORKER_AUTH_INVALID');
      }
    };
    this.upgradeHandler = (request, socket, head) => {
      void upgrade(request, socket, head).catch(() =>
        rejectUpgrade(socket, 503, 'WORKER_BROKER_CLOSED'),
      );
    };
    server.on('upgrade', this.upgradeHandler);
    this.wss.on('connection', (ws, request) => this.handleConnection(ws, request));
    this.heartbeatTimer = setInterval(() => {
      this.expireStaleConnections();
      void this.revalidateOwners();
      void this.revalidateWorkerIdentities();
    }, 20_000);
    this.heartbeatTimer.unref();
    return this;
  }

  handleConnection(ws: WorkerSocket, request: WorkerRequest) {
    const worker = request.workerAuth?.worker;
    if (!worker) {
      try {
        ws.close(1008, 'worker-not-authenticated');
      } catch {}
      return;
    }
    const workerId = worker.id;
    const previous = this.connections.get(workerId);
    this.connections.set(workerId, ws);
    if (previous && previous !== ws) {
      try {
        previous.close(4001, 'replaced');
      } catch {}
      this.handleDisconnect(previous);
    }
    ws.workerId = workerId;
    // Runtime advertisements must not mutate persisted, owner-approved grants.
    ws.authorizedCapabilities = this.authService.normalizeCapabilities(worker.capabilities);
    ws.worker = { ...worker, capabilities: [...ws.authorizedCapabilities] };
    ws.lastHeartbeatAt = Date.now();
    Promise.resolve(this.repository.updateWorkerPresence(workerId, 'online')).catch(() => {});

    try {
      ws.send(
        JSON.stringify({
          type: 'connected',
          worker_id: workerId,
          server_time: new Date().toISOString(),
        }),
      );
    } catch {}

    ws.on('message', (data) => this.handleMessage(ws, data));
    ws.on('close', () => this.handleDisconnect(ws));
    ws.on('error', () => this.handleDisconnect(ws));
  }

  handleMessage(ws: WorkerSocket, data: RawData | string) {
    const message = decodeWorkerMessage(data);
    if (!message) {
      try {
        ws.close(1003, 'invalid-json');
      } catch {}
      return;
    }
    if (!ws.workerId || this.connections.get(ws.workerId) !== ws) return;
    if (message.type === 'resource_alert') {
      const code = stringifyUnknown(message.code || '');
      if (!['WORKER_MEMORY_EMERGENCY', 'WORKER_MEMORY_RECOVERED'].includes(code)) return;
      const stopped: Record<string, unknown> =
        message.stopped && typeof message.stopped === 'object' && !Array.isArray(message.stopped)
          ? (message.stopped as Record<string, unknown>)
          : {};
      Promise.resolve(
        this.notifier.sendWorkerResourceAlert({
          code,
          severity: stringifyUnknown(message.severity || ''),
          phase: stringifyUnknown(message.phase || ''),
          workerId: ws.workerId,
          workerName: stringifyUnknown(ws.worker?.name || message.worker_name || '').slice(0, 120),
          memoryUsedPercent: Number(message.memory_used_percent || 0),
          memoryTotalBytes: Number(message.memory_total_bytes || 0),
          memoryAvailableBytes: Number(message.memory_available_bytes || 0),
          thresholdPercent: Number(message.threshold_percent || 90),
          resumePercent: Number(message.resume_percent || 85),
          stopped: {
            workspace_commands: Math.max(0, Number(stopped.workspace_commands || 0)),
            managed_processes: Math.max(0, Number(stopped.managed_processes || 0)),
            shell_sessions: Math.max(0, Number(stopped.shell_sessions || 0)),
          },
        }),
      ).catch((error: unknown) =>
        console.error(
          '[WORKER_ALERT] Telegram delivery failed:',
          error instanceof Error ? error.message : String(error),
        ),
      );
      return;
    }
    if (message.type === 'heartbeat') {
      ws.lastHeartbeatAt = Date.now();
      ws.runtimeReport = readWorkerRuntime(message, ws.lastHeartbeatAt);
      if (Array.isArray(message.capabilities) && ws.worker) {
        const authorized = ws.authorizedCapabilities ?? ws.worker.capabilities;
        const available = this.authService
          .normalizeCapabilities(message.capabilities)
          .filter((capability) => authorized.includes(capability));
        ws.worker.capabilities = available;
      }
      Promise.resolve(this.repository.touchWorker(ws.workerId)).catch(() => {});
      try {
        ws.send(JSON.stringify({ type: 'heartbeat_ack', server_time: new Date().toISOString() }));
      } catch {}
      return;
    }
    if (
      typeof message.stream_id === 'string' &&
      typeof message.type === 'string' &&
      message.type.startsWith('stream_')
    ) {
      const stream = this.streams.get(message.stream_id);
      if (!stream || stream.workerId !== ws.workerId || stream.ws !== ws) return;
      if (message.type === 'stream_state')
        return stream.onState?.(stringifyUnknown(message.state || 'UNKNOWN'), message);
      if (message.type === 'stream_output') {
        try {
          return stream.onOutput?.(Buffer.from(stringifyUnknown(message.data || ''), 'base64'));
        } catch {
          return;
        }
      }
      if (message.type === 'stream_error') {
        const error = brokerError(
          String(errorFields(message.error).code || 'WORKER_STREAM_FAILED'),
          String(errorFields(message.error).message || 'Worker shell stream failed.'),
          422,
        );
        stream.onError?.(error);
        this.streams.delete(message.stream_id);
        return;
      }
      if (message.type === 'stream_closed') {
        this.streams.delete(message.stream_id);
        return stream.onClose?.(message);
      }
      return;
    }
    if (message.type !== 'result' || typeof message.job_id !== 'string') return;
    const pending = this.pending.get(message.job_id);
    if (!pending || pending.workerId !== ws.workerId || pending.ws !== ws) return;
    this.pending.delete(message.job_id);
    clearTimeout(pending.timer);
    if (message.ok === true) return pending.resolve(message.result ?? null);
    const code = String(errorFields(message.error).code || 'WORKER_JOB_FAILED');
    const text = String(errorFields(message.error).message || 'Worker job failed.');
    return pending.reject(brokerError(code, text, 422));
  }

  handleDisconnect(ws: WorkerSocket) {
    if (!ws?.workerId) return;
    if (this.connections.get(ws.workerId) === ws) {
      this.connections.delete(ws.workerId);
      Promise.resolve(this.repository.updateWorkerPresence(ws.workerId, 'offline')).catch(() => {});
    }
    for (const [jobId, pending] of this.pending.entries()) {
      if (pending.workerId !== ws.workerId || pending.ws !== ws) continue;
      this.pending.delete(jobId);
      clearTimeout(pending.timer);
      pending.reject(
        brokerError('WORKER_DISCONNECTED', 'Worker disconnected while a job was running.'),
      );
    }
    for (const [streamId, stream] of this.streams.entries()) {
      if (stream.workerId !== ws.workerId || stream.ws !== ws) continue;
      this.streams.delete(streamId);
      stream.onError?.(
        brokerError('WORKER_DISCONNECTED', 'Worker disconnected while a shell was attached.'),
      );
      stream.onClose?.({
        type: 'stream_closed',
        stream_id: streamId,
        reason: 'worker-disconnected',
      });
    }
  }

  expireStaleConnections(now = Date.now()) {
    const maxHeartbeatSilenceMs = 75_000; // Go Worker sends every 20 seconds.
    for (const ws of this.connections.values()) {
      if (now - (ws.lastHeartbeatAt ?? now) <= maxHeartbeatSilenceMs) continue;
      try {
        ws.close(4002, 'heartbeat-expired');
      } catch {}
      this.handleDisconnect(ws);
    }
  }

  isOnline(workerId: string) {
    const ws = this.connections.get(workerId);
    return Boolean(ws && ws.readyState === WebSocket.OPEN);
  }

  runtimeReport(workerId: string): WorkerRuntimeReport | null {
    const ws = this.connections.get(workerId);
    const report = ws?.runtimeReport;
    if (!ws || ws.readyState !== WebSocket.OPEN || !report ||
        Date.now() - Date.parse(report.reported_at) > 75_000) return null;
    return { ...report };
  }

  isOnlineDistributed(workerId: string): Promise<boolean> {
    return Promise.resolve(this.isOnline(workerId));
  }

  // Ping the live outbound WebSocket. Offline Workers cannot receive commands.
  async probeConnection(workerId: string, { timeoutMs = 1500 }: { timeoutMs?: number } = {}) {
    const ws = this.connections.get(workerId);
    if (!ws || ws.readyState !== WebSocket.OPEN) return { ok: false, reason: 'worker_offline' };
    const nonce = crypto.randomBytes(12);
    const started = Date.now();
    return new Promise<{ ok: boolean; reason: string | null; latency_ms: number | null }>(
      (resolve) => {
        let settled = false;
        const finish = (ok: boolean, reason: string | null) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          ws.removeListener('pong', onPong);
          ws.removeListener('close', onClose);
          ws.removeListener('error', onClose);
          resolve({ ok, reason: ok ? null : reason, latency_ms: ok ? Date.now() - started : null });
        };
        const onPong = (payload: RawData) => {
          const pong = Buffer.isBuffer(payload)
            ? payload
            : payload instanceof ArrayBuffer
              ? Buffer.from(new Uint8Array(payload))
              : Buffer.concat(payload);
          if (pong.equals(nonce)) finish(true, null);
        };
        const onClose = () => finish(false, 'worker_disconnected');
        ws.on('pong', onPong);
        ws.on('close', onClose);
        ws.on('error', onClose);
        const timer = setTimeout(
          () => finish(false, 'probe_timeout'),
          Math.max(250, Math.min(Number(timeoutMs) || 1500, 3000)),
        );
        try {
          ws.ping(nonce);
        } catch {
          finish(false, 'probe_failed');
        }
      },
    );
  }

  disconnect(
    workerId: string,
    { code = 4003, reason = 'worker-disabled' }: { code?: number; reason?: string } = {},
  ) {
    const ws = this.connections.get(workerId);
    if (!ws) return false;
    try {
      ws.close(code, reason);
    } catch {}
    this.handleDisconnect(ws);
    return true;
  }

  // Called after the owner's disabled status has been persisted.
  // Revocation clears pending jobs and streams through handleDisconnect.
  disconnectOwner(ownerUserId: string) {
    let disconnected = 0;
    for (const [workerId, ws] of this.connections) {
      if (ws.worker?.owner_user_id !== ownerUserId) continue;
      if (this.disconnect(workerId, { code: 4003, reason: 'owner-disabled' })) {
        disconnected++;
      }
    }
    return disconnected;
  }

  private async assertOwnerActive(workerId: string, ws: WorkerSocket, worker: WorkerRecord) {
    if (!worker.owner_user_id) return;
    let status: string | null;
    try {
      status = await this.ownerStatusLookup(worker.owner_user_id);
    } catch {
      if (this.connections.get(workerId) === ws) {
        this.disconnect(workerId, { code: 4003, reason: 'owner-status-unavailable' });
      }
      throw brokerError('WORKER_OWNER_UNAVAILABLE', 'Worker owner status cannot be verified.');
    }
    if (this.connections.get(workerId) !== ws || ws.readyState !== WebSocket.OPEN) {
      throw brokerError('WORKER_DISCONNECTED', 'Worker connection changed during owner check.');
    }
    if (status !== 'active') {
      this.disconnect(workerId, { code: 4003, reason: 'owner-disabled' });
      throw brokerError('WORKER_OWNER_DISABLED', 'Worker owner is not active.', 403);
    }
  }

  // Also catches status changes made outside this app process. A failed owner
  // lookup closes the socket instead of treating an unknown owner as active.
  async revalidateOwners() {
    await Promise.all(
      [...this.connections.entries()].map(async ([workerId, ws]) => {
        if (!ws.worker?.owner_user_id || ws.readyState !== WebSocket.OPEN) return;
        try {
          await this.assertOwnerActive(workerId, ws, ws.worker);
        } catch {
          // assertOwnerActive already revoked this exact socket if needed.
        }
      }),
    );
  }

  // The socket authenticates a specific owner/key and initial grant set.
  // Persisted changes must not silently transfer its existing authority.
  private sessionRevocationReason(ws: WorkerSocket, current: WorkerRecord): string | null {
    if (
      !ws.worker ||
      ws.worker.owner_user_id !== current.owner_user_id ||
      ws.worker.public_key !== current.public_key
    ) {
      return 'worker-identity-changed';
    }
    const grants = ws.authorizedCapabilities ?? ws.worker.capabilities;
    if (
      !Array.isArray(grants) ||
      !Array.isArray(current.capabilities) ||
      grants.some((grant) => !current.capabilities.includes(grant))
    ) {
      return 'worker-capability-revoked';
    }
    return null;
  }

  // A Worker disabled or removed by another server instance must lose its
  // existing socket and workloads, not merely fail its next job dispatch.
  async revalidateWorkerIdentities() {
    await Promise.all(
      [...this.connections.entries()].map(async ([workerId, ws]) => {
        if (!ws.worker || ws.readyState !== WebSocket.OPEN) return;
        let current: WorkerRecord | null;
        try {
          current = await this.repository.findWorkerById(workerId);
        } catch {
          if (this.connections.get(workerId) === ws) {
            this.disconnect(workerId, { code: 4003, reason: 'worker-status-unavailable' });
          }
          return;
        }
        if (this.connections.get(workerId) !== ws || ws.readyState !== WebSocket.OPEN) return;
        if (!current) {
          this.disconnect(workerId, { code: 4004, reason: 'worker-removed' });
        } else if (!current.enabled) {
          this.disconnect(workerId, { code: 4003, reason: 'worker-disabled' });
        } else {
          const reason = this.sessionRevocationReason(ws, current);
          if (reason) this.disconnect(workerId, { code: 4003, reason });
        }
      }),
    );
  }

  private async verifiedConnectedWorker(workerId: string, ws: WorkerSocket): Promise<WorkerRecord> {
    let worker: WorkerRecord | null;
    try {
      worker = await this.repository.findWorkerById(workerId);
    } catch {
      if (this.connections.get(workerId) === ws) {
        this.disconnect(workerId, { code: 4003, reason: 'worker-status-unavailable' });
      }
      throw brokerError('WORKER_STATUS_UNAVAILABLE', 'Worker identity cannot be verified.');
    }
    // A repository lookup may complete after this socket has been replaced.
    if (this.connections.get(workerId) !== ws || ws.readyState !== WebSocket.OPEN) {
      throw brokerError('WORKER_DISCONNECTED', 'Worker connection changed during request setup.');
    }
    if (!worker) {
      this.disconnect(workerId, { code: 4004, reason: 'worker-removed' });
      throw brokerError('WORKER_NOT_FOUND', 'Worker not found.', 404);
    }
    if (!worker.enabled) {
      this.disconnect(workerId, { code: 4003, reason: 'worker-disabled' });
      throw brokerError('WORKER_DISABLED', 'Worker identity is disabled.', 403);
    }
    const revocationReason = this.sessionRevocationReason(ws, worker);
    if (revocationReason) {
      this.disconnect(workerId, { code: 4003, reason: revocationReason });
      throw brokerError('WORKER_SESSION_REVOKED', 'Worker session authority changed.', 403);
    }
    await this.assertOwnerActive(workerId, ws, worker);
    return worker;
  }

  assertCapacity(
    workerId: string,
    ws: WorkerSocket,
    { control = false, stream = false }: { control?: boolean; stream?: boolean } = {},
  ) {
    if (Number(ws.bufferedAmount || 0) >= this.maxBufferedBytes) {
      throw brokerError('WORKER_BACKPRESSURE', 'Worker transport buffer is saturated.', 429);
    }
    const records = stream ? this.streams : this.pending;
    let globalCount = 0;
    let workerCount = 0;
    for (const record of records.values()) {
      if (!stream && 'control' in record && Boolean(record.control) !== control) continue;
      globalCount += 1;
      if (record.workerId === workerId) workerCount += 1;
    }
    const globalLimit = stream
      ? this.maxStreamsGlobal
      : control
        ? this.maxControlGlobal
        : this.maxPendingGlobal;
    const workerLimit = stream
      ? this.maxStreamsPerWorker
      : control
        ? this.maxControlPerWorker
        : this.maxPendingPerWorker;
    if (globalCount >= globalLimit || workerCount >= workerLimit) {
      throw brokerError('WORKER_BUSY', 'Worker request capacity is exhausted.', 429);
    }
  }

  async dispatch<T = unknown>(
    workerId: string,
    operation: string,
    payload: WorkerPayload = {},
    { timeoutMs = null }: DispatchOptions = {},
  ): Promise<T> {
    return this.dispatchInternal<T>(workerId, operation, payload, {
      timeoutMs,
      enforceCapability: true,
    });
  }

  async dispatchControl<T = unknown>(
    workerId: string,
    operation: string,
    payload: WorkerPayload = {},
    { timeoutMs = null }: DispatchOptions = {},
  ): Promise<T> {
    if (operation !== 'worker.self_uninstall' && operation !== 'worker.update_check') {
      throw brokerError(
        'WORKER_CONTROL_OPERATION_DENIED',
        `Unsupported worker control operation '${operation}'.`,
        403,
      );
    }
    return this.dispatchInternal<T>(workerId, operation, payload, {
      timeoutMs,
      enforceCapability: false,
    });
  }

  async dispatchInternal<T = unknown>(
    workerId: string,
    operation: string,
    payload: WorkerPayload = {},
    {
      timeoutMs = null,
      enforceCapability = true,
    }: DispatchOptions & { enforceCapability?: boolean } = {},
  ): Promise<T> {
    const ws = this.connections.get(workerId);
    if (!ws || ws.readyState !== WebSocket.OPEN)
      throw brokerError('WORKER_OFFLINE', 'Worker is not connected.');
    const worker = await this.verifiedConnectedWorker(workerId, ws);
    if (this.connections.get(workerId) !== ws || ws.readyState !== WebSocket.OPEN) {
      throw brokerError('WORKER_DISCONNECTED', 'Worker connection changed during authorization.');
    }
    if (operation === 'worker.update_check') {
      // This fixed read-only control is not a general command or a grant.
      if (enforceCapability || Object.keys(payload).length !== 0 ||
          worker.owner_user_id || worker.execution_mode === 'hosted' ||
          !this.runtimeReport(workerId)?.update_check_supported) {
        throw brokerError('WORKER_UPDATE_CHECK_DENIED', 'Worker update check is not authorized or supported.', 403);
      }
    }
    const capabilities = Array.isArray(ws.worker?.capabilities)
      ? ws.worker.capabilities
      : worker.capabilities;
    if (
      enforceCapability &&
      (!worker.capabilities.includes(operation) || !capabilities.includes(operation))
    ) {
      throw brokerError(
        'WORKER_CAPABILITY_DENIED',
        `Worker does not allow operation '${operation}'.`,
        403,
      );
    }
    this.assertCapacity(workerId, ws, { control: !enforceCapability });
    const requestedTimeout = Math.max(
      100,
      Math.min(Number(timeoutMs) || this.defaultTimeoutMs, 300_000),
    );
    const jobId = `job_${crypto.randomUUID()}`;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(jobId);
        reject(brokerError('WORKER_JOB_TIMEOUT', `Worker job '${operation}' timed out.`));
      }, requestedTimeout + 2_000);
      this.pending.set(jobId, {
        workerId,
        ws,
        resolve: (value) => resolve(value as T),
        reject,
        timer,
        operation,
        control: !enforceCapability,
      });
      try {
        const job: WorkerJobEnvelope = {
          type: 'job',
          job_id: jobId,
          operation,
          payload,
          timeout_ms: requestedTimeout,
        };
        ws.send(JSON.stringify(job));
      } catch {
        this.pending.delete(jobId);
        clearTimeout(timer);
        reject(brokerError('WORKER_DISCONNECTED', 'Unable to dispatch job to worker.'));
      }
    });
  }

  async openStream(
    workerId: string,
    operation: string,
    payload: WorkerPayload = {},
    handlers: WorkerStreamHandlers = {},
  ) {
    const ws = this.connections.get(workerId);
    if (!ws || ws.readyState !== WebSocket.OPEN)
      throw brokerError('WORKER_OFFLINE', 'Worker is not connected.');
    const worker = await this.verifiedConnectedWorker(workerId, ws);
    if (this.connections.get(workerId) !== ws || ws.readyState !== WebSocket.OPEN) {
      throw brokerError('WORKER_DISCONNECTED', 'Worker connection changed during authorization.');
    }
    if (operation === 'worker.update_check')
      throw brokerError('WORKER_UPDATE_CHECK_DENIED', 'Update check is not a stream operation.', 403);
    const capabilities = Array.isArray(ws.worker?.capabilities)
      ? ws.worker.capabilities
      : worker.capabilities;
    if (!worker.capabilities.includes(operation) || !capabilities.includes(operation))
      throw brokerError(
        'WORKER_CAPABILITY_DENIED',
        `Worker does not allow operation '${operation}'.`,
        403,
      );
    this.assertCapacity(workerId, ws, { stream: true });
    const streamId = `stream_${crypto.randomUUID()}`;
    const record = { workerId, ws, operation, ...handlers };
    this.streams.set(streamId, record);
    const send = (message: StreamCommand): void => {
      const current = this.connections.get(workerId);
      if (current !== ws || current.readyState !== WebSocket.OPEN)
        throw brokerError('WORKER_DISCONNECTED', 'Worker shell stream is disconnected.');
      if (
        message.type !== 'stream_close' &&
        Number(current.bufferedAmount || 0) >= this.maxBufferedBytes
      ) {
        throw brokerError('WORKER_BACKPRESSURE', 'Worker transport buffer is saturated.', 429);
      }
      current.send(JSON.stringify({ ...message, stream_id: streamId }));
    };
    try {
      send({ type: 'stream_open', operation, payload });
    } catch (error) {
      this.streams.delete(streamId);
      throw error;
    }
    return {
      id: streamId,
      input(data: string) {
        send({ type: 'stream_input', data: Buffer.from(String(data), 'utf8').toString('base64') });
      },
      resize(cols: number, rows: number) {
        send({ type: 'stream_resize', cols, rows });
      },
      close: () => {
        if (!this.streams.has(streamId)) return;
        try {
          send({ type: 'stream_close' });
        } catch {}
        this.streams.delete(streamId);
      },
    };
  }

  close() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    for (const pending of this.pending.values()) {
      clearTimeout(pending.timer);
      pending.reject(brokerError('WORKER_BROKER_CLOSED', 'Worker broker is shutting down.'));
    }
    this.pending.clear();
    for (const stream of this.streams.values()) {
      stream.onError?.(brokerError('WORKER_BROKER_CLOSED', 'Worker broker is shutting down.'));
      stream.onClose?.({ type: 'stream_closed', reason: 'broker-closed' });
    }
    this.streams.clear();
    for (const ws of this.connections.values()) {
      try {
        ws.close(1001, 'server-shutdown');
      } catch {}
    }
    this.connections.clear();
    if (this.server && this.upgradeHandler)
      this.server.removeListener('upgrade', this.upgradeHandler);
    try {
      this.wss?.close();
    } catch {}
    this.wss = null;
    this.server = null;
    this.upgradeHandler = null;
  }
}

const instance = Object.assign(new WorkerConnectionBroker(), {
  WorkerConnectionBroker,
  brokerError,
  rejectUpgrade,
});
export = instance;
