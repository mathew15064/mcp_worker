import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import Database from 'better-sqlite3';
import { SqliteAdapter } from '../src/db/adapters/sqliteAdapter';
import { runMigrations } from '../src/db/migrations';
import workerRepository from '../src/repositories/workerRepository';
import workerAuthService from '../src/services/workerAuthService';
import { decodeWorkerMessage, readWorkerRuntime, type WorkerJobEnvelope } from '../src/services/workerProtocol';

void test('typed Worker protocol validates envelopes without changing job wire fields', () => {
  const outbound: WorkerJobEnvelope = {
    type: 'job',
    job_id: 'job_012',
    operation: 'workspace.exec',
    payload: { command: 'pwd', timeout_ms: 30000 },
    timeout_ms: 30000,
  };
  assert.deepEqual(decodeWorkerMessage(JSON.stringify(outbound)), outbound);
  assert.equal(decodeWorkerMessage('{broken'), null);
  assert.equal(decodeWorkerMessage('null'), null);
  assert.equal(decodeWorkerMessage('[]'), null);
});

void test('typed Ed25519 Worker enrollment and connect reject replay', async () => {
  const raw = new Database(':memory:');
  try {
    runMigrations(raw);
    const repo = new workerRepository.WorkerRepository(new SqliteAdapter(raw));
    const auth = new workerAuthService.WorkerAuthService({ repository: repo });
    const keypair = crypto.generateKeyPairSync('ed25519');
    const enrollment = await repo.createEnrollmentToken();
    const worker = await auth.enroll({
      token: enrollment.token,
      name: 'typed-wire-test',
      publicKey: keypair.publicKey.export({ format: 'pem', type: 'spki' }).toString(),
      capabilities: ['workspace.exec', 'not-a-real-capability'],
    });
    assert.ok(worker);
    assert.deepEqual(worker.capabilities, ['workspace.exec']);
    const timestamp = Date.now().toString();
    const nonce = crypto.randomBytes(32).toString('base64url');
    const signature = crypto
      .sign(
        null,
        Buffer.from(
          workerAuthService.canonicalConnectMessage({
            workerId: worker.id,
            timestamp,
            nonce,
          }),
        ),
        keypair.privateKey,
      )
      .toString('base64');
    const headers = {
      'x-br-worker-id': worker.id,
      'x-br-worker-timestamp': timestamp,
      'x-br-worker-nonce': nonce,
      'x-br-worker-signature': signature,
    };
    assert.equal((await auth.authenticateConnect(headers)).id, worker.id);
    await assert.rejects(auth.authenticateConnect(headers), { code: 'WORKER_AUTH_REPLAY' });
  } finally {
    raw.close();
  }
});


void test('runtime heartbeat metadata is bounded and backward compatible', () => {
  const at = 1234567890000;
  assert.deepEqual(readWorkerRuntime({ version: '2.0.0', platform: 'linux/amd64' }, at), {
    version: '2.0.0', commit: null, platform: 'linux/amd64', uptime_seconds: null,
    update_check_supported: false, reported_at: new Date(at).toISOString(),
  });
  const modern = readWorkerRuntime({ version: '2.1.0', commit: 'a'.repeat(40), platform: 'linux/arm64', uptime_seconds: 60, update_check_protocol: 1 }, at);
  assert.equal(modern?.update_check_supported, true);
  assert.equal(modern?.commit, 'a'.repeat(40));
  assert.equal(modern?.uptime_seconds, 60);
  assert.equal(readWorkerRuntime({ version: '<script>', commit: 'bad', platform: 'evil', uptime_seconds: -1, update_check_protocol: 1 }), null);
  assert.equal(readWorkerRuntime({ version: '2.1.0', update_check_protocol: 1 })?.update_check_supported, false);
});
