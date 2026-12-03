import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { WebSocket } from 'ws';
import workerBrokerModule from '../src/services/workerConnectionBroker';
const { WorkerConnectionBroker } = workerBrokerModule;

void test('broker exposes fixed lifecycle control and rejects arbitrary operations', async () => {
  const workerId = crypto.randomUUID();
  const workerRecord = { id: workerId, capabilities: ['workspace.exec'], enabled: true };
  const broker = new WorkerConnectionBroker({
    repository: {
      touchWorker: async () => {},
      findWorkerById: (id: string) => {
        try {
          return Promise.resolve((() => (id === workerId ? workerRecord : null))());
        } catch (error) {
          return Promise.reject(error instanceof Error ? error : new Error('Mock action rejected'));
        }
      },
    } as unknown as ConstructorParameters<typeof WorkerConnectionBroker>[0] extends infer O
      ? O extends { repository?: infer R }
        ? R
        : never
      : never,
    defaultTimeoutMs: 1000,
  });
  const messages: {
    outbound: {
      type: string;
      operation: string;
      payload: { confirm: string };
      job_id: string;
    } | null;
  } = { outbound: null };
  const ws = {
    workerId,
    worker: workerRecord,
    readyState: WebSocket.OPEN,
    send(text: string) {
      messages.outbound = JSON.parse(text) as typeof messages.outbound;
    },
  };
  broker.connections.set(workerId, ws as unknown as Parameters<typeof broker.handleDisconnect>[0]);

  // Legacy heartbeats report version/platform but cannot receive the new check.
  broker.handleMessage(ws as unknown as Parameters<typeof broker.handleDisconnect>[0],
    JSON.stringify({type:'heartbeat',version:'2.0.0',platform:'linux/amd64'}));
  assert.equal(broker.runtimeReport(workerId)?.version, '2.0.0');
  assert.equal(broker.runtimeReport(workerId)?.update_check_supported, false);
  await assert.rejects(() => broker.dispatchControl(workerId, 'worker.update_check', {}), {code:'WORKER_UPDATE_CHECK_DENIED'});
  const pending = broker.dispatchControl(
    workerId,
    'worker.self_uninstall',
    { confirm: 'REMOVE_THIS_WORKER' },
    { timeoutMs: 1000 },
  );
  await new Promise((resolve) => setImmediate(resolve));
  const outbound = messages.outbound;
  if (!outbound) throw new Error('Worker control job was not sent');
  assert.equal(outbound.type, 'job');
  assert.equal(outbound.operation, 'worker.self_uninstall');
  assert.deepEqual(outbound.payload, { confirm: 'REMOVE_THIS_WORKER' });
  broker.handleMessage(
    ws as unknown as Parameters<typeof broker.handleDisconnect>[0],
    JSON.stringify({
      type: 'result',
      job_id: outbound.job_id,
      ok: true,
      result: { code: 'UNINSTALLED' },
    }),
  );
  assert.deepEqual(await pending, { code: 'UNINSTALLED' });

  await assert.rejects(
    () => broker.dispatchControl(workerId, 'workspace.exec', {}, { timeoutMs: 100 }),
    (error: unknown) =>
      error instanceof Error && 'code' in error && error.code === 'WORKER_CONTROL_OPERATION_DENIED',
  );
  broker.handleMessage(ws as unknown as Parameters<typeof broker.handleDisconnect>[0],
    JSON.stringify({type:'heartbeat',version:'2.1.0',commit:'a'.repeat(40),platform:'linux/amd64',update_check_protocol:1}));
  assert.equal(broker.runtimeReport(workerId)?.update_check_supported,true);
  await assert.rejects(() => broker.dispatchControl(workerId,'worker.update_check',{command:'pwd'}),{code:'WORKER_UPDATE_CHECK_DENIED'});
  await assert.rejects(() => broker.dispatch(workerId,'worker.update_check',{}),{code:'WORKER_UPDATE_CHECK_DENIED'});
  const check = broker.dispatchControl(workerId,'worker.update_check',{},{timeoutMs:1000});
  await new Promise(resolve=>setImmediate(resolve));
  const checked = messages.outbound;
  assert.ok(checked);
  assert.equal(checked.operation,'worker.update_check');
  assert.deepEqual(checked.payload,{});
  broker.handleMessage(ws as unknown as Parameters<typeof broker.handleDisconnect>[0],JSON.stringify({
    type:'result',job_id:checked.job_id,ok:true,result:{code:'MIGRATION_REQUIRED'},
  }));
  assert.deepEqual(await check,{code:'MIGRATION_REQUIRED'});
  broker.close();
  assert.equal(broker.runtimeReport(workerId),null);
});
