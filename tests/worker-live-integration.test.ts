import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync, type SpawnOptionsWithoutStdio } from 'node:child_process';

const enabled = process.env.MCP_WORKER_ISOLATED_WORKER_TEST === '1';

async function waitFor<T>(
  check: () => Promise<T> | T,
  timeoutMs = 12_000,
): Promise<NonNullable<T>> {
  const started = Date.now();
  let lastError: unknown = null;
  while (Date.now() - started < timeoutMs) {
    try {
      const value = await check();
      if (value) return value;
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  if (lastError)
    throw lastError instanceof Error
      ? lastError
      : new Error(typeof lastError === 'string' ? lastError : 'Unknown worker integration failure');
  throw new Error('Timed out waiting for worker integration state.');
}

function runCommand(command: string, args: string[], options: SpawnOptionsWithoutStdio = {}) {
  return new Promise<{ status: number; stdout: string; stderr: string }>((resolve, reject) => {
    const child = spawn(command, args, { ...options, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.once('error', reject);
    child.once('close', (code) =>
      resolve({ status: Number.isInteger(code) ? Number(code) : 1, stdout, stderr }),
    );
  });
}

void test(
  'real outbound worker executes MCP workspace, file and persistent direct-shell operations without SSH or tmux',
  { skip: !enabled },
  async (t) => {
    assert.ok(
      fs.existsSync('/.dockerenv'),
      'Worker installer test must run inside a disposable Docker container',
    );
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'worker_mcp-live-'));
    const workRoot = path.join(dir, 'workspace');
    fs.mkdirSync(workRoot, { recursive: true });
    const appKey = crypto.createHash('sha256').update('worker-live-app-key').digest('base64');
    Object.assign(process.env, {
      NODE_ENV: 'test',
      HOST: '127.0.0.1',
      PORT: '0',
      DATABASE_PATH: path.join(dir, 'missing.sqlite'),
      BOOTSTRAP_CONFIG_PATH: path.join(dir, 'bootstrap-config.json'),
      SESSION_SECRET: 'worker-live-session-secret-that-is-long-enough-2026',
      ADMIN_USERNAME: 'admin',
      ADMIN_PASSWORD: 'WorkerLiveAdmin2026!',
      APP_ENCRYPTION_KEY: appKey,
      TERMINAL_CREDENTIAL_KEY: appKey,
      MCP_PUBLIC_BASE_URL: 'http://127.0.0.1:3333',
      MCP_ENABLED: 'true',
      LOGIN_RATE_LIMIT_MAX: '1000',
    });

    const databaseManager = (await import('../src/db/databaseManager.js')).default;
    const runtimeSettings = (await import('../src/services/runtimeSettingsService.js')).default;
    databaseManager.resetForTests();
    runtimeSettings.resetForTests();
    const { runMigrations } = await import('../src/db/migrations.js');
    runMigrations();
    await databaseManager.initialize();
    await runtimeSettings.seedDefaults(databaseManager.getAdapter());
    assert.equal(databaseManager.status().state, 'READY');

    const app = (await import('../src/app.js')).default;
    const workerRepo = (await import('../src/repositories/workerRepository.js')).default;
    const workerBroker = (await import('../src/services/workerConnectionBroker.js')).default;
    const terminalMcpService = (await import('../src/services/terminalMcpService.js')).default;
    const server = http.createServer(app);
    workerBroker.attach(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    const userHome = path.join(dir, 'worker-user');
    fs.mkdirSync(userHome, { recursive: true });
    const workerHome = path.join(userHome, '.worker_mcp');
    const statePath = path.join(workerHome, 'state.json');
    const cliPath = path.join(userHome, '.local', 'bin', 'worker_mcp');
    const cliEnv = {
      ...process.env,
      HOME: userHome,
      MCP_WORKER_WORKER_HOME: workerHome,
      MCP_WORKER_WORKER_SKIP_SERVICE: '1',
      MCP_WORKER_WORKER_INSTALL_ROOT: path.join(userHome, '.local', 'share', 'worker_mcp'),
      MCP_WORKER_WORKER_BIN_DIR: path.join(userHome, '.local', 'bin'),
      PATH: `${path.join(userHome, '.local', 'bin')}:${process.env.PATH}`,
    };
    t.after(async () => {
      try {
        spawnSync(cliPath, ['stop'], { cwd: workRoot, env: cliEnv, encoding: 'utf8' });
      } catch {}
      try {
        workerBroker.close();
      } catch {}
      try {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      } catch {}
      try {
        await databaseManager.close();
      } catch {}
      fs.rmSync(dir, { recursive: true, force: true });
    });

    await runtimeSettings.set('mcp.public_base_url', baseUrl);
    const loginPage = await fetch(baseUrl + '/login');
    const initialCookie = (loginPage.headers.get('set-cookie') || '').split(';')[0];
    const csrf = (html: string) => html.match(/name="_csrf" value="([^"]+)"/)?.[1] || '';
    const signedIn = await fetch(baseUrl + '/login', {
      method: 'POST',
      redirect: 'manual',
      headers: { cookie: initialCookie, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        _csrf: csrf(await loginPage.text()),
        username: 'admin',
        password: process.env.ADMIN_PASSWORD || '',
      }),
    });
    assert.equal(signedIn.status, 302);
    const cookie = (signedIn.headers.get('set-cookie') || '').split(';')[0];
    async function getPage(url: string) {
      const r = await fetch(baseUrl + url, { headers: { cookie } });
      assert.equal(r.status, 200);
      return r.text();
    }
    async function submit(url: string, fields: Record<string, string>) {
      return fetch(baseUrl + url, {
        method: 'POST',
        redirect: 'manual',
        headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(fields),
      });
    }
    const initialGuide = await getPage('/admin/onboarding');
    assert.match(initialGuide, /data-onboarding-status="blocked"/);
    assert.match(initialGuide, /Blocked: signed Worker release not approved/);
    assert.match(initialGuide, /data-chatgpt-verification="unverified"/);
    assert.match(initialGuide, /data-onboarding-step="2" data-complete="true"/);
    assert.match(initialGuide, /Loopback HTTP/);
    assert.doesNotMatch(initialGuide, /br_sec_|br_enroll_/);

    await runtimeSettings.set('mcp.enabled', 'false');
    assert.match(
      await getPage('/admin/onboarding'),
      /data-onboarding-step="3" data-complete="false"/,
    );
    await runtimeSettings.set('mcp.enabled', 'true');
    const workersHtml = await getPage('/admin/workers');
    const enrollmentResponse = await submit('/admin/workers/enrollment', {
      _csrf: csrf(workersHtml),
      ttl_seconds: '600',
    });
    assert.equal(
      enrollmentResponse.status,
      302,
      'Admin may enroll manually built development Workers',
    );
    const installPage = await getPage('/admin/workers');
    assert.match(installPage, /id="worker-enrollment-token"/);
    const enrollmentToken = installPage.match(/br_enroll_[A-Za-z0-9_-]+/)?.[0];
    assert.ok(enrollmentToken);
    assert.doesNotMatch(await getPage('/admin/workers'), /id="worker-enrollment-token"/);

    // E2E exercises a manually compiled Worker. Public signed downloads remain HTTP 503.
    const enrollment = { token: enrollmentToken };

    // E2E starts a trusted, locally compiled Go test fixture in disposable Docker.
    // Public unsigned download is forbidden; the dedicated signed-release suite
    // verifies the cryptographic installer on each native runner.
    const installRoot = cliEnv.MCP_WORKER_WORKER_INSTALL_ROOT;
    const currentDir = path.join(installRoot, 'current');
    const currentBinary = path.join(currentDir, 'worker_mcp');
    fs.mkdirSync(currentDir, { recursive: true });
    fs.mkdirSync(path.dirname(cliPath), { recursive: true });
    fs.mkdirSync(workerHome, { recursive: true });
    fs.copyFileSync(path.resolve(__dirname, '../worker/bin/worker_mcp-linux-amd64'), currentBinary);
    fs.chmodSync(currentBinary, 0o755);
    fs.symlinkSync(currentBinary, cliPath);
    fs.writeFileSync(path.join(workerHome, 'default-server'), baseUrl + '\n');
    fs.writeFileSync(path.join(workerHome, 'install-root'), installRoot + '\n');
    fs.writeFileSync(
      path.join(workerHome, 'bin-path'),
      path.join(path.dirname(cliPath), 'worker_mcp') + '\n',
    );
    assert.equal(fs.existsSync(cliPath), true, 'isolated test runtime must be executable');

    const loginResult = await runCommand(
      cliPath,
      [
        'login',
        '--token',
        enrollment.token,
        '--roots',
        workRoot,
        '--name',
        'Live Worker',
        '--profile',
        'Live Worker Profile',
        '--allow-shell',
        '--insecure-http',
      ],
      {
        cwd: workRoot,
        env: cliEnv,
      },
    );
    const childOutput = `${loginResult.stdout || ''}${loginResult.stderr || ''}`;
    assert.equal(loginResult.status, 0, childOutput);
    assert.match(childOutput, /execution profile=Live Worker Profile/);
    assert.match(childOutput, /connected profile=Live Worker Profile/);

    const worker = await waitFor(async () => {
      const row = await workerRepo.findWorkerByName('Live Worker');
      return row?.status === 'online' && workerBroker.isOnline(row.id) ? row : null;
    }).catch((error) => {
      throw new Error(
        `${error instanceof Error ? error.message : String(error)}\nworker output:\n${childOutput}`,
      );
    });
    // Exercise the actual compiled Go Worker over the authenticated WSS channel.
    const runtimeReport = await waitFor(() => {
      const report = workerBroker.runtimeReport(worker.id);
      return report?.update_check_supported ? report : null;
    });
    assert.match(runtimeReport.version || '', /^\d+\.\d+\.\d+$/);
    assert.match(runtimeReport.commit || '', /^[0-9a-f]{40}$/);
    assert.equal(runtimeReport.platform, 'linux/amd64');
    assert.deepEqual(await workerBroker.dispatchControl(worker.id, 'worker.update_check', {}, { timeoutMs: 5000 }), { code: 'INVALID_ORIGIN' });
    // Loopback HTTP is allowed for this enrollment fixture, not for updates.
    assert.ok(fs.existsSync(statePath));
    const stateText = fs.readFileSync(statePath, 'utf8');
    const configText = fs.readFileSync(path.join(workerHome, 'config.json'), 'utf8');
    const enrollmentTokenPattern = new RegExp(
      enrollment.token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
    );
    assert.doesNotMatch(stateText, enrollmentTokenPattern);
    assert.doesNotMatch(configText, enrollmentTokenPattern);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(statePath).mode & 0o777, 0o600);
      assert.equal(fs.statSync(path.join(workerHome, 'config.json')).mode & 0o777, 0o600);
    }

    const autoProfile = await workerRepo.findProfileByName('Live Worker Profile');
    assert.ok(autoProfile);
    assert.equal(autoProfile.worker_id, worker.id);
    assert.equal('tmux_session' in autoProfile ? autoProfile.tmux_session : undefined, '');

    const exec = await terminalMcpService.workspaceExec('Live Worker Profile', 'printf worker-ok', {
      cwd: workRoot,
      timeoutMs: 5000,
    });
    assert.equal(exec.exit_code, 0);
    assert.equal(exec.stdout, 'worker-ok');

    const filePath = path.join(workRoot, 'worker.txt');
    const written = await terminalMcpService.fileWrite(
      'Live Worker Profile',
      filePath,
      'outbound-worker-file\n',
      { createDirs: false },
    );
    assert.equal(written.path, filePath);
    const read = await terminalMcpService.fileRead('Live Worker Profile', filePath);
    assert.equal(read.text, 'outbound-worker-file\n');

    const status = await terminalMcpService.status('Live Worker Profile');
    assert.equal(status.status, 'READY');
    assert.equal(status.pane_count, 1);
    await terminalMcpService.send('Live Worker Profile', 'printf "direct-shell-worker-ok\\n"', {
      submit: true,
    });
    await new Promise((resolve) => setTimeout(resolve, 150));
    const terminal = await terminalMcpService.read('Live Worker Profile', 30);
    assert.match(terminal.text, /direct-shell-worker-ok/);

    assert.match(await getPage('/admin/onboarding'), /data-onboarding-status="blocked"/);
    const clientsHtml = await getPage('/admin/clients?first_call=local');
    assert.match(clientsHtml, /http:\/\/127\.0\.0\.1:43871\/callback/);
    assert.doesNotMatch(clientsHtml, /value="mcp_worker.terminal" checked/);
    assert.doesNotMatch(clientsHtml, /value="offline_access" checked/);
    const created = await submit('/admin/clients', {
      _csrf: csrf(clientsHtml),
      display_name: 'First read-only client',
      redirect_uris: 'http://127.0.0.1:43871/callback',
      scopes: 'mcp_worker.read',
    });
    assert.equal(created.status, 302);
    const oneTime = await getPage('/admin/clients');
    const firstId = oneTime.match(/id="new-client-id"[^>]*>([^<]+)/)?.[1] || '';
    const firstSecret = oneTime.match(/id="new-client-secret"[^>]*>([^<]+)/)?.[1] || '';
    assert.doesNotMatch(await getPage('/admin/clients'), /id="new-client-secret"/);
    assert.match(
      await getPage('/admin/onboarding'),
      /data-onboarding-step="5" data-complete="true"/,
    );
    const first = spawn(
      process.execPath,
      [path.resolve(__dirname, '../scripts/first-mcp-call.js'), baseUrl],
      {
        env: {
          ...process.env,
          MCP_WORKER_FIRST_CLIENT_ID: firstId,
          MCP_WORKER_FIRST_CLIENT_SECRET: firstSecret,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    let firstOutput = '';
    first.stdout.on('data', (chunk) => {
      firstOutput += chunk;
    });
    first.stderr.on('data', (chunk) => {
      firstOutput += chunk;
    });
    const finished = new Promise<number | null>((resolve, reject) => {
      first.once('error', reject);
      first.once('close', resolve);
    });
    t.after(() => {
      if (first.exitCode === null) first.kill();
    });
    const authUrl = await waitFor(
      () => firstOutput.match(/http:\/\/127\.0\.0\.1:\d+\/oauth\/authorize\?[^\s]+/)?.[0],
    );
    const authParams = Object.fromEntries(new URL(authUrl).searchParams);
    const consent = await fetch(authUrl, { headers: { cookie } });
    assert.equal(consent.status, 200);
    const approved = await submit('/oauth/authorize', {
      ...authParams,
      _csrf: csrf(await consent.text()),
      action: 'allow',
    });
    assert.equal(approved.status, 302);
    const callback = approved.headers.get('location');
    const wrong = new URL(callback || '');
    wrong.searchParams.set('state', 'invalid');
    assert.equal((await fetch(wrong)).status, 400);
    assert.equal((await fetch(callback || '')).status, 200);
    assert.equal(await finished, 0, 'first-call helper failed');
    assert.match(firstOutput, /PASS runtime_info/);
    assert.ok(!firstOutput.includes(firstSecret));
    await waitFor(async () => {
      const guide = await getPage('/admin/onboarding');
      return (
        guide.includes('data-onboarding-step="6" data-complete="true"') &&
        guide.includes('data-onboarding-status="blocked"') &&
        guide.includes('data-chatgpt-verification="unverified"')
      );
    });
    console.log(
      'ONBOARDING PASS: admin login, live Worker, one-time client secret, browser consent, PKCE callback, first MCP call, audit progress',
    );

    // Exercise the actual authenticated HTTP MCP transport against the live Worker.
    const { issueToken, parseMcpResponse } = (await import('./helper.js')).default;
    const { token } = await issueToken();
    let requestId = 0;
    const called = new Set();
    interface RpcResult {
      tools?: { name: string }[];
      structuredContent?: Record<string, unknown>;
      content?: Array<{ type: string; text: string }>;
    }
    async function rpc(method: string, params: Record<string, unknown>): Promise<RpcResult> {
      const response = await fetch(baseUrl + '/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          authorization: 'Bearer ' + token.access_token,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++requestId, method, params }),
      });
      assert.equal(response.status, 200);
      const body = await parseMcpResponse(response);
      assert.ok(!body.error, JSON.stringify(body.error));
      assert.ok(!body.result?.isError, JSON.stringify(body.result));
      if (!body.result) throw new Error('MCP response missing result');
      return body.result;
    }
    const catalog = (await rpc('tools/list', {})).tools || [];
    assert.equal(catalog.length, 15);
    const profile = 'Live Worker Profile';
    async function call(
      name: string,
      args: Record<string, unknown> = {},
    ): Promise<Record<string, unknown>> {
      const result = await rpc('tools/call', { name, arguments: args });
      called.add(name);
      console.log('MCP PASS ' + name);
      return (
        result.structuredContent ||
        (JSON.parse(result.content?.[0]?.text || '{}') as Record<string, unknown>)
      );
    }
    const runtime = await call('runtime_info');
    assert.equal(runtime.tool_count, 15);
    assert.equal(
      runtime.tool_schema_hash,
      'aedace47f553524f528b8f9e0330e911e37003308fe5c7dcb674c563009b86c1',
    );
    const targets = await call('terminal_list');
    assert.ok(Array.isArray(targets.terminals));
    assert.ok(targets.terminals.some((target: unknown) =>
      typeof target === 'object' && target !== null && 'worker_id' in target &&
      target.worker_id === worker.id));
    assert.equal(
      (
        await call('workspace_exec', {
          worker: worker.id,
          cwd: workRoot,
          command:
            'git init -q && git add worker.txt && git -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm initial',
        })
      ).exit_code,
      0,
    );
    const readMcp = await call('file_read', { profile, path: filePath });
    assert.equal(readMcp.text, 'outbound-worker-file\n');
    await call('file_patch', {
      profile,
      path: filePath,
      old_text: 'outbound-worker-file',
      new_text: 'mcp-patched',
      expected_sha256: readMcp.sha256,
    });
    await call('file_write', {
      profile,
      path: path.join(workRoot, 'new.txt'),
      content: 'mcp-created\n',
    });
    const snapshot = await call('repo_snapshot', { profile, repo: workRoot });
    assert.equal(snapshot.dirty, true);
    const diff = await call('git_diff', { profile, repo: workRoot });
    assert.match(JSON.stringify(diff), /mcp-patched/);
    const search = await call('code_search', { profile, cwd: workRoot, query: 'mcp-patched' });
    assert.match(JSON.stringify(search), /worker.txt/);
    const artifact = await call('artifact_collect', { profile, path: filePath });
    assert.match(JSON.stringify(artifact), /mcp-patched/);
    assert.equal(
      (await call('check_run', { profile, cwd: workRoot, command: 'test -f new.txt' })).exit_code,
      0,
    );
    const proc = await call('process_start', {
      profile,
      cwd: workRoot,
      command: 'echo mcp-live-process; sleep 60',
    });
    const process_id = String(proc.process_id);
    assert.match(process_id, /^brproc-/);
    await call('process_status', { profile, process_id });
    await waitFor(async () =>
      JSON.stringify(await call('process_logs', { profile, process_id })).includes(
        'mcp-live-process',
      ),
    );
    await call('process_stop', { profile, process_id });
    assert.deepEqual([...called].sort(), catalog.map((tool) => tool.name).sort());

    assert.match(
      spawnSync(cliPath, ['status'], { cwd: workRoot, env: cliEnv, encoding: 'utf8' }).stdout,
      /status: RUNNING/,
    );

    // Even with a running, enrolled Worker, the unapproved public installer
    // must refuse installation and leave binary, identity and config intact.
    const identityBefore = fs.readFileSync(statePath);
    const configBefore = fs.readFileSync(path.join(workerHome, 'config.json'));
    const binaryBefore = fs.readFileSync(currentBinary);
    await waitFor(() => workerBroker.isOnline(worker.id));
    const scriptPath = path.join(dir, 'unapproved-public-install.sh');
    const installerResponse = await fetch(baseUrl + '/worker/install.sh');
    assert.equal(installerResponse.status, 503, 'Unapproved installer must be unavailable');
    assert.equal(installerResponse.headers.get('cache-control'), 'no-store');
    const download = await runCommand(
      'curl',
      ['-fsSL', baseUrl + '/worker/install.sh', '-o', scriptPath],
      { cwd: workRoot, env: cliEnv },
    );
    assert.equal(download.status, 22, 'curl must reject HTTP 503, not download a script');
    assert.equal(fs.existsSync(scriptPath), false);
    await waitFor(() => workerBroker.isOnline(worker.id));
    await waitFor(() => workerBroker.isOnline(worker.id));
    assert.deepEqual(fs.readFileSync(currentBinary), binaryBefore);
    assert.deepEqual(fs.readFileSync(statePath), identityBefore);
    assert.deepEqual(fs.readFileSync(path.join(workerHome, 'config.json')), configBefore);
    assert.ok(workerBroker.isOnline(worker.id));
    assert.equal(
      (
        await terminalMcpService.workspaceExec('Live Worker Profile', 'printf pending-verified', {
          cwd: workRoot,
        })
      ).stdout,
      'pending-verified',
    );
    console.log(
      'LIFECYCLE PASS: pending public installer cannot mutate live identity, config or binary',
    );

    const stopLegacy = await runCommand(cliPath, ['stop'], { cwd: workRoot, env: cliEnv });
    assert.equal(stopLegacy.status, 0, stopLegacy.stdout + stopLegacy.stderr);
    await waitFor(() => !workerBroker.isOnline(worker.id));
    const migrateBinary = path.resolve(__dirname, '../worker/bin/worker_mcp-linux-amd64');
    const migrateDigest = crypto.createHash('sha256').update(fs.readFileSync(migrateBinary)).digest('hex');
    const migrateEnv = { ...cliEnv, MCP_WORKER_WORKER_HOME: '' };
    const migrationCheck = await runCommand(migrateBinary, ['migrate', '--check'], { cwd: workRoot, env: migrateEnv });
    assert.equal(migrationCheck.status, 0, migrationCheck.stdout + migrationCheck.stderr);
    const migrated = await runCommand(migrateBinary, ['migrate', '--sha256', migrateDigest, '--yes'], { cwd: workRoot, env: migrateEnv });
    assert.equal(migrated.status, 0, migrated.stdout + migrated.stderr);
    const migratedHome = path.join(userHome, '.mcp_worker');
    const migratedCli = path.join(userHome, '.local', 'bin', 'mcp_worker');
    t.after(() => {
      if (fs.existsSync(migratedCli))
        spawnSync(migratedCli, ['stop'], { cwd: workRoot, env: migrateEnv });
    });
    assert.equal(fs.existsSync(workerHome), false);
    assert.deepEqual(fs.readFileSync(path.join(migratedHome, 'state.json')), identityBefore);
    assert.deepEqual(fs.readFileSync(path.join(migratedHome, 'config.json')), configBefore);
    assert.equal(fs.existsSync(path.join(userHome, '.local', 'share', 'worker_mcp')), false);
    const migratedStart = await runCommand(migratedCli, ['start'], { cwd: workRoot, env: migrateEnv });
    assert.equal(migratedStart.status, 0, migratedStart.stdout + migratedStart.stderr);
    await waitFor(async () => {
      const row = await workerRepo.findWorkerByName('Live Worker');
      return row?.id === worker.id && row.status === 'online' && workerBroker.isOnline(worker.id);
    });
    const migrationProbe = await call('workspace_exec', { worker: worker.id, cwd: workRoot, command: 'printf migrated-worker-ok' });
    assert.equal(migrationProbe.stdout, 'migrated-worker-ok');
    console.log('MIGRATION LIVE PASS: offline unsigned legacy migration preserved identity and reconnected');
    const uninstallResult = await runCommand(migratedCli, ['uninstall', '--yes'], { cwd: workRoot, env: migrateEnv });
    assert.equal(uninstallResult.status, 0, uninstallResult.stdout + uninstallResult.stderr);
    assert.equal(fs.existsSync(migratedHome), false);
    assert.equal(fs.existsSync(migratedCli), false);
    assert.equal(fs.existsSync(cliPath), false);
    await waitFor(() => !workerBroker.isOnline(worker.id));

    // Switch the isolated broker to a real TLS listener while keeping the
    // original HTTP test client and disposable database for assertions.
    // Trust only the locally generated fixture certificate in the Go child.
    const certPath = path.join(dir, 'worker-test.crt');
    const keyPath = path.join(dir, 'worker-test.key');
    const certResult = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-days', '1', '-keyout', keyPath, '-out', certPath, '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { encoding: 'utf8', timeout: 15000 });
    assert.equal(certResult.status, 0, 'Test TLS certificate generation failed');
    workerBroker.close();
    const tlsServer = https.createServer({ key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) }, app);
    workerBroker.attach(tlsServer);
    await new Promise<void>(resolve => tlsServer.listen(0, '127.0.0.1', resolve));
    const tlsBase = `https://127.0.0.1:${(tlsServer.address() as AddressInfo).port}`;
    t.after(async () => {
      workerBroker.close();
      await new Promise<void>(resolve => tlsServer.close(() => resolve()));
    });

    // Exercise the new Dev installer through real HTTPS enrollment and WSS.
    const canonicalHome = path.join(dir, 'canonical-user');
    fs.mkdirSync(canonicalHome, { mode: 0o700 });
    const canonicalState = path.join(canonicalHome, '.mcp_worker');
    const canonicalCli = path.join(canonicalHome, '.local', 'bin', 'mcp_worker');
    const canonicalEnv = {
      ...cliEnv,
      HOME: canonicalHome,
      SSL_CERT_FILE: certPath,
      MCP_WORKER_WORKER_HOME: '',
      MCP_WORKER_WORKER_INSTALL_ROOT: '',
      MCP_WORKER_WORKER_BIN_DIR: '',
      PATH: path.join(canonicalHome, '.local', 'bin') + ':' + process.env.PATH,
    };
    const downloaded = path.resolve(__dirname, '../worker/bin/worker_mcp-linux-amd64');
    const checksum = crypto.createHash('sha256').update(fs.readFileSync(downloaded)).digest('hex');
    const installArgs = ['install', '--sha256', checksum];
    const runNew = async (args: string[], executable = canonicalCli, expectSuccess = true) => {
      const result = await runCommand(executable, args, { cwd: workRoot, env: canonicalEnv });
      assert.equal(result.status === 0, expectSuccess, result.stdout + result.stderr);
      return result;
    };
    t.after(() => {
      if (fs.existsSync(canonicalCli))
        spawnSync(canonicalCli, ['stop'], { cwd: workRoot, env: canonicalEnv });
    });
    await runNew(installArgs, downloaded);
    const newEnrollment = await submit('/admin/workers/enrollment', {
      _csrf: csrf(await getPage('/admin/workers')), ttl_seconds: '600',
    });
    assert.equal(newEnrollment.status, 302);
    const newToken = (await getPage('/admin/workers')).match(/br_enroll_[A-Za-z0-9_-]+/)?.[0];
    assert.ok(newToken);
    const enrolled = await runNew(['login', '--server', tlsBase, '--token', newToken,
      '--roots', workRoot, '--name', 'Canonical Dev Worker', '--profile', 'Canonical Dev Profile',
      '--allow-shell']);
    assert.match(enrolled.stdout, /connected profile=Canonical Dev Profile/);
    const canonicalWorker = await waitFor(async () => {
      const row = await workerRepo.findWorkerByName('Canonical Dev Worker');
      return row?.status === 'online' && workerBroker.isOnline(row.id) ? row : null;
    });
    const canonicalId = canonicalWorker.id;
    const identityFile = path.join(canonicalState, 'state.json');
    const configFile = path.join(canonicalState, 'config.json');
    const identity = fs.readFileSync(identityFile);
    const configuration = fs.readFileSync(configFile);
    assert.equal(JSON.parse(identity.toString()).worker_id, canonicalId);

    async function assertRoundTrip() {
      await waitFor(async () => {
        const row = await workerRepo.findWorkerByName('Canonical Dev Worker');
        const report = workerBroker.runtimeReport(canonicalId);
        return row?.id === canonicalId && row.status === 'online' &&
          workerBroker.isOnline(canonicalId) && report?.version === '2.4.0' && report.commit;
      });
      const nonce = crypto.randomBytes(12).toString('hex');
      const result = await call('workspace_exec', {
        worker: canonicalId, cwd: workRoot, command: 'printf %s ' + nonce,
      });
      assert.equal(result.exit_code, 0);
      assert.equal(result.stdout, nonce);
      assert.deepEqual(fs.readFileSync(identityFile), identity);
    }
    await assertRoundTrip();
    console.log('CANONICAL WSS PASS: verified TLS enrollment, Server Online, heartbeat and MCP nonce round trip');
    const pidBeforeCheck = fs.readFileSync(path.join(canonicalState, 'worker.pid'), 'utf8');
    const receiptBeforeCheck = JSON.parse(fs.readFileSync(path.join(canonicalState, 'connection-receipt.json'), 'utf8'));
    const connectionCheck = await runNew(['connection', 'test']);
    assert.match(connectionCheck.stdout, /connection: VERIFIED/);
    assert.ok(connectionCheck.stdout.includes(canonicalId));
    const receiptAfterCheck = JSON.parse(fs.readFileSync(path.join(canonicalState, 'connection-receipt.json'), 'utf8'));
    assert.ok(Date.parse(receiptAfterCheck.received_at) > Date.parse(receiptBeforeCheck.received_at));
    assert.equal(fs.readFileSync(path.join(canonicalState, 'worker.pid'), 'utf8'), pidBeforeCheck);
    await assertRoundTrip();
    console.log('CANONICAL LIVE PASS: connection test observes fresh Server ACK without replacing live socket');


    await runNew(['stop']);
    await waitFor(() => !workerBroker.isOnline(canonicalId));
    assert.match((await runNew(['connection', 'test'], canonicalCli, false)).stderr, /WORKER_NOT_RUNNING/);
    // An unreachable endpoint must not produce a false CONNECTED result.
    const badConfig = { ...JSON.parse(configuration.toString()), server_url: 'https://127.0.0.1:1' };
    fs.writeFileSync(configFile, JSON.stringify(badConfig), { mode: 0o600 });
    const failed = await runNew(['start'], canonicalCli, false);
    assert.match(failed.stderr, /WORKER_(CONNECT_TIMEOUT|START_FAILED)/);
    assert.equal(workerBroker.isOnline(canonicalId), false);
    fs.writeFileSync(configFile, configuration, { mode: 0o600 });
    await runNew(['start']);
    await assertRoundTrip();
    await runNew(['restart']);
    await assertRoundTrip();
    console.log('CANONICAL LIVE PASS: bad endpoint rejected, restore and restart reconnect same identity');

    await runNew(['uninstall', '--yes', '--keep-config']);
    await waitFor(() => !workerBroker.isOnline(canonicalId));
    assert.deepEqual(fs.readFileSync(identityFile), identity);
    assert.deepEqual(fs.readFileSync(configFile), configuration);
    assert.equal(fs.existsSync(canonicalCli), false);
    await runNew(installArgs, downloaded);
    await runNew(['start']);
    await assertRoundTrip();
    await runNew(['uninstall', '--yes']);
    await waitFor(() => !workerBroker.isOnline(canonicalId));
    assert.equal(fs.existsSync(canonicalState), false);
    assert.equal(fs.existsSync(canonicalCli), false);
    console.log('CANONICAL LIVE PASS: uninstall, reinstall retained identity, reconnect and full local removal');
  },
);
