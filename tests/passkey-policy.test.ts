import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import helper from './helper';

void test('Passkey API configuration and management access controls', async () => {
  const fixture = helper.setupEnv('passkey-policy');
  const previous = process.env.MCP_WORKER_PASSKEYS_ENABLED;
  let server: http.Server | undefined;
  try {
    helper.initDb();
    const settings = (await import('../src/services/runtimeSettingsService.js')).default;
    await settings.load();
    const store = await import('../src/services/passkeyStore.js');
    await settings.set('mcp.public_base_url', 'https://fixture.invalid');
    delete process.env.MCP_WORKER_PASSKEYS_ENABLED;
    assert.equal(store.passkeyConfig().enabled, false);
    process.env.MCP_WORKER_PASSKEYS_ENABLED = '1';
    for (const url of ['http://fixture.invalid', 'https://fixture.invalid/path', 'https://fixture.invalid?q=1', 'https://127.0.0.1']) {
      await settings.set('mcp.public_base_url', url);
      assert.equal(store.passkeyConfig().enabled, false);
    }
    await settings.set('mcp.public_base_url', 'http://localhost:3399');
    assert.deepEqual(store.passkeyConfig(), { enabled: true, origin: 'http://localhost:3399', rpId: 'localhost' });

    const app = (await import('../src/app.js')).default;
    server = http.createServer(app);
    await new Promise<void>(resolve => server!.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + (server.address() as AddressInfo).port;
    await settings.set('mcp.public_base_url', 'http://localhost:' + (server.address() as AddressInfo).port);
    const cfg = store.passkeyConfig();
    const response = await fetch(base + '/api/passkeys/config');
    assert.deepEqual(await response.json(), cfg);
    assert.match(response.headers.get('cache-control') || '', /no-store/);
    assert.equal((await fetch(base + '/api/passkeys')).status, 401);
    const state = await fetch(base + '/api/ui/state?view=%2Flogin');
    const cookie = (state.headers.get('set-cookie') || '').split(';')[0];
    const csrf = (await state.json() as { csrfToken: string }).csrfToken;
    assert.ok(cookie && csrf);
    const post = (path: string, body: object, origin = cfg.origin, token = csrf) =>
      fetch(base + '/api/passkeys' + path, {
        method: 'POST',
        headers: { cookie, origin, 'x-csrf-token': token, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });

    assert.equal((await post('/register/options', {})).status, 401);
    assert.equal((await post('/login/options', {}, 'https://other.invalid')).status, 403);
    assert.equal((await post('/login/options', {}, cfg.origin, '')).status, 403);
    const optionsResponse = await post('/login/options', {});
    assert.equal(optionsResponse.status, 200);
    const data = await optionsResponse.json() as { requestId: string; options: { challenge: string; rpId: string; userVerification: string; allowCredentials: unknown[] } };
    assert.match(data.requestId, /^[a-f0-9]{48}$/);
    assert.ok(data.options.challenge.length >= 32);
    assert.equal(data.options.rpId, 'localhost');
    assert.equal(data.options.userVerification, 'required');
    assert.deepEqual(data.options.allowCredentials, []);
    assert.equal((await fetch(base + '/api/passkeys', { headers: { cookie } })).status, 401);
    const users = (await import('../src/services/userService.js')).default;
    const fixturePassword = 'DisposableFixturePassword2026!';
    const personal = await users.createUser({ username: 'policy-fixture-user', password: fixturePassword });
    assert.ok(personal);
    for (const account of [
      { username: process.env.ADMIN_USERNAME!, password: process.env.ADMIN_PASSWORD!, view: '/admin' },
      { username: 'policy-fixture-user', password: fixturePassword, view: '/account' },
    ]) {
      const loginState = await fetch(base + '/api/ui/state?view=%2Flogin');
      const loginCookie = (loginState.headers.get('set-cookie') || '').split(';')[0];
      const loginCsrf = (await loginState.json() as { csrfToken: string }).csrfToken;
      const login = await fetch(base + '/login', {
        method: 'POST',
        headers: { cookie: loginCookie, accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ username: account.username, password: account.password, _csrf: loginCsrf }),
      });
      assert.equal(login.status, 200);
      assert.deepEqual(await login.json(), { redirectTo: account.view });
      const authCookie = (login.headers.get('set-cookie') || '').split(';')[0];
      assert.ok(authCookie && authCookie !== loginCookie);
      const uiState = await fetch(base + '/api/ui/state?view=' + encodeURIComponent(account.view), { headers: { cookie: authCookie } });
      assert.equal(uiState.status, 200);
      const authCsrf = (await uiState.json() as { csrfToken: string }).csrfToken;
      const listed = await fetch(base + '/api/passkeys', { headers: { cookie: authCookie } });
      assert.equal(listed.status, 200);
      assert.deepEqual(await listed.json(), { data: [] });
      const registrationOptions = (password: string) => fetch(base + '/api/passkeys/register/options', {
        method: 'POST',
        headers: { cookie: authCookie, origin: cfg.origin, 'x-csrf-token': authCsrf, 'content-type': 'application/json' },
        body: JSON.stringify({ password }),
      });
      assert.equal((await registrationOptions('incorrect')).status, 403);
      const registration = await registrationOptions(account.password);
      assert.equal(registration.status, 200);
      const issued = await registration.json() as { options: { rp: { id: string }, user: { name: string }, authenticatorSelection: { residentKey: string; userVerification: string } } };
      assert.equal(issued.options.rp.id, cfg.rpId);
      assert.equal(issued.options.user.name, account.username);
      assert.equal(issued.options.authenticatorSelection.residentKey, 'required');
      assert.equal(issued.options.authenticatorSelection.userVerification, 'required');
    }
    process.env.MCP_WORKER_PASSKEYS_ENABLED = '0';
    assert.equal((await post('/login/options', {})).status, 503);
  } finally {
    if (previous === undefined) delete process.env.MCP_WORKER_PASSKEYS_ENABLED;
    else process.env.MCP_WORKER_PASSKEYS_ENABLED = previous;
    if (server) await new Promise<void>(resolve => server!.close(() => resolve()));
    helper.cleanup(fixture.dir);
  }
});
