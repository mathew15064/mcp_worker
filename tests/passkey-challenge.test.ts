import assert from 'node:assert/strict';
import test from 'node:test';
import helper from './helper';

void test('Passkey challenge lifecycle uses isolated SQLite storage', async () => {
  const fixture = helper.setupEnv('passkey-challenge');
  try {
    helper.initDb();
    const store = await import('../src/services/passkeyStore.js');
    const { getDb } = await import('../src/db/connection.js');
    const cfg = { origin: 'https://fixture.invalid', rpId: 'fixture.invalid' };
    const id = store.createChallenge('fixture-session-a', 'login', 'fixture-challenge', cfg);
    assert.equal(store.consumeChallenge('fixture-session-b', 'login', id), undefined);
    assert.equal(store.consumeChallenge('fixture-session-a', 'register', id), undefined);
    const consumed = store.consumeChallenge('fixture-session-a', 'login', id);
    assert.equal(consumed?.challenge, 'fixture-challenge');
    assert.equal(consumed?.origin, cfg.origin);
    assert.equal(consumed?.rp_id, cfg.rpId);
    assert.equal(store.consumeChallenge('fixture-session-a', 'login', id), undefined);

    const first = store.createChallenge('fixture-session-a', 'login', 'first', cfg);
    const second = store.createChallenge('fixture-session-a', 'login', 'second', cfg);
    assert.equal(store.consumeChallenge('fixture-session-a', 'login', first), undefined);
    assert.equal(store.consumeChallenge('fixture-session-a', 'login', second)?.challenge, 'second');

    const expired = store.createChallenge('fixture-session-a', 'login', 'expired', cfg);
    getDb().prepare('UPDATE passkey_challenges SET expires_at = 0 WHERE request_id = ?').run(expired);
    assert.equal(store.consumeChallenge('fixture-session-a', 'login', expired), undefined);
  } finally {
    helper.cleanup(fixture.dir);
  }
});
