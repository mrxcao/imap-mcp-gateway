import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openStore } from '../../src/store.js';

const CB = 'https://claude.ai/api/mcp/auth_callback';

test('código de autorização só vale uma vez e fica guardado como hash', () => {
  const s = openStore(':memory:');
  s.createClient({ id: 'c1', name: 'Claude', redirectUris: [CB], nowMs: 1, maxClients: 5 });
  s.saveAuthCode({ code: 'segredo', clientId: 'c1', redirectUri: CB, codeChallenge: 'x', scope: 'mail.read', family: 'f', expiresAt: 10 });
  assert.equal(s.db.prepare('SELECT COUNT(*) n FROM auth_codes WHERE hash = ?').get('segredo').n, 0);
  assert.equal(s.consumeAuthCode('segredo').reused, false);
  assert.equal(s.consumeAuthCode('segredo').reused, true);
  assert.equal(s.consumeAuthCode('outro'), null);
});

test('refresh token: reuso detectado e família revogada', () => {
  const s = openStore(':memory:');
  s.createClient({ id: 'c1', redirectUris: [CB], nowMs: 1, maxClients: 5 });
  s.saveRefreshToken({ token: 'r1', family: 'f', clientId: 'c1', scope: 'mail.read', nowMs: 1, ttlMs: 1000 });
  s.saveRefreshToken({ token: 'r2', family: 'f', clientId: 'c1', scope: 'mail.read', nowMs: 1, ttlMs: 1000 });
  assert.equal(s.consumeRefreshToken('r1').reused, false);
  assert.equal(s.consumeRefreshToken('r1').reused, true);
  assert.equal(s.revokeFamily('f'), 2);
  assert.equal(s.consumeRefreshToken('r2'), null);
});

test('limite de clientes descarta o mais antigo sem tokens', () => {
  const s = openStore(':memory:');
  for (let i = 0; i < 3; i += 1) s.createClient({ id: `c${i}`, redirectUris: [CB], nowMs: i, maxClients: 3 });
  s.saveRefreshToken({ token: 't', family: 'f', clientId: 'c0', scope: 'mail.read', nowMs: 1, ttlMs: 1000 });
  assert.equal(s.createClient({ id: 'c3', redirectUris: [CB], nowMs: 9, maxClients: 3 }), true);
  assert.ok(s.getClient('c0'), 'cliente com token fica');
  assert.equal(s.getClient('c1'), null, 'o mais antigo sem token sai');
});

test('purge apaga o que venceu e clientes ociosos', () => {
  const s = openStore(':memory:');
  s.createClient({ id: 'velho', redirectUris: [CB], nowMs: 0, maxClients: 5 });
  s.createClient({ id: 'ativo', redirectUris: [CB], nowMs: 0, maxClients: 5 });
  s.saveRefreshToken({ token: 't', family: 'f', clientId: 'ativo', scope: 'mail.read', nowMs: 0, ttlMs: 10 * 86_400_000 });
  s.purge(2 * 86_400_000);
  assert.equal(s.getClient('velho'), null);
  assert.ok(s.getClient('ativo'));
});

test('último passo TOTP persiste', () => {
  const s = openStore(':memory:');
  assert.equal(s.lastTotpStep(), -1);
  s.setLastTotpStep(42);
  assert.equal(s.lastTotpStep(), 42);
});
