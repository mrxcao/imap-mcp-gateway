import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, verifyPassword, isPhcArgon2 } from '../../src/security/password.js';

test('hash argon2id no formato PHC e verificação', async () => {
  const hash = await hashPassword('uma senha bem longa');
  assert.ok(isPhcArgon2(hash), hash);
  assert.match(hash, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
  assert.equal(await verifyPassword(hash, 'uma senha bem longa'), true);
  assert.equal(await verifyPassword(hash, 'uma senha bem longA'), false);
  assert.equal(await verifyPassword(hash, ''), false);
});

test('salt diferente a cada hash', async () => {
  assert.notEqual(await hashPassword('mesma senha 123'), await hashPassword('mesma senha 123'));
});

test('recusa senha curta e hash malformado', async () => {
  await assert.rejects(hashPassword('curta'), /12 caracteres/);
  assert.equal(await verifyPassword('$argon2i$v=19$m=1,t=1,p=1$aaaa$bbbb', 'x'), false);
  assert.equal(await verifyPassword('lixo', 'x'), false);
});
