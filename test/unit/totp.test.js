import { test } from 'node:test';
import assert from 'node:assert/strict';
import { base32Decode, base32Encode, hotp, totp, verifyTotp, generateTotpSecret, otpauthUri } from '../../src/security/totp.js';

const RFC_SECRET = Buffer.from('12345678901234567890');

test('HOTP bate com os vetores da RFC 4226', () => {
  const expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
  expected.forEach((code, counter) => assert.equal(hotp(RFC_SECRET, counter), code));
});

test('TOTP bate com os vetores SHA1 da RFC 6238 (8 dígitos)', () => {
  const vectors = [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'], [1234567890, '89005924'], [2000000000, '69279037']];
  for (const [t, code] of vectors) assert.equal(hotp(RFC_SECRET, Math.floor(t / 30), 8), code);
});

test('base32 ida e volta', () => {
  assert.equal(base32Encode(RFC_SECRET), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.deepEqual(base32Decode('gezd gnbv gy3t qojq gezd gnbv gy3t qojq'), RFC_SECRET);
  assert.throws(() => base32Decode('abc1'), /base32/);
});

test('verifyTotp aceita o passo atual e um vizinho, e recusa reuso', () => {
  const secret = generateTotpSecret();
  const now = 1_800_000_000_000;
  const code = totp(secret, now);
  const step = verifyTotp(secret, code, { nowMs: now });
  assert.equal(step, Math.floor(now / 30000));
  assert.equal(verifyTotp(secret, totp(secret, now - 30_000), { nowMs: now }), step - 1);
  assert.equal(verifyTotp(secret, totp(secret, now - 90_000), { nowMs: now }), null);
  assert.equal(verifyTotp(secret, code, { nowMs: now, lastUsedStep: step }), null, 'mesmo código não vale duas vezes');
  assert.equal(verifyTotp(secret, '12345', { nowMs: now }), null);
  assert.equal(verifyTotp(secret, undefined, { nowMs: now }), null);
});

test('otpauthUri tem os campos esperados', () => {
  const uri = otpauthUri({ secret: 'ABC', issuer: 'Conector', account: 'a@b.com' });
  assert.match(uri, /^otpauth:\/\/totp\/Conector%3Aa%40b\.com\?/);
  assert.match(uri, /secret=ABC/);
});
