import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SignJWT, UnsecuredJWT } from 'jose';
import { createAccessTokens, verifyPkce, isValidCodeChallenge, safeEqual } from '../../src/security/tokens.js';

test('PKCE S256 com o vetor da RFC 7636 (apêndice B)', () => {
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const challenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
  assert.ok(isValidCodeChallenge(challenge));
  assert.equal(verifyPkce(verifier, challenge), true);
  assert.equal(verifyPkce(`${verifier}x`, challenge), false);
  assert.equal(verifyPkce('curto', challenge), false);
  assert.equal(isValidCodeChallenge('plain-text'), false);
});

test('safeEqual', () => {
  assert.equal(safeEqual('abc', 'abc'), true);
  assert.equal(safeEqual('abc', 'abcd'), false);
});

const opts = { secret: 'x'.repeat(48), issuer: 'https://mcp.ex.com', audience: 'https://mcp.ex.com/mcp', ttlSeconds: 900 };
const now = 1_800_000_000_000;

test('JWT de acesso: assina e valida', async () => {
  const t = createAccessTokens(opts);
  const jwt = await t.sign({ clientId: 'c1', scope: 'mail.read', nowMs: now });
  const header = JSON.parse(Buffer.from(jwt.split('.')[0], 'base64url'));
  assert.deepEqual(header, { alg: 'HS256', typ: 'at+jwt' });
  const p = await t.verify(jwt, { nowMs: now + 1000 });
  assert.equal(p.scope, 'mail.read');
  assert.equal(p.client_id, 'c1');
  assert.equal(p.exp - p.iat, 900);
});

test('JWT de acesso: recusa vencido, outro público, outro segredo e alg none', async () => {
  const t = createAccessTokens(opts);
  const jwt = await t.sign({ clientId: 'c1', scope: 'mail.read', nowMs: now });
  await assert.rejects(t.verify(jwt, { nowMs: now + 901_000 + 5000 }));
  await assert.rejects(createAccessTokens({ ...opts, audience: 'https://outro/mcp' }).verify(jwt, { nowMs: now }));
  await assert.rejects(createAccessTokens({ ...opts, secret: 'y'.repeat(48) }).verify(jwt, { nowMs: now }));

  const none = new UnsecuredJWT({ scope: 'mail.read', client_id: 'c1' })
    .setIssuer(opts.issuer).setAudience(opts.audience).setIssuedAt(now / 1000).setExpirationTime(now / 1000 + 60).encode();
  await assert.rejects(t.verify(none, { nowMs: now }));

  const wrongTyp = await new SignJWT({ scope: 'mail.read', client_id: 'c1' })
    .setProtectedHeader({ alg: 'HS256' }).setIssuer(opts.issuer).setAudience(opts.audience)
    .setJti('j').setIssuedAt(now / 1000).setExpirationTime(now / 1000 + 60)
    .sign(new TextEncoder().encode(opts.secret));
  await assert.rejects(t.verify(wrongTyp, { nowMs: now }), 'precisa de typ at+jwt');
});
