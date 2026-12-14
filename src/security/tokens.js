/**
 * Utilitários de tokens: valores aleatórios, hash para guardar em disco,
 * PKCE S256 e o JWT de acesso (RFC 9068, "at+jwt").
 */
import crypto from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
export const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('base64url');

export function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

const VERIFIER = /^[A-Za-z0-9\-._~]{43,128}$/;
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
export const isValidCodeChallenge = (c) => typeof c === 'string' && CHALLENGE.test(c);
export function verifyPkce(verifier, challenge) {
  if (typeof verifier !== 'string' || !VERIFIER.test(verifier)) return false;
  return safeEqual(sha256(verifier), challenge);
}

export function createAccessTokens({ secret, issuer, audience, ttlSeconds }) {
  const key = new TextEncoder().encode(secret);

  async function sign({ clientId, scope, nowMs = Date.now() }) {
    const iat = Math.floor(nowMs / 1000);
    return new SignJWT({ scope, client_id: clientId })
      .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
      .setIssuer(issuer)
      .setAudience(audience)
      .setSubject('owner')
      .setJti(randomToken(16))
      .setIssuedAt(iat)
      .setExpirationTime(iat + ttlSeconds)
      .sign(key);
  }

  async function verify(token, { nowMs = Date.now() } = {}) {
    const { payload } = await jwtVerify(token, key, {
      issuer,
      audience,
      algorithms: ['HS256'],
      typ: 'at+jwt',
      requiredClaims: ['exp', 'iat', 'jti', 'scope', 'client_id'],
      currentDate: new Date(nowMs),
      clockTolerance: 5,
    });
    return payload;
  }

  return { sign, verify };
}
