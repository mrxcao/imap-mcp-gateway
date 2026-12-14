/** Funções de apoio para os testes: PKCE, login e troca de código. */
import crypto from 'node:crypto';
import { totp } from '../../src/security/totp.js';

export const CALLBACK = 'https://claude.ai/api/mcp/auth_callback';

export function pkcePair() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

export async function register(base, body = { client_name: 'Claude', redirect_uris: [CALLBACK] }) {
  const res = await fetch(`${base}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { res, json: await res.json() };
}

export function authorizeParams({ clientId, challenge, state = 'st-123', extra = {} }) {
  return {
    client_id: clientId,
    redirect_uri: CALLBACK,
    response_type: 'code',
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state,
    scope: 'mail.read offline_access',
    ...extra,
  };
}

export async function postLogin(base, params, { password, totpCode, headers = {} }) {
  return fetch(`${base}/authorize`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
    body: new URLSearchParams({ ...params, password, totp: totpCode }),
  });
}

export async function exchangeCode(base, { clientId, code, verifier, redirectUri = CALLBACK }) {
  const res = await fetch(`${base}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', client_id: clientId, code, code_verifier: verifier, redirect_uri: redirectUri }),
  });
  return { res, json: await res.json() };
}

export async function refresh(base, { clientId, refreshToken }) {
  const res = await fetch(`${base}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'refresh_token', client_id: clientId, refresh_token: refreshToken }),
  });
  return { res, json: await res.json() };
}

export const currentTotp = (secret, nowMs) => totp(secret, nowMs);
