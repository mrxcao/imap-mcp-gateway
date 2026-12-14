/**
 * Fluxo OAuth completo contra o app real (Express + SQLite em memória),
 * com um email-mcp falso no lugar do real.
 */
import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../../src/app.js';
import { loadConfig } from '../../src/config.js';
import { openStore } from '../../src/store.js';
import { totp } from '../../src/security/totp.js';
import { testEnv } from '../helpers/env.js';
import { startFakeUpstream } from '../helpers/fake-upstream.js';
import { CALLBACK, pkcePair, register, authorizeParams, postLogin, exchangeCode, refresh } from '../helpers/oauth.js';

let clock = 1_800_000_000_000;
const now = () => clock;
const advance = (ms) => (clock += ms);
const nextTotpWindow = () => advance(30_000);

async function startGateway(overrides = {}) {
  const upstream = await startFakeUpstream();
  const { env, totpSecret, password } = await testEnv({ EMAIL_MCP_URL: upstream.url, ...overrides });
  const config = loadConfig(env);
  const store = openStore(':memory:');
  const events = [];
  const logger = { event: (name, f) => events.push({ name, ...f }), requests: (_q, _r, n) => n() };
  const app = createApp({ config, store, now, logger });
  const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    base, config, store, upstream, totpSecret, password, events,
    close: async () => { server.closeAllConnections(); await new Promise((r) => server.close(r)); await upstream.close(); },
  };
}

/** Faz o caminho inteiro (com o cliente já registrado) e devolve os tokens. */
async function fullLogin(g) {
  const client = { client_id: g.clientId };
  const { verifier, challenge } = pkcePair();
  const params = authorizeParams({ clientId: client.client_id, challenge });
  nextTotpWindow();
  const res = await postLogin(g.base, params, { password: g.password, totpCode: totp(g.totpSecret, clock) });
  assert.equal(res.status, 302);
  const code = new URL(res.headers.get('location')).searchParams.get('code');
  const { json } = await exchangeCode(g.base, { clientId: client.client_id, code, verifier });
  return { clientId: client.client_id, ...json };
}

describe('gateway OAuth', () => {
  let g;
  // O /register tem limite de 10 por 15 min; os testes reaproveitam um cliente.
  before(async () => {
    g = await startGateway();
    g.clientId = (await register(g.base)).json.client_id;
  });
  after(async () => { await g.close(); });

  test('/mcp sem token: 401 com WWW-Authenticate apontando os metadados', async () => {
    const res = await fetch(`${g.base}/mcp`, { method: 'POST', body: '{}' });
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('www-authenticate'),
      'Bearer resource_metadata="https://mcp.exemplo.com/.well-known/oauth-protected-resource/mcp", scope="mail.read"');
    assert.equal(g.upstream.received.length, 0, 'nada chega ao email-mcp sem token');
  });

  test('metadados do recurso (as duas rotas) e do servidor de autorização', async () => {
    for (const path of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp']) {
      const pr = await (await fetch(`${g.base}${path}`)).json();
      assert.equal(pr.resource, 'https://mcp.exemplo.com/mcp');
      assert.deepEqual(pr.authorization_servers, ['https://mcp.exemplo.com']);
    }
    const as = await (await fetch(`${g.base}/.well-known/oauth-authorization-server`)).json();
    assert.equal(as.issuer, 'https://mcp.exemplo.com');
    assert.equal(as.registration_endpoint, 'https://mcp.exemplo.com/register');
    assert.deepEqual(as.code_challenge_methods_supported, ['S256']);
    assert.deepEqual(as.token_endpoint_auth_methods_supported, ['none']);
    assert.ok(as.scopes_supported.includes('offline_access'));
    assert.equal(as.client_id_metadata_document_supported, undefined, 'só DCR, sem CIMD');
  });

  test('DCR aceita só o callback do Claude e só cliente público', async () => {
    assert.equal((await register(g.base, { redirect_uris: ['https://evil.example/cb'] })).res.status, 400);
    assert.equal((await register(g.base, { redirect_uris: [CALLBACK, 'https://evil.example/cb'] })).res.status, 400);
    assert.equal((await register(g.base, { redirect_uris: ['http://localhost:3118/callback'] })).res.status, 400, 'loopback desligado por padrão');
    assert.equal((await register(g.base, { redirect_uris: [CALLBACK], token_endpoint_auth_method: 'client_secret_basic' })).res.status, 400);
    assert.equal((await register(g.base, {})).res.status, 400);
    const ok = await register(g.base);
    assert.equal(ok.res.status, 201);
    assert.ok(ok.json.client_id.length >= 32);
    assert.equal(ok.json.token_endpoint_auth_method, 'none');
    assert.equal(ok.res.headers.get('cache-control'), 'no-store');
  });

  test('GET /authorize: valida cliente, redirect e PKCE; página com CSP restritiva', async () => {
    const client = { client_id: g.clientId };
    const { challenge } = pkcePair();
    const q = (p) => `${g.base}/authorize?${new URLSearchParams(p)}`;

    let res = await fetch(q(authorizeParams({ clientId: 'nao-existe', challenge })), { redirect: 'manual' });
    assert.equal(res.status, 400, 'cliente desconhecido não redireciona');

    res = await fetch(q({ ...authorizeParams({ clientId: client.client_id, challenge }), redirect_uri: 'https://evil.example/cb' }), { redirect: 'manual' });
    assert.equal(res.status, 400, 'redirect não registrado não redireciona');

    res = await fetch(q({ ...authorizeParams({ clientId: client.client_id, challenge }), code_challenge_method: 'plain' }), { redirect: 'manual' });
    assert.equal(res.status, 302);
    const err = new URL(res.headers.get('location'));
    assert.equal(err.origin + err.pathname, CALLBACK);
    assert.equal(err.searchParams.get('error'), 'invalid_request');
    assert.equal(err.searchParams.get('state'), 'st-123');

    res = await fetch(q(authorizeParams({ clientId: client.client_id, challenge, extra: { resource: 'https://outro/mcp' } })), { redirect: 'manual' });
    assert.equal(new URL(res.headers.get('location')).searchParams.get('error'), 'invalid_target');

    res = await fetch(q(authorizeParams({ clientId: client.client_id, challenge, extra: { scope: 'mail.send' } })), { redirect: 'manual' });
    assert.equal(new URL(res.headers.get('location')).searchParams.get('error'), 'invalid_scope');

    res = await fetch(q(authorizeParams({ clientId: client.client_id, challenge, extra: { state: '"><script>alert(1)</script>' } })));
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(!html.includes('<script>alert(1)'), 'state escapado');
    assert.match(html, /claude\.ai/, 'mostra o host de retorno');
    const csp = res.headers.get('content-security-policy');
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(csp, /form-action 'self' https:\/\/claude\.ai/);
    assert.equal(res.headers.get('x-frame-options'), 'SAMEORIGIN');
  });

  test('fluxo completo: login, código, tokens, /mcp repassado com o token interno', async () => {
    const client = { client_id: g.clientId };
    const { verifier, challenge } = pkcePair();
    const params = authorizeParams({ clientId: client.client_id, challenge });
    nextTotpWindow();

    let res = await postLogin(g.base, params, { password: 'errada-mas-longa', totpCode: totp(g.totpSecret, clock) });
    assert.equal(res.status, 401, 'senha errada');
    res = await postLogin(g.base, params, { password: g.password, totpCode: '000000' });
    assert.equal(res.status, 401, 'TOTP errado');

    const code6 = totp(g.totpSecret, clock);
    res = await postLogin(g.base, params, { password: g.password, totpCode: code6 });
    assert.equal(res.status, 302);
    const loc = new URL(res.headers.get('location'));
    assert.equal(loc.origin + loc.pathname, CALLBACK);
    assert.equal(loc.searchParams.get('state'), 'st-123');
    assert.equal(loc.searchParams.get('iss'), 'https://mcp.exemplo.com');
    const code = loc.searchParams.get('code');

    res = await postLogin(g.base, params, { password: g.password, totpCode: code6 });
    assert.equal(res.status, 401, 'o mesmo código TOTP não vale duas vezes');

    let t = await exchangeCode(g.base, { clientId: client.client_id, code, verifier: pkcePair().verifier });
    assert.equal(t.json.error, 'invalid_grant', 'verifier errado');
    // O código foi consumido na tentativa acima: o certo agora também falha (uso único).
    t = await exchangeCode(g.base, { clientId: client.client_id, code, verifier });
    assert.equal(t.json.error, 'invalid_grant');

    const tokens = await fullLogin(g);
    assert.equal(tokens.token_type, 'Bearer');
    assert.equal(tokens.expires_in, 900);
    assert.equal(tokens.scope, 'mail.read');
    assert.ok(tokens.refresh_token);

    g.upstream.received.length = 0;
    res = await fetch(`${g.base}/mcp`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${tokens.access_token}`,
        cookie: 'sessao=1',
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'mcp-protocol-version': '2026-07-28',
        'x-forwarded-for': '1.2.3.4',
      },
      body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('set-cookie'), null, 'cookie do upstream não vaza');
    assert.equal((await res.json()).result.eco, '{"jsonrpc":"2.0","id":1,"method":"tools/list"}');
    const [up] = g.upstream.received;
    assert.equal(up.headers.authorization, `Bearer ${g.config.upstreamToken}`, 'troca o JWT pelo token interno');
    assert.equal(up.headers.cookie, undefined);
    assert.equal(up.headers['x-forwarded-for'], undefined);
    assert.equal(up.headers['mcp-protocol-version'], '2026-07-28');
    assert.equal(up.url, '/mcp');
  });

  test('SSE passa em streaming', async () => {
    const tokens = await fullLogin(g);
    const res = await fetch(`${g.base}/mcp`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokens.access_token}`, 'x-test-sse': '1', accept: 'text/event-stream' },
      body: '{}',
    });
    assert.equal(res.headers.get('content-type'), 'text/event-stream');
    assert.equal(res.headers.get('mcp-session-id'), 'sess-1');
    const text = await res.text();
    assert.match(text, /"parte":1[\s\S]*"parte":2/);
  });

  test('JWT adulterado, vencido ou de cliente revogado: 401', async () => {
    const tokens = await fullLogin(g);
    const call = (tok) => fetch(`${g.base}/mcp`, { method: 'POST', headers: { authorization: `Bearer ${tok}` }, body: '{}' });

    const [h, p, s] = tokens.access_token.split('.');
    const payload = JSON.parse(Buffer.from(p, 'base64url'));
    payload.scope = 'mail.read mail.send';
    const forged = `${h}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.${s}`;
    let res = await call(forged);
    assert.equal(res.status, 401);
    assert.match(res.headers.get('www-authenticate'), /error="invalid_token"/);

    advance(16 * 60_000);
    assert.equal((await call(tokens.access_token)).status, 401, 'vencido após 15 min');

    const fresh = await fullLogin(g);
    assert.equal((await call(fresh.access_token)).status, 200);
    g.store.revokeEverything();
    assert.equal((await call(fresh.access_token)).status, 401, 'revogação vale na hora');
    g.clientId = (await register(g.base)).json.client_id;
  });

  test('refresh com rotação; reuso derruba a família', async () => {
    const t1 = await fullLogin(g);
    const r1 = await refresh(g.base, { clientId: t1.clientId, refreshToken: t1.refresh_token });
    assert.equal(r1.res.status, 200);
    assert.notEqual(r1.json.refresh_token, t1.refresh_token);
    assert.equal(r1.res.headers.get('cache-control'), 'no-store');

    const replay = await refresh(g.base, { clientId: t1.clientId, refreshToken: t1.refresh_token });
    assert.equal(replay.res.status, 400);
    assert.equal(replay.json.error, 'invalid_grant');

    const after = await refresh(g.base, { clientId: t1.clientId, refreshToken: r1.json.refresh_token });
    assert.equal(after.json.error, 'invalid_grant', 'o token novo também caiu');

    const t2 = await fullLogin(g);
    g.store.createClient({ id: 'outro-cliente', name: 'x', redirectUris: [CALLBACK], nowMs: clock, maxClients: 50 });
    const cross = await refresh(g.base, { clientId: 'outro-cliente', refreshToken: t2.refresh_token });
    assert.equal(cross.json.error, 'invalid_grant', 'refresh preso ao cliente');

    advance(31 * 86_400_000);
    const expired = await refresh(g.base, { clientId: t2.clientId, refreshToken: t2.refresh_token });
    assert.equal(expired.json.error, 'invalid_grant', 'vence em 30 dias');
  });

  test('/token: erros no formato da RFC 6749', async () => {
    const post = (body, headers = { 'content-type': 'application/x-www-form-urlencoded' }) =>
      fetch(`${g.base}/token`, { method: 'POST', headers, body });
    let res = await post(new URLSearchParams({ grant_type: 'password', client_id: 'x' }));
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, 'invalid_client');
    res = await post(new URLSearchParams({ grant_type: 'password', client_id: g.clientId }));
    assert.equal((await res.json()).error, 'unsupported_grant_type');
    res = await post(JSON.stringify({ grant_type: 'refresh_token' }), { 'content-type': 'application/json' });
    assert.equal(res.status, 401, 'JSON não é aceito no /token');
  });

  test('código reusado revoga os tokens emitidos com ele', async () => {
    const client = { client_id: g.clientId };
    const { verifier, challenge } = pkcePair();
    nextTotpWindow();
    const res = await postLogin(g.base, authorizeParams({ clientId: client.client_id, challenge }), { password: g.password, totpCode: totp(g.totpSecret, clock) });
    const code = new URL(res.headers.get('location')).searchParams.get('code');
    const first = await exchangeCode(g.base, { clientId: client.client_id, code, verifier });
    assert.equal(first.res.status, 200);
    const second = await exchangeCode(g.base, { clientId: client.client_id, code, verifier });
    assert.equal(second.json.error, 'invalid_grant');
    const r = await refresh(g.base, { clientId: client.client_id, refreshToken: first.json.refresh_token });
    assert.equal(r.json.error, 'invalid_grant');
  });

  test('código vence em 60 s', async () => {
    const client = { client_id: g.clientId };
    const { verifier, challenge } = pkcePair();
    nextTotpWindow();
    const res = await postLogin(g.base, authorizeParams({ clientId: client.client_id, challenge }), { password: g.password, totpCode: totp(g.totpSecret, clock) });
    const code = new URL(res.headers.get('location')).searchParams.get('code');
    advance(61_000);
    assert.equal((await exchangeCode(g.base, { clientId: client.client_id, code, verifier })).json.error, 'invalid_grant');
  });

  test('/revoke derruba a família do refresh token', async () => {
    const t = await fullLogin(g);
    const res = await fetch(`${g.base}/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: t.refresh_token, client_id: t.clientId }),
    });
    assert.equal(res.status, 200);
    assert.equal((await refresh(g.base, { clientId: t.clientId, refreshToken: t.refresh_token })).json.error, 'invalid_grant');
  });

  test('logs não têm tokens, códigos nem senha', async () => {
    const t = await fullLogin(g);
    const dump = JSON.stringify(g.events);
    for (const secret of [t.access_token, t.refresh_token, g.password, g.config.upstreamToken]) {
      assert.ok(!dump.includes(secret));
    }
    assert.ok(g.events.some((e) => e.name === 'login_failed'));
  });
});

describe('limites de tentativa de login', () => {
  test('5 falhas por IP em 15 min bloqueiam; sucesso não conta', async () => {
    const g = await startGateway();
    try {
      const { json: client } = await register(g.base);
      const { challenge } = pkcePair();
      const params = authorizeParams({ clientId: client.client_id, challenge });
      nextTotpWindow();
      const ok = await postLogin(g.base, params, { password: g.password, totpCode: totp(g.totpSecret, clock) });
      assert.equal(ok.status, 302);
      for (let i = 0; i < 5; i += 1) {
        assert.equal((await postLogin(g.base, params, { password: 'errada-mas-longa', totpCode: '123456' })).status, 401);
      }
      const blocked = await postLogin(g.base, params, { password: g.password, totpCode: totp(g.totpSecret, clock + 30_000) });
      assert.equal(blocked.status, 429);
    } finally {
      await g.close();
    }
  });

  test('limite global soma todos os IPs (atrás do proxy)', async () => {
    const g = await startGateway({ LOGIN_MAX_FAILURES_GLOBAL: '3', LOGIN_MAX_FAILURES_PER_IP: '100' });
    try {
      const { json: client } = await register(g.base);
      const params = authorizeParams({ clientId: client.client_id, challenge: pkcePair().challenge });
      for (let i = 0; i < 3; i += 1) {
        const res = await postLogin(g.base, params, { password: 'errada-mas-longa', totpCode: '123456', headers: { 'x-forwarded-for': `10.0.0.${i}` } });
        assert.equal(res.status, 401);
      }
      const res = await postLogin(g.base, params, { password: 'errada-mas-longa', totpCode: '123456', headers: { 'x-forwarded-for': '10.0.0.99' } });
      assert.equal(res.status, 429);
    } finally {
      await g.close();
    }
  });
});

describe('limite do /register', () => {
  test('11º registro em 15 min recebe 429', async () => {
    const g = await startGateway();
    try {
      for (let i = 0; i < 10; i += 1) assert.equal((await register(g.base)).res.status, 201);
      assert.equal((await register(g.base)).res.status, 429);
    } finally {
      await g.close();
    }
  });

  test('teto de clientes: o mais antigo sem sessão sai, com sessão fica', async () => {
    const g = await startGateway({ MAX_CLIENTS: '2' });
    try {
      g.clientId = (await register(g.base)).json.client_id;
      await fullLogin(g); // este cliente tem refresh token
      const b = (await register(g.base)).json.client_id;
      const c = (await register(g.base)).json.client_id;
      assert.ok(c, 'terceiro entra no lugar do ocioso');
      assert.ok(g.store.getClient(g.clientId), 'cliente com sessão continua');
      assert.equal(g.store.getClient(b), null, 'ocioso mais antigo saiu');
      g.clientId = c;
      await fullLogin(g);
      assert.equal((await register(g.base)).res.status, 503, 'sem ocioso para tirar');
    } finally {
      await g.close();
    }
  });
});

describe('Claude Code (loopback) quando liberado', () => {
  test('aceita http://localhost:<porta>/callback com qualquer porta', async () => {
    const g = await startGateway({ ALLOW_LOOPBACK_REDIRECTS: 'true' });
    try {
      const { res, json } = await register(g.base, { redirect_uris: ['http://localhost/callback'] });
      assert.equal(res.status, 201);
      const { challenge } = pkcePair();
      const p = { ...authorizeParams({ clientId: json.client_id, challenge }), redirect_uri: 'http://localhost:51234/callback' };
      const page = await fetch(`${g.base}/authorize?${new URLSearchParams(p)}`);
      assert.equal(page.status, 200);
      const bad = await fetch(`${g.base}/authorize?${new URLSearchParams({ ...p, redirect_uri: 'http://localhost:51234/outra' })}`);
      assert.equal(bad.status, 400);
    } finally {
      await g.close();
    }
  });
});
