/**
 * Gateway OAuth 2.1 para o conector de e-mail.
 *
 * Rotas:
 *   GET  /.well-known/oauth-protected-resource[/mcp]  metadados do recurso (RFC 9728)
 *   GET  /.well-known/oauth-authorization-server      metadados do servidor (RFC 8414)
 *   POST /register                                    registro dinâmico de cliente (RFC 7591)
 *   GET  /authorize, POST /authorize                  login com senha + TOTP, PKCE S256
 *   POST /token                                       código -> tokens; refresh com rotação
 *   POST /revoke                                      revogação de refresh token (RFC 7009)
 *   ALL  /mcp                                         valida o JWT e repassa ao email-mcp
 *   GET  /healthz
 */
import crypto from 'node:crypto';
import express from 'express';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import { SCOPE_READ, SCOPE_OFFLINE } from './config.js';
import { verifyPassword } from './security/password.js';
import { verifyTotp } from './security/totp.js';
import { createAccessTokens, isValidCodeChallenge, randomToken, verifyPkce } from './security/tokens.js';
import { createMcpProxy } from './proxy.js';
import { createLogger } from './logger.js';
import { loginPage, errorPage } from './views.js';

const SUPPORTED_SCOPES = new Set([SCOPE_READ, SCOPE_OFFLINE]);
const MAX_PARAM = 2048;

export function createApp({ config, store, now = () => Date.now(), fetchImpl, logger }) {
  const log = logger ?? createLogger({ enabled: config.logRequests });
  const tokens = createAccessTokens({
    secret: config.jwtSecret,
    issuer: config.issuer,
    audience: config.resource,
    ttlSeconds: config.accessTokenTtl,
  });

  const app = express();
  app.set('trust proxy', config.trustProxy);
  app.set('etag', false);
  app.disable('x-powered-by');
  app.use(log.requests);

  // Cabeçalhos de segurança. CSP restritiva: a única página HTML é a de login.
  const redirectOrigins = config.redirectUris.map((u) => new URL(u).origin);
  if (config.allowLoopbackRedirects) redirectOrigins.push('http://localhost:*', 'http://127.0.0.1:*');
  app.use((_req, res, next) => {
    res.locals.nonce = crypto.randomBytes(16).toString('base64');
    next();
  });
  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'none'"],
        styleSrc: [(_req, res) => `'nonce-${res.locals.nonce}'`],
        formAction: ["'self'", ...redirectOrigins],
        frameAncestors: ["'none'"],
        baseUri: ["'none'"],
      },
    },
    crossOriginResourcePolicy: { policy: 'same-origin' },
  }));

  // ---------- limites de taxa ----------
  const limitHandler = (message) => (req, res) => {
    log.event('rate_limited', { path: req.path, ip: req.ip });
    if (req.path === '/authorize') return res.status(429).type('html').send(errorPage(message));
    res.status(429).json({ error: 'slow_down', error_description: message });
  };
  const loginPerIp = rateLimit({
    windowMs: 15 * 60_000,
    limit: config.loginMaxFailuresPerIp,
    skipSuccessfulRequests: true,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: limitHandler('Muitas tentativas. Espere 15 minutos.'),
  });
  const loginGlobal = rateLimit({
    windowMs: 60 * 60_000,
    limit: config.loginMaxFailuresGlobal,
    skipSuccessfulRequests: true,
    keyGenerator: () => 'global',
    standardHeaders: false,
    legacyHeaders: false,
    handler: limitHandler('Login bloqueado temporariamente por excesso de tentativas. Tente de novo em 1 hora.'),
  });
  const registerLimit = rateLimit({ windowMs: 15 * 60_000, limit: 10, standardHeaders: 'draft-8', legacyHeaders: false, handler: limitHandler('Muitos registros.') });
  const tokenLimit = rateLimit({ windowMs: 60_000, limit: 60, standardHeaders: 'draft-8', legacyHeaders: false, handler: limitHandler('Muitas requisições.') });

  const form = express.urlencoded({ extended: false, limit: '16kb', parameterLimit: 20 });
  const json = express.json({ limit: '16kb' });
  const noStore = (_req, res, next) => {
    res.set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' });
    next();
  };

  // ---------- metadados ----------
  const protectedResource = {
    resource: config.resource,
    authorization_servers: [config.issuer],
    scopes_supported: [SCOPE_READ],
    bearer_methods_supported: ['header'],
    resource_name: config.resourceName,
  };
  app.get(['/.well-known/oauth-protected-resource', `/.well-known/oauth-protected-resource${config.mcpPath}`],
    (_req, res) => res.json(protectedResource));

  const asMetadata = {
    issuer: config.issuer,
    authorization_endpoint: `${config.issuer}/authorize`,
    token_endpoint: `${config.issuer}/token`,
    registration_endpoint: `${config.issuer}/register`,
    revocation_endpoint: `${config.issuer}/revoke`,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    revocation_endpoint_auth_methods_supported: ['none'],
    scopes_supported: [SCOPE_READ, SCOPE_OFFLINE],
    authorization_response_iss_parameter_supported: true,
  };
  app.get('/.well-known/oauth-authorization-server', (_req, res) => res.json(asMetadata));

  // ---------- redirect URIs ----------
  function isAllowedRedirect(uri) {
    if (typeof uri !== 'string' || uri.length > 512) return false;
    if (config.redirectUris.includes(uri)) return true;
    if (!config.allowLoopbackRedirects) return false;
    try {
      const u = new URL(uri);
      return u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname)
        && u.pathname === '/callback' && !u.search && !u.hash && !u.username && !u.password;
    } catch {
      return false;
    }
  }
  // RFC 8252: em loopback a porta muda a cada sessão, então ela não entra na comparação.
  function sameRedirect(registered, requested) {
    if (registered === requested) return true;
    try {
      const a = new URL(registered);
      const b = new URL(requested);
      return config.allowLoopbackRedirects && a.protocol === 'http:'
        && ['localhost', '127.0.0.1'].includes(a.hostname)
        && a.hostname === b.hostname && a.pathname === b.pathname && !b.search && !b.hash;
    } catch {
      return false;
    }
  }

  // ---------- registro dinâmico (RFC 7591) ----------
  app.post('/register', registerLimit, noStore, json, (req, res) => {
    const bad = (description) => res.status(400).json({ error: 'invalid_client_metadata', error_description: description });
    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) return bad('corpo JSON inválido');

    const uris = body.redirect_uris;
    if (!Array.isArray(uris) || uris.length === 0 || uris.length > 5) {
      return res.status(400).json({ error: 'invalid_redirect_uri', error_description: 'redirect_uris obrigatório' });
    }
    if (!uris.every(isAllowedRedirect)) {
      return res.status(400).json({ error: 'invalid_redirect_uri', error_description: 'redirect_uri não permitido' });
    }
    const authMethod = body.token_endpoint_auth_method ?? 'none';
    if (authMethod !== 'none') return bad('só clientes públicos (token_endpoint_auth_method=none)');
    const grantTypes = body.grant_types ?? ['authorization_code', 'refresh_token'];
    if (!Array.isArray(grantTypes) || !grantTypes.every((g) => ['authorization_code', 'refresh_token'].includes(g))) {
      return bad('grant_types não suportado');
    }
    const responseTypes = body.response_types ?? ['code'];
    if (!Array.isArray(responseTypes) || !responseTypes.every((r) => r === 'code')) return bad('response_types não suportado');
    const name = typeof body.client_name === 'string' ? body.client_name.trim().slice(0, 80) : undefined;

    const id = randomToken(24);
    const nowMs = now();
    const ok = store.createClient({ id, name, redirectUris: uris, nowMs, maxClients: config.maxClients });
    if (!ok) return res.status(503).json({ error: 'temporarily_unavailable', error_description: 'limite de clientes atingido' });
    log.event('client_registered', { client_id: id });
    res.status(201).json({
      client_id: id,
      client_id_issued_at: Math.floor(nowMs / 1000),
      client_name: name,
      redirect_uris: uris,
      token_endpoint_auth_method: 'none',
      grant_types: grantTypes,
      response_types: ['code'],
      scope: `${SCOPE_READ} ${SCOPE_OFFLINE}`,
    });
  });

  // ---------- autorização ----------
  /**
   * Valida a requisição de autorização.
   * - Cliente ou redirect inválidos: erro na própria página (nunca redireciona).
   * - Outros problemas: redireciona ao cliente com ?error=... (RFC 6749 §4.1.2.1).
   */
  function checkAuthorizeRequest(p) {
    for (const v of Object.values(p)) {
      if (typeof v !== 'string' || v.length > MAX_PARAM) return { page: 'Parâmetros inválidos.' };
    }
    const client = store.getClient(p.client_id);
    if (!client) return { page: 'Cliente desconhecido. Remova e adicione o conector de novo.' };
    const redirectOk = typeof p.redirect_uri === 'string'
      && client.redirect_uris.some((r) => isAllowedRedirect(r) && sameRedirect(r, p.redirect_uri));
    if (!redirectOk) return { page: 'Endereço de retorno não permitido.' };
    const redirectError = (error, description) => ({ redirect: { error, error_description: description } });
    if (p.response_type !== 'code') return redirectError('unsupported_response_type', 'só response_type=code');
    if (p.code_challenge_method !== 'S256' || !isValidCodeChallenge(p.code_challenge)) {
      return redirectError('invalid_request', 'PKCE S256 obrigatório');
    }
    if (p.resource !== undefined && p.resource !== config.resource) return redirectError('invalid_target', 'resource desconhecido');
    const scopes = (p.scope ?? SCOPE_READ).split(' ').filter(Boolean);
    if (!scopes.every((s) => SUPPORTED_SCOPES.has(s))) return redirectError('invalid_scope', 'escopo não suportado');
    return { client, scope: SCOPE_READ };
  }

  function redirectWith(res, redirectUri, params, state) {
    const url = new URL(redirectUri);
    for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
    if (state) url.searchParams.set('state', state);
    url.searchParams.set('iss', config.issuer);
    res.redirect(302, url.href);
  }

  function renderLogin(res, status, params, client, error) {
    res.status(status).type('html').send(loginPage({
      params,
      clientName: client.name || 'Cliente OAuth',
      redirectHost: new URL(params.redirect_uri).host,
      resourceName: config.resourceName,
      error,
      nonce: res.locals.nonce,
    }));
  }

  app.get('/authorize', noStore, (req, res) => {
    const p = req.query;
    const check = checkAuthorizeRequest(p);
    if (check.page) return res.status(400).type('html').send(errorPage(check.page));
    if (check.redirect) return redirectWith(res, p.redirect_uri, check.redirect, p.state);
    renderLogin(res, 200, p, check.client);
  });

  app.post('/authorize', loginGlobal, loginPerIp, noStore, form, async (req, res) => {
    const { password, totp, ...p } = req.body ?? {};
    const check = checkAuthorizeRequest(p);
    if (check.page) return res.status(400).type('html').send(errorPage(check.page));
    if (check.redirect) return redirectWith(res, p.redirect_uri, check.redirect, p.state);

    // As duas verificações sempre rodam, para não revelar qual das duas falhou.
    const nowMs = now();
    const [passwordOk, step] = await Promise.all([
      verifyPassword(config.adminPasswordHash, typeof password === 'string' ? password : ''),
      Promise.resolve(verifyTotp(config.totpSecret, typeof totp === 'string' ? totp.trim() : '', {
        nowMs, lastUsedStep: store.lastTotpStep(),
      })),
    ]);
    if (!passwordOk || step === null) {
      log.event('login_failed', { ip: req.ip, client_id: check.client.id });
      return renderLogin(res, 401, p, check.client, 'Senha ou código inválidos.');
    }
    store.setLastTotpStep(step);

    const code = randomToken(32);
    store.saveAuthCode({
      code,
      clientId: check.client.id,
      redirectUri: p.redirect_uri,
      codeChallenge: p.code_challenge,
      scope: check.scope,
      family: randomToken(16),
      expiresAt: nowMs + config.authCodeTtlMs,
    });
    log.event('login_ok', { ip: req.ip, client_id: check.client.id });
    redirectWith(res, p.redirect_uri, { code }, p.state);
  });

  // ---------- token ----------
  async function issueTokens({ clientId, scope, family }) {
    const nowMs = now();
    const accessToken = await tokens.sign({ clientId, scope, nowMs });
    const refreshToken = randomToken(32);
    store.saveRefreshToken({ token: refreshToken, family, clientId, scope, nowMs, ttlMs: config.refreshTokenTtlMs });
    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: config.accessTokenTtl,
      refresh_token: refreshToken,
      scope,
    };
  }

  app.post('/token', tokenLimit, noStore, form, async (req, res) => {
    const b = req.body ?? {};
    const fail = (error, description, status = 400) => res.status(status).json({ error, error_description: description });
    for (const v of Object.values(b)) if (typeof v !== 'string' || v.length > MAX_PARAM) return fail('invalid_request', 'parâmetros inválidos');
    if (req.headers.authorization) return fail('invalid_client', 'só clientes públicos', 401);

    const client = store.getClient(b.client_id);
    if (!client) return fail('invalid_client', 'cliente desconhecido', 401);
    const nowMs = now();

    if (b.grant_type === 'authorization_code') {
      if (!b.code || !b.code_verifier || !b.redirect_uri) return fail('invalid_request', 'code, code_verifier e redirect_uri são obrigatórios');
      const result = store.consumeAuthCode(b.code);
      if (!result) return fail('invalid_grant', 'código inválido');
      const { row, reused } = result;
      if (reused) {
        // Código usado duas vezes: revoga o que foi emitido com ele (RFC 6749 §4.1.2).
        store.revokeFamily(row.family);
        log.event('auth_code_reused', { client_id: row.client_id });
        return fail('invalid_grant', 'código já usado');
      }
      if (row.expires_at < nowMs || row.client_id !== client.id || row.redirect_uri !== b.redirect_uri
        || !verifyPkce(b.code_verifier, row.code_challenge)) {
        return fail('invalid_grant', 'código inválido');
      }
      if (b.resource !== undefined && b.resource !== config.resource) return fail('invalid_target', 'resource desconhecido');
      log.event('tokens_issued', { client_id: client.id, grant: 'authorization_code' });
      return res.json(await issueTokens({ clientId: client.id, scope: row.scope, family: row.family }));
    }

    if (b.grant_type === 'refresh_token') {
      if (!b.refresh_token) return fail('invalid_request', 'refresh_token obrigatório');
      const result = store.consumeRefreshToken(b.refresh_token);
      if (!result) return fail('invalid_grant', 'refresh token inválido');
      const { row, reused } = result;
      if (row.client_id !== client.id) return fail('invalid_grant', 'refresh token inválido');
      if (reused) {
        // Reuso de refresh token = possível roubo: derruba a família inteira.
        store.revokeFamily(row.family);
        log.event('refresh_token_reused', { client_id: client.id });
        return fail('invalid_grant', 'refresh token já usado');
      }
      if (row.expires_at < nowMs) return fail('invalid_grant', 'refresh token vencido');
      if (b.scope !== undefined && !b.scope.split(' ').filter(Boolean).every((s) => SUPPORTED_SCOPES.has(s))) {
        return fail('invalid_scope', 'escopo não suportado');
      }
      log.event('tokens_issued', { client_id: client.id, grant: 'refresh_token' });
      return res.json(await issueTokens({ clientId: client.id, scope: row.scope, family: row.family }));
    }

    fail('unsupported_grant_type', 'grant_type não suportado');
  });

  // ---------- revogação (RFC 7009) ----------
  app.post('/revoke', tokenLimit, noStore, form, (req, res) => {
    const token = req.body?.token;
    if (typeof token === 'string' && token.length <= MAX_PARAM) {
      const row = store.findRefreshToken(token);
      if (row && row.client_id === req.body.client_id) {
        store.revokeFamily(row.family);
        log.event('token_revoked', { client_id: row.client_id });
      }
    }
    res.status(200).end(); // sempre 200, mesmo para token desconhecido
  });

  // ---------- recurso protegido: /mcp ----------
  const metadataUrl = `${config.issuer}/.well-known/oauth-protected-resource${config.mcpPath}`;
  const challenge = (extra = '') => `Bearer resource_metadata="${metadataUrl}", scope="${SCOPE_READ}"${extra}`;

  async function requireAccessToken(req, res, next) {
    const header = req.headers.authorization ?? '';
    const match = /^Bearer ([A-Za-z0-9\-._~+/]+=*)$/.exec(header);
    if (!match) {
      return res.set('WWW-Authenticate', challenge()).status(401).json({ error: 'invalid_token', error_description: 'token ausente' });
    }
    try {
      const payload = await tokens.verify(match[1], { nowMs: now() });
      if (!String(payload.scope).split(' ').includes(SCOPE_READ)) {
        return res.set('WWW-Authenticate', challenge(', error="insufficient_scope"')).status(403).json({ error: 'insufficient_scope' });
      }
      if (!store.getClient(payload.client_id)) throw new Error('cliente revogado');
      res.locals.jti = payload.jti;
      next();
    } catch {
      res.set('WWW-Authenticate', challenge(', error="invalid_token"')).status(401).json({ error: 'invalid_token' });
    }
  }

  const proxy = createMcpProxy({
    upstreamUrl: config.upstreamUrl,
    upstreamToken: config.upstreamToken,
    fetchImpl,
    log: log.event,
  });
  app.all(config.mcpPath, requireAccessToken, express.raw({ type: () => true, limit: '4mb' }), proxy);

  app.get('/healthz', (_req, res) => res.json({ status: 'ok' }));

  app.use((_req, res) => res.status(404).json({ error: 'not_found' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, _next) => {
    const status = err.status ?? err.statusCode ?? 500;
    if (status >= 500) log.event('error', { path: req.path, message: err.message });
    if (res.headersSent) return res.end();
    res.status(status).json({ error: status === 413 ? 'request_too_large' : status < 500 ? 'invalid_request' : 'server_error' });
  });

  return app;
}
