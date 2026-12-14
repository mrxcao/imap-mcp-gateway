/**
 * Lê e valida a configuração do gateway a partir do ambiente.
 * Falha cedo, com uma lista clara do que está errado, em vez de subir inseguro.
 */
import { isPhcArgon2 } from './security/password.js';
import { base32Decode } from './security/totp.js';

export const CLAUDE_CALLBACK = 'https://claude.ai/api/mcp/auth_callback';
export const SCOPE_READ = 'mail.read';
export const SCOPE_OFFLINE = 'offline_access';

const int = (v, def) => (v === undefined || v === '' ? def : Number(v));
const bool = (v, def) => (v === undefined || v === '' ? def : ['1', 'true', 'yes'].includes(String(v).toLowerCase()));
const list = (v, def) => (v === undefined || v === '' ? def : v.split(',').map((s) => s.trim()).filter(Boolean));

function parseTrustProxy(v) {
  if (v === undefined || v === '') return 'loopback';
  if (v === 'true' || v === 'false') return v === 'true';
  if (/^\d+$/.test(v)) return Number(v);
  return v; // ex.: "loopback", "127.0.0.1", "loopback, 10.0.0.0/8"
}

export function loadConfig(env = process.env) {
  const errors = [];
  const need = (name) => {
    const v = env[name];
    if (v === undefined || v === '') errors.push(`${name} não foi definido`);
    return v ?? '';
  };

  const allowInsecureHttp = bool(env.ALLOW_INSECURE_HTTP, false);
  const publicUrlRaw = need('PUBLIC_URL');
  let publicUrl = '';
  if (publicUrlRaw) {
    try {
      const u = new URL(publicUrlRaw);
      if (u.protocol !== 'https:' && !(allowInsecureHttp && u.protocol === 'http:')) {
        errors.push('PUBLIC_URL precisa usar https://');
      }
      if (u.pathname !== '/' || u.search || u.hash || u.username || u.password) {
        errors.push('PUBLIC_URL deve ser só a origem, sem caminho (ex.: https://mcp.seudominio.com)');
      }
      publicUrl = u.origin;
    } catch {
      errors.push('PUBLIC_URL não é uma URL válida');
    }
  }

  const mcpPath = env.MCP_PATH || '/mcp';
  if (!/^\/[A-Za-z0-9/_-]*$/.test(mcpPath) || mcpPath.startsWith('/.well-known')) {
    errors.push('MCP_PATH inválido (ex.: /mcp)');
  }

  const jwtSecret = need('JWT_SECRET');
  if (jwtSecret && Buffer.byteLength(jwtSecret) < 32) errors.push('JWT_SECRET precisa ter pelo menos 32 bytes (use npm run setup)');

  const adminPasswordHash = need('ADMIN_PASSWORD_HASH');
  if (adminPasswordHash && !isPhcArgon2(adminPasswordHash)) errors.push('ADMIN_PASSWORD_HASH não é um hash argon2id no formato PHC ($argon2id$...)');

  const totpSecret = need('TOTP_SECRET');
  if (totpSecret) {
    try {
      if (base32Decode(totpSecret).length < 16) errors.push('TOTP_SECRET precisa ter pelo menos 128 bits');
    } catch {
      errors.push('TOTP_SECRET não é base32 válido');
    }
  }

  const upstreamToken = need('EMAIL_MCP_HTTP_TOKEN');
  if (upstreamToken && upstreamToken.length < 32) errors.push('EMAIL_MCP_HTTP_TOKEN precisa ter pelo menos 32 caracteres');

  const upstreamUrlRaw = env.EMAIL_MCP_URL || 'http://127.0.0.1:3871/mcp';
  let upstreamUrl = '';
  try {
    const u = new URL(upstreamUrlRaw);
    if (!['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname)) errors.push('EMAIL_MCP_URL deve apontar para loopback (o email-mcp não pode ficar exposto)');
    upstreamUrl = u.href;
  } catch {
    errors.push('EMAIL_MCP_URL não é uma URL válida');
  }

  const host = env.HOST || '127.0.0.1';
  const port = int(env.PORT, 3870);
  if (!Number.isInteger(port) || port < 1 || port > 65535) errors.push('PORT inválida');

  const accessTokenTtl = int(env.ACCESS_TOKEN_TTL_SECONDS, 900);
  const refreshTokenTtlDays = int(env.REFRESH_TOKEN_TTL_DAYS, 30);
  if (!(accessTokenTtl >= 60 && accessTokenTtl <= 3600)) errors.push('ACCESS_TOKEN_TTL_SECONDS deve ficar entre 60 e 3600');
  if (!(refreshTokenTtlDays >= 1 && refreshTokenTtlDays <= 90)) errors.push('REFRESH_TOKEN_TTL_DAYS deve ficar entre 1 e 90');

  const redirectUris = list(env.ALLOWED_REDIRECT_URIS, [CLAUDE_CALLBACK]);
  for (const r of redirectUris) {
    try {
      if (new URL(r).protocol !== 'https:') errors.push(`ALLOWED_REDIRECT_URIS só aceita https: ${r}`);
    } catch {
      errors.push(`ALLOWED_REDIRECT_URIS tem URL inválida: ${r}`);
    }
  }

  if (errors.length) {
    const err = new Error(`Configuração inválida:\n - ${errors.join('\n - ')}`);
    err.code = 'CONFIG_INVALID';
    throw err;
  }

  return Object.freeze({
    publicUrl,
    issuer: publicUrl,
    mcpPath,
    resource: `${publicUrl}${mcpPath}`,
    host,
    port,
    trustProxy: parseTrustProxy(env.TRUST_PROXY),
    dbPath: env.DB_PATH || './data/gateway.db',
    jwtSecret,
    adminPasswordHash,
    totpSecret,
    upstreamUrl,
    upstreamToken,
    accessTokenTtl,
    refreshTokenTtlMs: refreshTokenTtlDays * 86_400_000,
    authCodeTtlMs: 60_000,
    redirectUris: Object.freeze(redirectUris),
    allowLoopbackRedirects: bool(env.ALLOW_LOOPBACK_REDIRECTS, false),
    maxClients: int(env.MAX_CLIENTS, 50),
    loginMaxFailuresPerIp: int(env.LOGIN_MAX_FAILURES_PER_IP, 5),
    loginMaxFailuresGlobal: int(env.LOGIN_MAX_FAILURES_GLOBAL, 20),
    logRequests: bool(env.LOG_REQUESTS, true),
    resourceName: env.RESOURCE_NAME || 'E-mail (somente leitura)',
  });
}
