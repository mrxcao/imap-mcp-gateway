/**
 * Verificação depois do deploy: `npm run check` na VPS.
 * Confere o gateway local e o caminho público (DNS, TLS, proxy) sem login.
 */
import { loadConfig } from '../src/config.js';

const results = [];
const ok = (msg) => results.push(['ok', msg]);
const warn = (msg) => results.push(['aviso', msg]);
const fail = (msg) => results.push(['ERRO', msg]);

async function get(url, init) {
  try {
    return await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(10_000), ...init });
  } catch (err) {
    return { error: err.cause?.code ?? err.message };
  }
}

async function checkMetadata(base, config, label) {
  const pr = await get(`${base}/.well-known/oauth-protected-resource${config.mcpPath}`);
  if (pr.error) return fail(`${label}: metadados inacessíveis (${pr.error})`);
  if (pr.status === 403) return warn(`${label}: 403 nos metadados. Normal se o proxy só libera os IPs da Anthropic.`);
  if (pr.status !== 200) return fail(`${label}: metadados responderam ${pr.status}`);
  const body = await pr.json();
  if (body.resource !== config.resource) fail(`${label}: resource é ${body.resource}, esperado ${config.resource}`);
  else if (body.authorization_servers?.[0] !== config.issuer) fail(`${label}: authorization_servers não aponta para ${config.issuer}`);
  else ok(`${label}: metadados coerentes (${config.resource})`);

  const as = await get(`${base}/.well-known/oauth-authorization-server`);
  if (as.status === 200 && (await as.json()).issuer === config.issuer) ok(`${label}: servidor de autorização ok`);
  else fail(`${label}: /.well-known/oauth-authorization-server com problema (${as.status ?? as.error})`);

  const mcp = await get(`${base}${config.mcpPath}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  const www = mcp.headers?.get('www-authenticate') ?? '';
  if (mcp.status === 401 && www.includes(`resource_metadata="${config.issuer}/.well-known/oauth-protected-resource${config.mcpPath}"`)) {
    ok(`${label}: ${config.mcpPath} pede token com o cabeçalho certo`);
  } else if (mcp.status === 403) {
    warn(`${label}: 403 em ${config.mcpPath}. Normal se o proxy só libera os IPs da Anthropic.`);
  } else {
    fail(`${label}: ${config.mcpPath} sem token deveria dar 401 com WWW-Authenticate (veio ${mcp.status ?? mcp.error})`);
  }
}

let config;
try {
  config = loadConfig(process.env);
} catch (err) {
  console.error(err.message);
  process.exit(1);
}

const host = config.host === '0.0.0.0' ? '127.0.0.1' : config.host;
const local = `http://${host.includes(':') ? `[${host}]` : host}:${config.port}`;
const health = await get(`${local}/healthz`);
if (health.status === 200) ok(`gateway no ar em ${local}`);
else fail(`gateway não respondeu em ${local} (${health.status ?? health.error}). Veja: pm2 logs mail-gateway`);

const upstream = await get(new URL('/healthz', config.upstreamUrl));
if (upstream.status === 200) ok('email-mcp no ar');
else fail(`email-mcp não respondeu em ${config.upstreamUrl} (${upstream.status ?? upstream.error}). Veja: pm2 logs mail-mcp`);

if (health.status === 200) await checkMetadata(local, config, 'local');

const authorize = await get(`${config.issuer}/authorize`);
if (authorize.error) fail(`público: ${config.issuer} inacessível (${authorize.error}). Confira DNS, firewall e certificado.`);
else if (authorize.status === 400) ok(`público: HTTPS e proxy chegam ao gateway (${config.issuer})`);
else warn(`público: /authorize respondeu ${authorize.status}; esperado 400 sem parâmetros`);
if (!authorize.error) await checkMetadata(config.issuer, config, 'público');

for (const [kind, msg] of results) console.log(`${kind.padEnd(5)} ${msg}`);
process.exit(results.some(([k]) => k === 'ERRO') ? 1 : 0);
