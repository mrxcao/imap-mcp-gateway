/**
 * Servidor HTTP do email-mcp, somente leitura, para ficar atrás do gateway.
 * O ponto de entrada é email-mcp/server.js; aqui ficam as peças.
 *
 * Por que não usar `email-mcp http` direto: na versão 0.6.0 ele reaproveita um
 * único transporte stateless para todas as requisições, e o SDK do MCP recusa
 * isso a partir da segunda requisição (HTTP 500). Aqui cada requisição ganha um
 * servidor MCP novo (createMcpHandler), reaproveitando as conexões IMAP.
 *
 * Garantias deste processo:
 *   - modo somente leitura forçado (MCP_EMAIL_READ_ONLY=true sempre);
 *   - trava no cliente IMAP: pastas abertas com EXAMINE e comandos de escrita
 *     bloqueados (ver imap-guard.js), e markRead do get_email ignorado;
 *   - só as ferramentas de leitura de e-mail ficam (EMAIL_MCP_ALLOWED_TOOLS);
 *   - nenhum serviço de fundo (agendador de envio, hooks, watcher);
 *   - escuta só em loopback e exige o token compartilhado com o gateway.
 */
import { createServer as createHttpServer } from 'node:http';
import { timingSafeEqual, createHash } from 'node:crypto';
import { findPackageJSON } from 'node:module';
import { createMcpHandler } from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { lockImapToReadOnly, isImapLocked, FORCED_ARGS } from './imap-guard.js';

// Somente leitura não é opcional neste projeto. Precisa vir antes do import
// dinâmico, porque o email-mcp lê o ambiente ao carregar a configuração.
process.env.MCP_EMAIL_READ_ONLY = 'true';
process.env.MCP_EMAIL_VERIFICATION_ENABLED ??= 'false';

// Trava o imapflow que o email-mcp usa antes de carregá-lo. Confere que é a
// mesma cópia do pacote; se o npm instalar outra aninhada, o processo não sobe.
const EMAIL_MCP_APP = import.meta.resolve('@codefuturist/email-mcp/dist/app.js');
const { ImapFlow } = await import('imapflow');
if (findPackageJSON('imapflow', EMAIL_MCP_APP) !== findPackageJSON('imapflow', import.meta.url)) {
  throw new Error('O email-mcp usa outra cópia do imapflow; a trava de somente leitura não pegaria');
}
lockImapToReadOnly(ImapFlow);

const { buildServices } = await import(EMAIL_MCP_APP);
const { default: createMcpServer } = await import('@codefuturist/email-mcp/dist/server.js');
const { default: registerAllTools } = await import('@codefuturist/email-mcp/dist/tools/register.js');
const { default: registerAllResources } = await import('@codefuturist/email-mcp/dist/resources/register.js');
const { default: registerAllPrompts } = await import('@codefuturist/email-mcp/dist/prompts/register.js');

/**
 * Lista de ferramentas permitidas (allowlist). Só leitura de e-mail entra.
 * Uma ferramenta nova numa versão futura do email-mcp fica de fora até você
 * incluí-la aqui ou em EMAIL_MCP_ALLOWED_TOOLS.
 */
export const DEFAULT_ALLOWED_TOOLS = [
  'list_accounts', 'list_mailboxes', 'list_emails', 'search_emails',
  'get_email', 'get_emails', 'get_email_status', 'get_thread',
  'download_attachment', 'extract_contacts', 'extract_calendar',
  'get_email_stats', 'find_email_folder', 'check_health',
];

const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost']);

export function readOptions(env = process.env) {
  const host = env.EMAIL_MCP_HTTP_HOST ?? '127.0.0.1';
  const port = Number(env.EMAIL_MCP_HTTP_PORT ?? 3871);
  const path = env.EMAIL_MCP_HTTP_PATH ?? '/mcp';
  const token = env.EMAIL_MCP_HTTP_TOKEN ?? '';
  const allowed = env.EMAIL_MCP_ALLOWED_TOOLS
    ? env.EMAIL_MCP_ALLOWED_TOOLS.split(',').map((s) => s.trim()).filter(Boolean)
    : DEFAULT_ALLOWED_TOOLS;

  if (!LOOPBACK.has(host)) throw new Error(`EMAIL_MCP_HTTP_HOST precisa ser loopback, veio "${host}"`);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('EMAIL_MCP_HTTP_PORT inválida');
  if (token.length < 32) throw new Error('EMAIL_MCP_HTTP_TOKEN precisa ter pelo menos 32 caracteres');
  return { host, port, path, token, allowed: new Set(allowed) };
}

const digest = (s) => createHash('sha256').update(s).digest();
/** Comparação em tempo constante, sem vazar o tamanho do token. */
export function tokenMatches(header, token) {
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return false;
  return timingSafeEqual(digest(header.slice(7)), digest(token));
}

/** Monta um servidor MCP novo só com as ferramentas permitidas. */
export function makeServerFactory(services, allowed) {
  return () => {
    const server = createMcpServer();
    const registerTool = server.registerTool.bind(server);
    server.registerTool = (name, config, handler) => {
      const forced = FORCED_ARGS[name];
      const wrapped = forced && typeof handler === 'function'
        ? (args, extra) => handler({ ...args, ...forced }, extra)
        : handler;
      const tool = registerTool(name, config, wrapped);
      if (!allowed.has(name)) tool.remove();
      return tool;
    };
    registerAllTools(server, services);
    registerAllResources(server, services);
    registerAllPrompts(server);
    return server;
  };
}

function json(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}

export async function start(env = process.env) {
  const opts = readOptions(env);
  const services = await buildServices();
  if (!services.config.settings.readOnly) throw new Error('email-mcp não ficou em modo somente leitura');
  if (!isImapLocked(ImapFlow)) throw new Error('trava de somente leitura do IMAP não aplicada');

  const handler = createMcpHandler(makeServerFactory(services, opts.allowed), {
    onerror: (err) => process.stderr.write(`[email-mcp] erro: ${err.message}\n`),
  });
  const handle = toNodeHandler(handler);

  const httpServer = createHttpServer((req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://localhost');
    if (req.method === 'GET' && pathname === '/healthz') return json(res, 200, { status: 'ok' });
    if (pathname !== opts.path) return json(res, 404, { error: 'not_found' });
    if (!tokenMatches(req.headers.authorization, opts.token)) {
      return json(res, 401, { error: 'unauthorized' }, { 'www-authenticate': 'Bearer' });
    }
    handle(req, res).catch((err) => {
      process.stderr.write(`[email-mcp] erro: ${err.message}\n`);
      if (!res.headersSent) json(res, 500, { error: 'internal_error' });
      else res.end();
    });
  });

  let closing = false;
  const shutdown = async () => {
    if (closing) return;
    closing = true;
    httpServer.close();
    await services.connections.closeAll().catch(() => {});
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  await new Promise((resolve) => httpServer.listen(opts.port, opts.host, resolve));
  process.stderr.write(`email-mcp (somente leitura) em http://${opts.host}:${opts.port}${opts.path}\n`);
  process.send?.('ready');
  return httpServer;
}

