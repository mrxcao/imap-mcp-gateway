/**
 * Ponta a ponta: GreenMail (IMAP de teste) → email-mcp real (somente leitura)
 * → gateway → cliente MCP oficial fazendo OAuth como o Claude faz
 * (401 → metadados → DCR → /authorize → /token → /mcp).
 *
 * Precisa de Java e do jar do GreenMail standalone:
 *   GREENMAIL_JAR=/caminho/greenmail-standalone.jar npm run test:e2e
 * Sem isso, o teste é pulado.
 */
import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import nodemailer from 'nodemailer';
import { ImapFlow } from 'imapflow';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { UnauthorizedError } from '@modelcontextprotocol/sdk/client/auth.js';
import { hashPassword } from '../../src/security/password.js';
import { generateTotpSecret, totp } from '../../src/security/totp.js';
import { CALLBACK, postLogin, refresh } from '../helpers/oauth.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const JAR = process.env.GREENMAIL_JAR;
const hasJava = spawnSync('java', ['-version']).status === 0;
const skip = !JAR || !fs.existsSync(JAR) || !hasJava ? 'defina GREENMAIL_JAR e tenha Java instalado' : false;

const MAILBOX = 'voce@btramos.test';
const MAILBOX_PASSWORD = 'senha-imap-de-teste';
const ADMIN_PASSWORD = 'senha-do-gateway-bem-longa';
const SECRET_WORD = 'abacaxi-azul-7731';
const SUBJECT = 'Orçamento da reforma';

const freePort = () => new Promise((resolve, reject) => {
  const srv = net.createServer();
  srv.unref();
  srv.on('error', reject);
  srv.listen(0, '127.0.0.1', () => { const { port } = srv.address(); srv.close(() => resolve(port)); });
});

async function waitForPort(port, timeoutMs = 60_000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const ok = await new Promise((r) => {
      const s = net.connect(port, '127.0.0.1', () => { s.end(); r(true); });
      s.on('error', () => r(false));
    });
    if (ok) return;
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`porta ${port} não abriu`);
}

/** Sobe um processo Node com IPC e espera o 'ready'. Guarda stdout+stderr. */
function startNode(script, env) {
  const child = spawn(process.execPath, [script], {
    cwd: ROOT,
    env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env },
    stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
  });
  const out = [];
  child.stdout.on('data', (d) => out.push(d.toString()));
  child.stderr.on('data', (d) => out.push(d.toString()));
  const ready = new Promise((resolve, reject) => {
    child.on('message', (m) => m === 'ready' && resolve());
    child.on('exit', (code) => reject(new Error(`${script} saiu (${code}):\n${out.join('')}`)));
  });
  return { child, ready, logs: () => out.join('') };
}

const stop = (child) => new Promise((resolve) => {
  if (!child || child.exitCode !== null) return resolve();
  child.once('exit', resolve);
  child.kill('SIGTERM');
});

/** Provedor OAuth do SDK oficial. O "navegador" aqui é um POST no formulário de login. */
class TestOAuthProvider {
  constructor(totpSecret) {
    this.totpSecret = totpSecret;
    this.lastCode = null;
    this.loginPageStatus = null;
  }
  get redirectUrl() { return CALLBACK; }
  get clientMetadata() {
    return { client_name: 'Teste E2E', redirect_uris: [CALLBACK], grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none' };
  }
  clientInformation() { return this.client; }
  saveClientInformation(info) { this.client = info; }
  tokens() { return this.savedTokens; }
  saveTokens(t) { this.savedTokens = t; }
  saveCodeVerifier(v) { this.verifier = v; }
  codeVerifier() { return this.verifier; }
  async redirectToAuthorization(url) {
    this.authorizeUrl = url;
    const page = await fetch(url);
    this.loginPageStatus = page.status;
    const params = Object.fromEntries(url.searchParams);
    const res = await postLogin(url.origin, params, { password: ADMIN_PASSWORD, totpCode: totp(this.totpSecret, Date.now()) });
    assert.equal(res.status, 302, await res.text());
    const back = new URL(res.headers.get('location'));
    assert.equal(back.searchParams.get('state'), params.state ?? null);
    this.lastCode = back.searchParams.get('code');
  }
}

describe('ponta a ponta com IMAP de teste', { skip }, () => {
  const state = {};

  before(async () => {
    const [smtp, imaps, api, mcpPort, gwPort] = await Promise.all(Array.from({ length: 5 }, freePort));
    Object.assign(state, { smtp, imaps, mcpPort, gwPort });

    state.greenmail = spawn('java', [
      '-Dgreenmail.hostname=127.0.0.1',
      `-Dgreenmail.smtp.port=${smtp}`, '-Dgreenmail.smtp.hostname=127.0.0.1',
      `-Dgreenmail.imaps.port=${imaps}`, '-Dgreenmail.imaps.hostname=127.0.0.1',
      `-Dgreenmail.api.port=${api}`, '-Dgreenmail.api.hostname=127.0.0.1',
      `-Dgreenmail.users=voce:${MAILBOX_PASSWORD}@btramos.test`, '-Dgreenmail.users.login=email',
      '-jar', JAR,
    ], { stdio: 'ignore' });
    await Promise.all([waitForPort(smtp), waitForPort(imaps)]);

    const mailer = nodemailer.createTransport({ host: '127.0.0.1', port: smtp, secure: false, ignoreTLS: true });
    await mailer.sendMail({ from: 'Ana <ana@exemplo.test>', to: MAILBOX, subject: SUBJECT, text: `Segue o valor: R$ 12.345. Palavra-chave: ${SECRET_WORD}.` });
    await mailer.sendMail({ from: 'loja@exemplo.test', to: MAILBOX, subject: 'Seu pedido saiu para entrega', text: 'Chega amanhã.' });

    state.stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'e2e-gw-'));
    state.upstreamToken = crypto.randomBytes(32).toString('hex');
    state.mcp = startNode('email-mcp/server.js', {
      MCP_EMAIL_ADDRESS: MAILBOX,
      MCP_EMAIL_PASSWORD: MAILBOX_PASSWORD,
      MCP_EMAIL_IMAP_HOST: '127.0.0.1',
      MCP_EMAIL_IMAP_PORT: String(imaps),
      MCP_EMAIL_IMAP_TLS: 'true',
      MCP_EMAIL_IMAP_VERIFY_SSL: 'false', // certificado autoassinado do GreenMail
      MCP_EMAIL_SMTP_HOST: '127.0.0.1',
      MCP_EMAIL_READ_ONLY: 'true',
      MCP_EMAIL_CACHE_ENABLED: 'false',
      EMAIL_MCP_HTTP_HOST: '127.0.0.1',
      EMAIL_MCP_HTTP_PORT: String(mcpPort),
      EMAIL_MCP_HTTP_TOKEN: state.upstreamToken,
      XDG_STATE_HOME: path.join(state.stateDir, 'state'),
      XDG_CACHE_HOME: path.join(state.stateDir, 'cache'),
      XDG_CONFIG_HOME: path.join(state.stateDir, 'config'),
    });
    await state.mcp.ready;

    state.totpSecret = generateTotpSecret();
    state.base = `http://127.0.0.1:${gwPort}`;
    state.gateway = startNode('src/server.js', {
      PUBLIC_URL: state.base,
      ALLOW_INSECURE_HTTP: 'true', // só no teste: em produção é HTTPS atrás do proxy
      HOST: '127.0.0.1',
      PORT: String(gwPort),
      JWT_SECRET: crypto.randomBytes(48).toString('base64url'),
      ADMIN_PASSWORD_HASH: await hashPassword(ADMIN_PASSWORD),
      TOTP_SECRET: state.totpSecret,
      EMAIL_MCP_URL: `http://127.0.0.1:${mcpPort}/mcp`,
      EMAIL_MCP_HTTP_TOKEN: state.upstreamToken,
      DB_PATH: path.join(state.stateDir, 'gateway.db'),
      LOG_REQUESTS: 'true',
    });
    await state.gateway.ready;
  });

  after(async () => {
    await state.client?.close().catch(() => {});
    await Promise.all([stop(state.gateway?.child), stop(state.mcp?.child)]);
    await stop(state.greenmail);
    if (state.stateDir) fs.rmSync(state.stateDir, { recursive: true, force: true });
  });

  test('o cliente MCP oficial faz o OAuth inteiro sozinho a partir do 401', async () => {
    const provider = new TestOAuthProvider(state.totpSecret);
    const mcpUrl = new URL(`${state.base}/mcp`);
    const first = new StreamableHTTPClientTransport(mcpUrl, { authProvider: provider });
    await assert.rejects(new Client({ name: 'e2e', version: '1' }).connect(first), UnauthorizedError);

    assert.equal(provider.loginPageStatus, 200, 'página de login abriu');
    assert.equal(provider.authorizeUrl.searchParams.get('code_challenge_method'), 'S256');
    assert.equal(provider.authorizeUrl.searchParams.get('resource'), mcpUrl.href);
    assert.ok(provider.client?.client_id, 'registrou-se via DCR');
    assert.ok(provider.lastCode);
    await first.finishAuth(provider.lastCode);
    assert.ok(provider.savedTokens.access_token);
    assert.ok(provider.savedTokens.refresh_token);

    state.provider = provider;
    state.client = new Client({ name: 'e2e', version: '1' });
    await state.client.connect(new StreamableHTTPClientTransport(mcpUrl, { authProvider: provider }));
  });

  test('só as ferramentas de leitura aparecem', async () => {
    const { tools } = await state.client.listTools();
    const names = tools.map((t) => t.name).sort();
    for (const n of ['list_emails', 'search_emails', 'get_email', 'list_mailboxes']) assert.ok(names.includes(n), n);
    for (const n of ['send_email', 'reply_email', 'forward_email', 'delete_email', 'move_email', 'mark_email', 'save_draft']) {
      assert.ok(!names.includes(n), `${n} não pode aparecer`);
    }
    state.toolNames = names;
  });

  test('lista, busca e lê os e-mails de teste', async () => {
    const list = await state.client.callTool({ name: 'list_emails', arguments: { account: 'default' } });
    assert.ok(!list.isError, JSON.stringify(list));
    assert.equal(list.structuredContent.total, 2);
    const found = await state.client.callTool({ name: 'search_emails', arguments: { account: 'default', query: SECRET_WORD } });
    assert.equal(found.structuredContent.count, 1);
    const [hit] = found.structuredContent.emails;
    assert.equal(hit.subject, SUBJECT);
    const mail = await state.client.callTool({ name: 'get_email', arguments: { account: 'default', emailId: hit.id, markRead: true } });
    assert.match(mail.content[0].text, new RegExp(SECRET_WORD));
  });

  test('nada muda na caixa: ferramentas de escrita falham e o e-mail segue não lido', async () => {
    const send = await state.client.callTool({ name: 'send_email', arguments: { account: 'default', to: ['x@exemplo.test'], subject: 'x', body: 'x' } }).catch((e) => ({ isError: true, e }));
    assert.equal(send.isError, true);
    const del = await state.client.callTool({ name: 'delete_email', arguments: { account: 'default', emailId: '1' } }).catch((e) => ({ isError: true, e }));
    assert.equal(del.isError, true);

    // Confere direto no servidor IMAP, sem passar pelo email-mcp.
    const imap = new ImapFlow({ host: '127.0.0.1', port: state.imaps, secure: true, tls: { rejectUnauthorized: false }, auth: { user: MAILBOX, pass: MAILBOX_PASSWORD }, logger: false });
    await imap.connect();
    const lock = await imap.getMailboxLock('INBOX');
    try {
      const msgs = [];
      for await (const m of imap.fetch('1:*', { flags: true, envelope: true })) msgs.push(m);
      assert.equal(msgs.length, 2, 'nenhum e-mail apagado nem movido');
      for (const m of msgs) assert.ok(!m.flags.has('\\Seen'), `${m.envelope.subject} deveria continuar não lido (markRead=true foi pedido)`);
    } finally {
      lock.release();
      await imap.logout();
    }
  });

  test('refresh token renova o acesso e o novo token funciona', async () => {
    const { client_id: clientId } = state.provider.client;
    const r = await refresh(state.base, { clientId, refreshToken: state.provider.savedTokens.refresh_token });
    assert.equal(r.res.status, 200, JSON.stringify(r.json));
    state.provider.saveTokens(r.json);
    const c = new Client({ name: 'e2e-2', version: '1' });
    await c.connect(new StreamableHTTPClientTransport(new URL(`${state.base}/mcp`), { authProvider: state.provider }));
    const { tools } = await c.listTools();
    assert.ok(tools.length > 0);
    await c.close();
  });

  test('o email-mcp não aceita conexão sem o token interno', async () => {
    const url = `http://127.0.0.1:${state.mcpPort}/mcp`;
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
    assert.equal((await fetch(url, { method: 'POST', headers, body })).status, 401);
    assert.equal((await fetch(url, { method: 'POST', headers: { ...headers, authorization: `Bearer ${state.provider.savedTokens.access_token}` }, body })).status, 401, 'o JWT do Claude não serve lá dentro');
  });

  test('os logs não guardam conteúdo de e-mail nem segredos', async () => {
    await new Promise((r) => setTimeout(r, 200));
    const gwLogs = state.gateway.logs();
    assert.match(gwLogs, /"path":"\/mcp"/, 'o gateway registrou as requisições');
    for (const s of [SECRET_WORD, SUBJECT, 'R$ 12.345', ADMIN_PASSWORD, MAILBOX_PASSWORD, state.upstreamToken, state.provider.savedTokens.access_token, state.provider.savedTokens.refresh_token]) {
      assert.ok(!gwLogs.includes(s), `gateway vazou: ${s.slice(0, 12)}…`);
    }
    const mcpLogs = state.mcp.logs();
    for (const s of [SECRET_WORD, 'R$ 12.345', MAILBOX_PASSWORD, state.upstreamToken]) {
      assert.ok(!mcpLogs.includes(s), `email-mcp vazou: ${s.slice(0, 12)}…`);
    }
  });
});
