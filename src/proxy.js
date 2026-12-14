/**
 * Repassa /mcp ao email-mcp local com o token fixo dele.
 * Remove credenciais e cabeçalhos de proxy do cliente e faz streaming da resposta (SSE).
 */
import { Readable } from 'node:stream';

const DROP_REQUEST = new Set([
  'authorization', 'cookie', 'host', 'connection', 'keep-alive', 'proxy-authorization',
  'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'content-length',
  'forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-real-ip',
  'accept-encoding', 'expect',
]);
const DROP_RESPONSE = new Set([
  'connection', 'keep-alive', 'transfer-encoding', 'content-encoding', 'content-length',
  'set-cookie', 'www-authenticate', 'trailer', 'upgrade',
]);

export function createMcpProxy({ upstreamUrl, upstreamToken, fetchImpl = fetch, log }) {
  return async function mcpProxy(req, res) {
    const headers = new Headers();
    for (const [name, value] of Object.entries(req.headers)) {
      if (value === undefined || DROP_REQUEST.has(name)) continue;
      headers.set(name, Array.isArray(value) ? value.join(', ') : value);
    }
    headers.set('authorization', `Bearer ${upstreamToken}`);

    const controller = new AbortController();
    res.on('close', () => controller.abort());

    let upstream;
    try {
      upstream = await fetchImpl(upstreamUrl, {
        method: req.method,
        headers,
        body: ['GET', 'HEAD'].includes(req.method) ? undefined : req.body,
        signal: controller.signal,
        redirect: 'manual',
      });
    } catch (err) {
      if (controller.signal.aborted) return;
      log?.('upstream_error', { message: err.message });
      if (!res.headersSent) {
        res.status(502).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Servidor de e-mail indisponível' }, id: null });
      }
      return;
    }

    if (upstream.status === 401 || upstream.status === 403) {
      // O cliente não deve ver (nem tentar resolver) a autenticação interna.
      log?.('upstream_auth_failed', { status: upstream.status });
      res.status(502).json({ jsonrpc: '2.0', error: { code: -32603, message: 'Falha na autenticação interna' }, id: null });
      return;
    }

    res.status(upstream.status);
    for (const [name, value] of upstream.headers) {
      if (!DROP_RESPONSE.has(name)) res.setHeader(name, value);
    }
    if (!upstream.body) return res.end();
    res.flushHeaders();
    Readable.fromWeb(upstream.body)
      .on('error', () => res.destroy())
      .pipe(res);
  };
}
