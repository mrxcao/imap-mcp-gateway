/** Um "email-mcp" falso: guarda o que recebeu e responde em JSON ou SSE. */
import http from 'node:http';

export async function startFakeUpstream() {
  const received = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      received.push({ method: req.method, url: req.url, headers: req.headers, body });
      if (req.headers['x-test-sse']) {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'mcp-session-id': 'sess-1', 'set-cookie': 'a=b' });
        res.write('event: message\ndata: {"parte":1}\n\n');
        setTimeout(() => {
          res.write('event: message\ndata: {"parte":2}\n\n');
          res.end();
        }, 50);
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'a=b' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { eco: body } }));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  return { url: `http://127.0.0.1:${port}/mcp`, received, close: () => new Promise((r) => server.close(r)) };
}
