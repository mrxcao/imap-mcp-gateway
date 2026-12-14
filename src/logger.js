/**
 * Log em JSON, uma linha por evento. Nunca registra corpo, query string,
 * cabeçalhos de autenticação nem tokens.
 */
export function createLogger({ enabled = true, write = (line) => process.stdout.write(`${line}\n`) } = {}) {
  const event = (name, fields = {}) => {
    write(JSON.stringify({ t: new Date().toISOString(), event: name, ...fields }));
  };

  const requests = (req, res, next) => {
    if (!enabled) return next();
    const start = process.hrtime.bigint();
    res.on('finish', () => {
      event('request', {
        method: req.method,
        path: req.originalUrl.split('?')[0].slice(0, 200),
        status: res.statusCode,
        ms: Number((process.hrtime.bigint() - start) / 1_000_000n),
        ip: req.ip,
        ...(res.locals.jti ? { jti: res.locals.jti } : {}),
      });
    });
    next();
  };

  return { event, requests };
}
