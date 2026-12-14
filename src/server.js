/** Ponto de entrada do gateway (usado pelo PM2). */
import { loadConfig } from './config.js';
import { openStore } from './store.js';
import { createApp } from './app.js';
import { createLogger } from './logger.js';

const PURGE_INTERVAL_MS = 10 * 60_000;

function main() {
  let config;
  try {
    config = loadConfig();
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }

  const logger = createLogger({ enabled: config.logRequests });
  const store = openStore(config.dbPath);
  store.purge(Date.now());
  const app = createApp({ config, store, logger });

  const server = app.listen(config.port, config.host, () => {
    logger.event('started', { host: config.host, port: config.port, resource: config.resource });
    process.send?.('ready'); // PM2 com wait_ready
  });
  server.headersTimeout = 30_000;
  server.requestTimeout = 0; // streams SSE podem durar
  server.keepAliveTimeout = 65_000;

  const purge = setInterval(() => store.purge(Date.now()), PURGE_INTERVAL_MS);
  purge.unref();

  let stopping = false;
  const shutdown = (signal) => {
    if (stopping) return;
    stopping = true;
    logger.event('stopping', { signal });
    clearInterval(purge);
    server.close(() => {
      store.close();
      process.exit(0);
    });
    server.closeIdleConnections();
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main();
