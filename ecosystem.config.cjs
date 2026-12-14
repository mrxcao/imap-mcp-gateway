/**
 * PM2: dois processos, ambos só em 127.0.0.1.
 *   pm2 start ecosystem.config.cjs && pm2 save
 * Os segredos ficam em .env.gateway e .env.email-mcp (chmod 600), lidos pelo
 * próprio Node (--env-file), então não aparecem no `pm2 env` nem no dump do PM2.
 */
const path = require('node:path');

const cwd = __dirname;
// Node 24.7+ (recomendado 26 LTS). Se o PM2 da VPS roda outra versão para os
// outros apps, aponte para o binário certo: MAIL_NODE_BIN=/caminho/node pm2 start ...
const interpreter = process.env.MAIL_NODE_BIN || 'node';
const common = {
  cwd,
  interpreter,
  exec_mode: 'fork',
  instances: 1,
  autorestart: true,
  max_restarts: 10,
  min_uptime: '10s',
  restart_delay: 3000,
  kill_timeout: 6000,
  time: true,
  merge_logs: true,
};

module.exports = {
  apps: [
    {
      ...common,
      name: 'mail-mcp',
      script: path.join(cwd, 'email-mcp/server.js'),
      node_args: ['--env-file=.env.email-mcp'],
      max_memory_restart: '300M',
      out_file: path.join(cwd, 'logs/mail-mcp.out.log'),
      error_file: path.join(cwd, 'logs/mail-mcp.err.log'),
      env: { NODE_ENV: 'production' },
    },
    {
      ...common,
      name: 'mail-gateway',
      script: path.join(cwd, 'src/server.js'),
      node_args: ['--env-file=.env.gateway'],
      wait_ready: true,
      listen_timeout: 10000,
      max_memory_restart: '200M',
      out_file: path.join(cwd, 'logs/mail-gateway.out.log'),
      error_file: path.join(cwd, 'logs/mail-gateway.err.log'),
      env: { NODE_ENV: 'production' },
    },
  ],
};
