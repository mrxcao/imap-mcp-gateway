/**
 * Ponto de entrada do email-mcp (PM2: app "mail-mcp").
 * Fica separado de app.js porque o PM2 carrega o script por dentro do próprio
 * contêiner dele, e aí import.meta.main seria falso.
 */
import { start } from './app.js';

await start();
