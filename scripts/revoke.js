#!/usr/bin/env node
/**
 * Revoga todos os acessos: apaga refresh tokens e clientes registrados.
 * Os JWTs em uso deixam de valer na hora (o gateway confere se o cliente existe).
 * Depois disso, conecte o conector de novo no Claude e faça login.
 */
import { openStore } from '../src/store.js';

const store = openStore(process.env.DB_PATH || './data/gateway.db');
const { tokens, clients } = store.revokeEverything();
store.close();
console.log(`Revogados ${tokens} refresh token(s) e ${clients} cliente(s).`);
