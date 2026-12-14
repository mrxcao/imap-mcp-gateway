/**
 * Armazenamento em SQLite (node:sqlite, sem dependência nativa).
 * Códigos de autorização e refresh tokens são guardados só como hash SHA-256.
 */
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { sha256 } from './security/tokens.js';

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS clients (
    id            TEXT PRIMARY KEY,
    name          TEXT,
    redirect_uris TEXT NOT NULL,
    created_at    INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS auth_codes (
    hash           TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    redirect_uri   TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    scope          TEXT NOT NULL,
    family         TEXT NOT NULL,
    expires_at     INTEGER NOT NULL,
    used           INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    hash       TEXT PRIMARY KEY,
    family     TEXT NOT NULL,
    client_id  TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    scope      TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used       INTEGER NOT NULL DEFAULT 0
  );
  CREATE INDEX IF NOT EXISTS refresh_family ON refresh_tokens(family);
  CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
`;

export function openStore(dbPath) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true, mode: 0o700 });
  }
  const db = new DatabaseSync(dbPath);
  if (dbPath !== ':memory:') fs.chmodSync(dbPath, 0o600);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  db.exec(SCHEMA);

  const q = {
    insertClient: db.prepare('INSERT INTO clients (id, name, redirect_uris, created_at) VALUES (?, ?, ?, ?)'),
    getClient: db.prepare('SELECT * FROM clients WHERE id = ?'),
    countClients: db.prepare('SELECT COUNT(*) AS n FROM clients'),
    pruneIdleClients: db.prepare(`
      DELETE FROM clients WHERE created_at < ? AND id NOT IN (SELECT client_id FROM refresh_tokens)`),
    oldestIdleClient: db.prepare(`
      SELECT id FROM clients WHERE id NOT IN (SELECT client_id FROM refresh_tokens)
      ORDER BY created_at LIMIT 1`),
    deleteClient: db.prepare('DELETE FROM clients WHERE id = ?'),

    insertCode: db.prepare(`INSERT INTO auth_codes
      (hash, client_id, redirect_uri, code_challenge, scope, family, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`),
    getCode: db.prepare('SELECT * FROM auth_codes WHERE hash = ?'),
    markCodeUsed: db.prepare('UPDATE auth_codes SET used = 1 WHERE hash = ? AND used = 0'),

    insertRefresh: db.prepare(`INSERT INTO refresh_tokens
      (hash, family, client_id, scope, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`),
    getRefresh: db.prepare('SELECT * FROM refresh_tokens WHERE hash = ?'),
    markRefreshUsed: db.prepare('UPDATE refresh_tokens SET used = 1 WHERE hash = ? AND used = 0'),
    revokeFamily: db.prepare('DELETE FROM refresh_tokens WHERE family = ?'),
    revokeAll: db.prepare('DELETE FROM refresh_tokens'),
    deleteAllClients: db.prepare('DELETE FROM clients'),

    purgeCodes: db.prepare('DELETE FROM auth_codes WHERE expires_at < ?'),
    purgeRefresh: db.prepare('DELETE FROM refresh_tokens WHERE expires_at < ?'),

    getMeta: db.prepare('SELECT value FROM meta WHERE key = ?'),
    setMeta: db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'),
  };

  const tx = (fn) => (...args) => {
    db.exec('BEGIN IMMEDIATE');
    try {
      const r = fn(...args);
      db.exec('COMMIT');
      return r;
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
  };

  return {
    db,
    close: () => db.close(),

    // ---- clientes (DCR) ----
    createClient({ id, name, redirectUris, nowMs, maxClients }) {
      return tx(() => {
        if (q.countClients.get().n >= maxClients) {
          const idle = q.oldestIdleClient.get();
          if (!idle) return false;
          q.deleteClient.run(idle.id);
        }
        q.insertClient.run(id, name ?? null, JSON.stringify(redirectUris), nowMs);
        return true;
      })();
    },
    getClient(id) {
      if (typeof id !== 'string' || id.length > 200) return null;
      const row = q.getClient.get(id);
      return row ? { ...row, redirect_uris: JSON.parse(row.redirect_uris) } : null;
    },

    // ---- códigos de autorização ----
    saveAuthCode({ code, clientId, redirectUri, codeChallenge, scope, family, expiresAt }) {
      q.insertCode.run(sha256(code), clientId, redirectUri, codeChallenge, scope, family, expiresAt);
    },
    /** Consome o código uma única vez. Se já foi usado, devolve { reused: true, row }. */
    consumeAuthCode: tx((code) => {
      const row = q.getCode.get(sha256(code));
      if (!row) return null;
      if (q.markCodeUsed.run(row.hash).changes === 0) return { reused: true, row };
      return { reused: false, row };
    }),

    // ---- refresh tokens ----
    saveRefreshToken({ token, family, clientId, scope, nowMs, ttlMs }) {
      q.insertRefresh.run(sha256(token), family, clientId, scope, nowMs, nowMs + ttlMs);
    },
    consumeRefreshToken: tx((token) => {
      const row = q.getRefresh.get(sha256(token));
      if (!row) return null;
      if (q.markRefreshUsed.run(row.hash).changes === 0) return { reused: true, row };
      return { reused: false, row };
    }),
    findRefreshToken(token) {
      return q.getRefresh.get(sha256(token)) ?? null;
    },
    revokeFamily(family) {
      return q.revokeFamily.run(family).changes;
    },
    revokeEverything: tx(() => {
      const tokens = q.revokeAll.run().changes;
      const clients = q.deleteAllClients.run().changes;
      return { tokens, clients };
    }),

    // ---- TOTP: impede reusar o mesmo código ----
    lastTotpStep() {
      return Number(q.getMeta.get('totp_last_step')?.value ?? -1);
    },
    setLastTotpStep(step) {
      q.setMeta.run('totp_last_step', String(step));
    },

    // ---- limpeza periódica ----
    purge(nowMs) {
      q.purgeCodes.run(nowMs);
      q.purgeRefresh.run(nowMs); // tokens usados ficam até vencer, para detectar reuso
      q.pruneIdleClients.run(nowMs - 86_400_000);
    },
  };
}
