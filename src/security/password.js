/**
 * Hash de senha com argon2id do próprio Node (crypto.argon2), no formato PHC:
 *   $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
 * Parâmetros padrão seguem a recomendação mínima da OWASP (19 MiB, 2 passadas).
 */
import crypto from 'node:crypto';
import { promisify } from 'node:util';

const argon2 = promisify(crypto.argon2);
const DEFAULTS = { memory: 19_456, passes: 2, parallelism: 1, tagLength: 32 };
const PHC = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/;

const b64 = (buf) => buf.toString('base64').replace(/=+$/, '');
const unb64 = (s) => Buffer.from(s, 'base64');

export const isPhcArgon2 = (s) => PHC.test(String(s));

export async function hashPassword(password, params = DEFAULTS) {
  if (typeof password !== 'string' || password.length < 12) {
    throw new Error('A senha precisa ter pelo menos 12 caracteres');
  }
  const nonce = crypto.randomBytes(16);
  const tag = await argon2('argon2id', { message: password, nonce, ...params });
  return `$argon2id$v=19$m=${params.memory},t=${params.passes},p=${params.parallelism}$${b64(nonce)}$${b64(tag)}`;
}

export async function verifyPassword(phc, password) {
  const m = PHC.exec(String(phc));
  if (!m || typeof password !== 'string' || password.length > 1024) return false;
  const [, memory, passes, parallelism, salt, hash] = m;
  const expected = unb64(hash);
  const tag = await argon2('argon2id', {
    message: password,
    nonce: unb64(salt),
    memory: Number(memory),
    passes: Number(passes),
    parallelism: Number(parallelism),
    tagLength: expected.length,
  });
  return crypto.timingSafeEqual(tag, expected);
}
