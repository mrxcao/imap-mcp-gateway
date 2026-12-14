/**
 * TOTP (RFC 6238): 6 dígitos, passo de 30 s, HMAC-SHA1, como os apps
 * autenticadores comuns. Aceita um passo de tolerância para relógio.
 */
import crypto from 'node:crypto';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[\s=-]/g, '');
  if (!clean || /[^A-Z2-7]/.test(clean)) throw new Error('base32 inválido');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    value = (value << 5) | ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export const generateTotpSecret = () => base32Encode(crypto.randomBytes(20));

export function hotp(key, counter, digits = 6) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = mac[mac.length - 1] & 0xf;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
  return String(code).padStart(digits, '0');
}

export const timeStep = (nowMs, period = 30) => Math.floor(nowMs / 1000 / period);

export function totp(secret, nowMs = Date.now()) {
  return hotp(base32Decode(secret), timeStep(nowMs));
}

/**
 * Confere o código e devolve o passo (counter) que bateu, ou null.
 * Quem chama guarda o último passo aceito para impedir reuso do mesmo código.
 */
export function verifyTotp(secret, token, { nowMs = Date.now(), window = 1, lastUsedStep = -1 } = {}) {
  if (typeof token !== 'string' || !/^\d{6}$/.test(token)) return null;
  const key = base32Decode(secret);
  const current = timeStep(nowMs);
  let matched = null;
  for (let i = -window; i <= window; i += 1) {
    const step = current + i;
    const candidate = Buffer.from(hotp(key, step));
    // compara todos os passos, sem sair cedo
    if (crypto.timingSafeEqual(candidate, Buffer.from(token)) && step > lastUsedStep) matched = step;
  }
  return matched;
}

export function otpauthUri({ secret, issuer, account }) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const q = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: '6', period: '30' });
  return `otpauth://totp/${label}?${q}`;
}
