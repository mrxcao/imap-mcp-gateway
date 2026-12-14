import crypto from 'node:crypto';
import { hashPassword } from '../../src/security/password.js';
import { generateTotpSecret } from '../../src/security/totp.js';

export const TEST_PASSWORD = 'senha-de-teste-bem-longa';

let cachedHash;
export async function testEnv(overrides = {}) {
  cachedHash ??= await hashPassword(TEST_PASSWORD);
  const totpSecret = generateTotpSecret();
  const env = {
    PUBLIC_URL: 'https://mcp.exemplo.com',
    JWT_SECRET: crypto.randomBytes(48).toString('base64url'),
    ADMIN_PASSWORD_HASH: cachedHash,
    TOTP_SECRET: totpSecret,
    EMAIL_MCP_HTTP_TOKEN: crypto.randomBytes(32).toString('hex'),
    EMAIL_MCP_URL: 'http://127.0.0.1:3871/mcp',
    LOG_REQUESTS: 'false',
    ...overrides,
  };
  return { env, totpSecret, password: TEST_PASSWORD };
}
