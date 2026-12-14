import { test } from 'node:test';
import assert from 'node:assert/strict';
import { loadConfig } from '../../src/config.js';
import { testEnv } from '../helpers/env.js';

test('configuração válida', async () => {
  const { env } = await testEnv();
  const c = loadConfig(env);
  assert.equal(c.resource, 'https://mcp.exemplo.com/mcp');
  assert.equal(c.host, '127.0.0.1');
  assert.equal(c.trustProxy, 'loopback');
  assert.deepEqual([...c.redirectUris], ['https://claude.ai/api/mcp/auth_callback']);
});

test('lista todos os erros de uma vez', () => {
  assert.throws(() => loadConfig({}), (err) => {
    assert.equal(err.code, 'CONFIG_INVALID');
    for (const k of ['PUBLIC_URL', 'JWT_SECRET', 'ADMIN_PASSWORD_HASH', 'TOTP_SECRET', 'EMAIL_MCP_HTTP_TOKEN']) {
      assert.match(err.message, new RegExp(k));
    }
    return true;
  });
});

test('recusa http, caminho na URL, segredos fracos e email-mcp fora do loopback', async () => {
  const { env } = await testEnv();
  const bad = (patch, re) => assert.throws(() => loadConfig({ ...env, ...patch }), re);
  bad({ PUBLIC_URL: 'http://mcp.exemplo.com' }, /https/);
  bad({ PUBLIC_URL: 'https://mcp.exemplo.com/sub' }, /sem caminho/);
  bad({ JWT_SECRET: 'curto' }, /JWT_SECRET/);
  bad({ TOTP_SECRET: 'AAAA' }, /TOTP_SECRET/);
  bad({ ADMIN_PASSWORD_HASH: 'senha-em-texto' }, /ADMIN_PASSWORD_HASH/);
  bad({ EMAIL_MCP_URL: 'http://10.0.0.5:3871/mcp' }, /loopback/);
  bad({ ALLOWED_REDIRECT_URIS: 'http://claude.ai/cb' }, /https/);
  assert.equal(loadConfig({ ...env, PUBLIC_URL: 'http://127.0.0.1:9', ALLOW_INSECURE_HTTP: 'true' }).resource, 'http://127.0.0.1:9/mcp');
});
