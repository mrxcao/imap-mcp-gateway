import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { quoteEnvValue, fillTemplate } from '../../scripts/env-file.js';

test('quoteEnvValue escolhe aspas que preservam o valor no --env-file do Node', () => {
  const values = ['simples', '$argon2id$v=19$m=19456,t=2,p=1$abc$def', "com ' aspas", 'com " e \'', 'a#b c', 'x\\ny'];
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'envq-'));
  const file = path.join(dir, '.env');
  fs.writeFileSync(file, values.map((v, i) => `V${i}=${quoteEnvValue(v)}`).join('\n'));
  const out = JSON.parse(execFileSync(process.execPath, [`--env-file=${file}`, '-e',
    `console.log(JSON.stringify(${JSON.stringify(values.map((_, i) => `V${i}`))}.map((k) => process.env[k])))`]).toString());
  assert.deepEqual(out, values);
  assert.throws(() => quoteEnvValue('linha\nnova'), /quebra de linha/);
});

test('fillTemplate troca só as chaves pedidas e mantém comentários', () => {
  const t = '# comentário\nA=1\nB=2\n# C=3';
  assert.equal(fillTemplate(t, { B: 'x y' }), "# comentário\nA=1\nB='x y'\n# C=3");
  assert.throws(() => fillTemplate(t, { Z: '1' }), /Z/);
});

test('os .env de exemplo não têm chave ativa vazia', () => {
  for (const file of ['.env.gateway.example', '.env.email-mcp.example']) {
    for (const line of fs.readFileSync(new URL(`../../${file}`, import.meta.url), 'utf8').split('\n')) {
      if (!line.trim() || line.trimStart().startsWith('#')) continue;
      assert.match(line, /^[A-Z0-9_]+=.+$/, `${file}: "${line}" vazia (comente a linha em vez de deixar sem valor)`);
    }
  }
});
