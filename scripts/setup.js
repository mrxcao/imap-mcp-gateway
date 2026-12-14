#!/usr/bin/env node
/**
 * Gera os segredos e cria .env.gateway e .env.email-mcp (chmod 600).
 * Uso: npm run setup   (ou: node scripts/setup.js --force para sobrescrever)
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import readline from 'node:readline';
import { hashPassword } from '../src/security/password.js';
import { generateTotpSecret, otpauthUri, verifyTotp } from '../src/security/totp.js';
import { fillTemplate } from './env-file.js';

const FILES = { gateway: '.env.gateway', email: '.env.email-mcp' };
const force = process.argv.includes('--force');

for (const f of Object.values(FILES)) {
  if (fs.existsSync(f) && !force) {
    console.error(`${f} já existe. Rode com --force para sobrescrever (os tokens atuais deixam de valer).`);
    process.exit(1);
  }
}

const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: process.stdin.isTTY });
let muted = false;
rl._writeToOutput = (s) => {
  if (!muted || s.startsWith('\r\n') || s === '\n') rl.output.write(muted ? '\n' : s);
};
const lines = [];
let waiting = null;
rl.on('line', (l) => (waiting ? (waiting(l), (waiting = null)) : lines.push(l)));
function ask(question, { secret = false } = {}) {
  process.stdout.write(question);
  muted = secret && process.stdin.isTTY;
  return new Promise((resolve) => {
    const done = (l) => {
      muted = false;
      if (secret && !process.stdin.isTTY) process.stdout.write('\n');
      resolve(l.trim());
    };
    if (lines.length) done(lines.shift());
    else waiting = done;
  });
}

async function main() {
  console.log('Configuração do conector de e-mail. Nada aqui sai desta máquina.\n');

  let publicUrl;
  for (;;) {
    publicUrl = await ask('URL pública do gateway (ex.: https://mcp.seudominio.com): ');
    try {
      const u = new URL(publicUrl);
      if (u.protocol === 'https:' && u.pathname === '/') { publicUrl = u.origin; break; }
    } catch { /* pergunta de novo */ }
    console.log('  Use https:// e só o domínio, sem caminho.');
  }
  const address = await ask('Endereço da caixa (ex.: voce@btramos.com): ');
  const imapHost = await ask('Servidor IMAP (ex.: gatorNNNN.hostgator.com): ');
  const mailboxPassword = await ask('Senha da caixa de e-mail: ', { secret: true });

  let adminPassword;
  for (;;) {
    adminPassword = await ask('Senha de login do gateway (mín. 12 caracteres): ', { secret: true });
    const again = await ask('Repita a senha: ', { secret: true });
    if (adminPassword.length >= 12 && adminPassword === again) break;
    console.log('  As senhas não batem ou têm menos de 12 caracteres.');
  }

  const totpSecret = generateTotpSecret();
  console.log('\nAdicione esta conta no seu app autenticador (Google Authenticator, 1Password, Aegis...):');
  console.log(`  ${otpauthUri({ secret: totpSecret, issuer: 'Conector de e-mail', account: address })}`);
  console.log(`  Ou digite a chave manualmente: ${totpSecret}`);
  console.log('  Dica: para ver como QR no terminal, rode qrencode -t ansiutf8 \'<a linha otpauth acima>\'\n');
  for (;;) {
    const code = await ask('Digite o código de 6 dígitos que o app mostra agora: ');
    if (verifyTotp(totpSecret, code) !== null) break;
    console.log('  Código não confere. Confira o relógio do celular e tente de novo.');
  }

  const upstreamToken = crypto.randomBytes(32).toString('hex');
  const gatewayEnv = fillTemplate(fs.readFileSync('.env.gateway.example', 'utf8'), {
    PUBLIC_URL: publicUrl,
    JWT_SECRET: crypto.randomBytes(48).toString('base64url'),
    ADMIN_PASSWORD_HASH: await hashPassword(adminPassword),
    TOTP_SECRET: totpSecret,
    EMAIL_MCP_HTTP_TOKEN: upstreamToken,
  });
  const emailEnv = fillTemplate(fs.readFileSync('.env.email-mcp.example', 'utf8'), {
    MCP_EMAIL_ADDRESS: address,
    MCP_EMAIL_PASSWORD: mailboxPassword,
    MCP_EMAIL_IMAP_HOST: imapHost,
    MCP_EMAIL_SMTP_HOST: imapHost,
    EMAIL_MCP_HTTP_TOKEN: upstreamToken,
  });

  fs.writeFileSync(FILES.gateway, gatewayEnv, { mode: 0o600 });
  fs.writeFileSync(FILES.email, emailEnv, { mode: 0o600 });
  fs.chmodSync(FILES.gateway, 0o600);
  fs.chmodSync(FILES.email, 0o600);
  console.log(`\nPronto: ${FILES.gateway} e ${FILES.email} criados com permissão 600. Não comite esses arquivos.`);
}

main()
  .catch((err) => {
    console.error(`Erro: ${err.message}`);
    process.exitCode = 1;
  })
  .finally(() => rl.close());
