import { test } from 'node:test';
import assert from 'node:assert/strict';
import { lockImapToReadOnly, isImapLocked, IMAP_WRITE_METHODS, ReadOnlyImapError } from '../../email-mcp/imap-guard.js';

function fakeImapFlow() {
  class Fake {}
  const calls = [];
  for (const m of IMAP_WRITE_METHODS) Fake.prototype[m] = async () => calls.push(m);
  Fake.prototype.mailboxOpen = async function (path, opts) { calls.push(['open', path, opts]); };
  Fake.prototype.getMailboxLock = async function (path, opts) { calls.push(['lock', path, opts]); };
  return { Fake, calls };
}

test('bloqueia todos os métodos de escrita', async () => {
  const { Fake, calls } = fakeImapFlow();
  lockImapToReadOnly(Fake);
  const c = new Fake();
  for (const m of IMAP_WRITE_METHODS) await assert.rejects(c[m]('1', ['\\Seen']), ReadOnlyImapError);
  assert.equal(calls.length, 0);
});

test('abre as pastas sempre em modo leitura (EXAMINE)', async () => {
  const { Fake, calls } = fakeImapFlow();
  lockImapToReadOnly(Fake);
  const c = new Fake();
  await c.mailboxOpen('INBOX');
  await c.getMailboxLock('INBOX', { readOnly: false, description: 'x' });
  assert.deepEqual(calls, [['open', 'INBOX', { readOnly: true }], ['lock', 'INBOX', { readOnly: true, description: 'x' }]]);
});

test('é idempotente e recusa uma versão sem os métodos esperados', () => {
  const { Fake } = fakeImapFlow();
  lockImapToReadOnly(Fake);
  lockImapToReadOnly(Fake);
  assert.ok(isImapLocked(Fake));
  class Old { async mailboxOpen() {} async getMailboxLock() {} }
  assert.throws(() => lockImapToReadOnly(Old), /revise a trava/);
});

test('funciona no imapflow real instalado', async () => {
  const { ImapFlow } = await import('imapflow');
  assert.doesNotThrow(() => lockImapToReadOnly(ImapFlow));
});
