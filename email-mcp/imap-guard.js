/**
 * Trava de somente leitura no nível do IMAP.
 *
 * O MCP_EMAIL_READ_ONLY do email-mcp esconde as ferramentas de escrita, mas
 * algumas de leitura ainda escrevem: get_email com markRead=true marca o
 * e-mail como lido mesmo em modo somente leitura (visto no teste e2e com a
 * 0.6.0). Por isso a trava fica também aqui embaixo, no cliente IMAP:
 *   - toda pasta é aberta com EXAMINE (readOnly), então o servidor recusa
 *     qualquer mudança de flag;
 *   - os métodos que escrevem (mover, apagar, copiar, flags, criar pasta,
 *     anexar mensagem) passam a falhar antes de falar com o servidor.
 */
export const IMAP_WRITE_METHODS = Object.freeze([
  'append', 'mailboxCreate', 'mailboxDelete', 'mailboxRename', 'mailboxSubscribe',
  'mailboxUnsubscribe', 'messageCopy', 'messageDelete', 'messageFlagsAdd',
  'messageFlagsRemove', 'messageFlagsSet', 'messageMove', 'setFlagColor',
]);

const LOCKED = Symbol.for('imap-mcp-gateway.readOnlyLock');

export class ReadOnlyImapError extends Error {
  constructor(method) {
    super(`Operação IMAP bloqueada (somente leitura): ${method}`);
    this.name = 'ReadOnlyImapError';
  }
}

/** Altera o prototype da classe ImapFlow. Idempotente. */
export function lockImapToReadOnly(ImapFlow) {
  const proto = ImapFlow?.prototype;
  if (!proto) throw new Error('ImapFlow inválido');
  if (proto[LOCKED]) return;

  for (const name of IMAP_WRITE_METHODS) {
    // Se uma versão nova do imapflow renomear algo, melhor parar do que deixar passar.
    if (typeof proto[name] !== 'function') throw new Error(`imapflow sem o método ${name}: revise a trava`);
    proto[name] = async function blocked() { throw new ReadOnlyImapError(name); };
  }
  for (const name of ['mailboxOpen', 'getMailboxLock']) {
    const original = proto[name];
    if (typeof original !== 'function') throw new Error(`imapflow sem o método ${name}: revise a trava`);
    proto[name] = function readOnlyOpen(path, options) {
      return original.call(this, path, { ...options, readOnly: true });
    };
  }
  Object.defineProperty(proto, LOCKED, { value: true });
}

export const isImapLocked = (ImapFlow) => Boolean(ImapFlow?.prototype?.[LOCKED]);

/** Argumentos que nunca passam, por ferramenta. */
export const FORCED_ARGS = Object.freeze({
  get_email: Object.freeze({ markRead: false }),
});
