/** Escreve valores em arquivos .env no formato que o `node --env-file` entende. */

export function quoteEnvValue(value) {
  const v = String(value);
  if (/[\r\n]/.test(v)) throw new Error('valores com quebra de linha não são suportados');
  if (/^[A-Za-z0-9_@.:/+=,-]*$/.test(v)) return v;
  for (const q of ["'", '"', '`']) if (!v.includes(q)) return `${q}${v}${q}`;
  throw new Error('o valor tem aspas simples, duplas e crase ao mesmo tempo; troque a senha');
}

/** Troca o valor de chaves existentes num modelo KEY=valor, mantendo os comentários. */
export function fillTemplate(template, values) {
  const seen = new Set();
  const out = template.split('\n').map((line) => {
    const m = /^([A-Z0-9_]+)=/.exec(line);
    if (!m || !(m[1] in values)) return line;
    seen.add(m[1]);
    return `${m[1]}=${quoteEnvValue(values[m[1]])}`;
  });
  const missing = Object.keys(values).filter((k) => !seen.has(k));
  if (missing.length) throw new Error(`modelo sem as chaves: ${missing.join(', ')}`);
  return out.join('\n');
}
