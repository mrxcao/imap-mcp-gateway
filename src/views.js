/** Página de login (HTML mínimo, sem JavaScript, CSS inline com nonce). */

export function escapeHtml(value = '') {
  return String(value).replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);
}

const HIDDEN_FIELDS = ['client_id', 'redirect_uri', 'response_type', 'state', 'code_challenge',
  'code_challenge_method', 'scope', 'resource'];

export function loginPage({ params, clientName, redirectHost, resourceName, error, nonce }) {
  const hidden = HIDDEN_FIELDS
    .filter((k) => params[k] !== undefined)
    .map((k) => `<input type="hidden" name="${k}" value="${escapeHtml(params[k])}">`)
    .join('\n    ');
  return `<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex">
  <title>Autorizar acesso</title>
  <style nonce="${nonce}">
    body { font: 16px/1.5 system-ui, sans-serif; max-width: 26rem; margin: 3rem auto; padding: 0 1rem; color: #1f2328; }
    h1 { font-size: 1.3rem; }
    label { display: block; margin-top: 1rem; font-weight: 600; }
    input[type=password], input[inputmode] { width: 100%; padding: .6rem; font-size: 1rem; box-sizing: border-box; }
    button { margin-top: 1.5rem; width: 100%; padding: .7rem; font-size: 1rem; cursor: pointer; }
    .erro { color: #b42318; font-weight: 600; }
    .info { color: #57606a; font-size: .9rem; }
  </style>
</head>
<body>
  <h1>Autorizar ${escapeHtml(clientName)}</h1>
  <p>${escapeHtml(clientName)} quer acesso de <strong>somente leitura</strong> a: ${escapeHtml(resourceName)}.</p>
  <p class="info">Depois do login você volta para <strong>${escapeHtml(redirectHost)}</strong>.</p>
  ${error ? `<p class="erro" role="alert">${escapeHtml(error)}</p>` : ''}
  <form method="post" action="authorize" autocomplete="off">
    ${hidden}
    <label for="password">Senha</label>
    <input id="password" type="password" name="password" autocomplete="current-password" required maxlength="1024" autofocus>
    <label for="totp">Código do app autenticador</label>
    <input id="totp" name="totp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required>
    <button type="submit">Autorizar</button>
  </form>
</body>
</html>`;
}

export function errorPage(message) {
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>Erro</title></head>
<body><h1>Não foi possível autorizar</h1><p>${escapeHtml(message)}</p></body></html>`;
}
