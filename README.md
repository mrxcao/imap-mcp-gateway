# imap-mcp-gateway

Conector de e-mail **somente leitura** para o Claude: lê uma caixa IMAP (ex.: HostGator) pelo
[email-mcp](https://www.npmjs.com/package/@codefuturist/email-mcp) e expõe isso como conector
personalizado do Claude, protegido por OAuth.

```
Claude ──HTTPS──▶ Nginx/Caddy ──▶ gateway (127.0.0.1:3870) ──▶ email-mcp (127.0.0.1:3871) ──IMAPS──▶ caixa
                                   OAuth 2.1 + JWT                 só leitura
```

- **gateway** (`src/`): servidor OAuth (registro dinâmico, PKCE, login com senha + TOTP), emite
  JWT de acesso curto (`mail.read`, 15 min) e refresh token rotativo (30 dias). Em `/mcp` valida o
  JWT a cada chamada e repassa ao email-mcp com um token interno.
- **email-mcp** (`email-mcp/`): roda o email-mcp em modo somente leitura, só com as ferramentas
  de leitura, ouvindo apenas em loopback e exigindo o token interno.

## Requisitos

- Node **24.7 ou mais novo** (testado no 26 LTS). Usa `node:sqlite`, `crypto.argon2` e
  `--env-file`, sem dependência nativa para compilar.
- PM2.
- Nginx ou Caddy com HTTPS, e um subdomínio (ex.: `mcp.seudominio.com`) apontando para a VPS.
- Dados IMAP da caixa (cPanel da HostGator → Contas de e-mail → Conectar dispositivos →
  "Configurações seguras SSL/TLS": servidor de entrada, porta 993).

Se os outros apps do PM2 usam outra versão do Node, deixe o Node 26 instalado ao lado (nvm,
por exemplo) e suba este projeto com `MAIL_NODE_BIN=/caminho/do/node26 pm2 start ecosystem.config.cjs`.

## Instalação na VPS

```bash
git clone <seu-repo> /opt/imap-mcp-gateway
cd /opt/imap-mcp-gateway
npm ci --omit=dev
npm run setup
```

O `npm run setup` pergunta a URL pública, o endereço e o servidor IMAP, a senha da caixa e a
senha de login do gateway (mínimo 12 caracteres). Ele gera o segredo TOTP (mostra a linha
`otpauth://` e a chave para o app autenticador e pede um código para confirmar), o segredo do
JWT e o token interno, e cria `.env.gateway` e `.env.email-mcp` com permissão 600. Esses dois
arquivos ficam fora do Git (`.gitignore`). Para gerar o QR no terminal:
`qrencode -t ansiutf8 '<linha otpauth>'`.

Se o usuário IMAP for diferente do endereço, descomente `MCP_EMAIL_USERNAME` no
`.env.email-mcp`. Não deixe a linha vazia descomentada: o email-mcp tentaria um usuário em branco.

### Portas

O gateway usa `127.0.0.1:3870` e o email-mcp `127.0.0.1:3871`. Confira se estão livres:

```bash
ss -ltnp | grep -E ':387[01]\b' || echo livres
```

Se alguma estiver ocupada, troque `PORT` no `.env.gateway`, ou `EMAIL_MCP_HTTP_PORT` no
`.env.email-mcp` junto com `EMAIL_MCP_URL` no `.env.gateway`. Nenhuma das duas precisa
ser aberta no firewall: só 80 e 443 ficam expostas, pelo proxy.

### PM2

```bash
pm2 start ecosystem.config.cjs
pm2 save                      # lembra os apps no próximo boot
pm2 startup                   # se ainda não configurou o PM2 para subir com a VPS
pm2 ls                        # mail-mcp e mail-gateway "online"
pm2 logs mail-gateway
```

Os segredos são lidos pelo próprio Node (`--env-file`), então não aparecem no `pm2 env` nem no
dump do PM2. Os logs ficam em `./logs/`; se ainda não usa, instale o `pm2-logrotate`.

### Proxy reverso (escolha um)

**Nginx**: copie `deploy/nginx.conf` para `/etc/nginx/sites-available/mcp-email`, troque
`mcp.seudominio.com`, gere o certificado e ative:

```bash
sudo certbot certonly --nginx -d mcp.seudominio.com
sudo ln -s /etc/nginx/sites-available/mcp-email /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

**Caddy**: cole o bloco de `deploy/Caddyfile` no seu Caddyfile (troque o domínio) e rode
`sudo systemctl reload caddy`. O Caddy emite o certificado sozinho.

Nos dois, `/authorize` (a página de login, que abre no seu navegador) fica aberta a qualquer IP,
e o resto (`/mcp`, `/token`, `/register`, metadados) só aceita a faixa de IPs de saída da
Anthropic, `160.79.104.0/21`. Confira a faixa atual na documentação de conectores do Claude
antes de subir. Se um dia quiser usar pelo Claude Code no seu computador, libere o seu IP e
ponha `ALLOW_LOOPBACK_REDIRECTS=true` no `.env.gateway`.

### Conferir

```bash
npm run check
```

Confere os dois processos, os metadados OAuth e o caminho público (DNS, HTTPS, proxy). Se o
proxy filtra por IP, os itens "público" de metadados e `/mcp` aparecem como aviso 403, o que é
esperado: só o `/authorize` responde para a própria VPS.

## Adicionar no Claude

1. No Claude: Configurações → Conectores → **Adicionar conector personalizado**.
2. URL: `https://mcp.seudominio.com/mcp` (a `PUBLIC_URL` + `/mcp`). Deixe Client ID e
   Secret em branco: o Claude se registra sozinho.
3. Clique em **Conectar**. Abre a página de login do gateway, que mostra para onde vai voltar
   (`claude.ai`). Entre com a senha de login e o código do app autenticador.

O acesso vale 15 minutos e o Claude renova sozinho com o refresh token, por até 30 dias sem uso.

## Revogar acesso

```bash
npm run revoke
```

Apaga todos os clientes e tokens. Vale na hora (o gateway confere o cliente a cada chamada).
Para conectar de novo, é só clicar em Conectar no Claude. Se suspeitar da senha ou do TOTP,
rode `npm run setup -- --force` (gera tudo de novo) e `pm2 restart mail-gateway mail-mcp`.

## Segurança

- **Somente leitura em três camadas.** (1) Só as ferramentas de leitura do email-mcp ficam
  ligadas (lista em `email-mcp/app.js`; ferramenta nova numa versão futura fica de fora).
  (2) `MCP_EMAIL_READ_ONLY=true` é forçado. (3) O cliente IMAP é travado: toda pasta abre com
  `EXAMINE` e os comandos que escrevem (mover, apagar, copiar, flags, criar pasta) falham antes
  de chegar ao servidor (`email-mcp/imap-guard.js`). A terceira camada existe porque o
  `get_email` do email-mcp 0.6.0 marca o e-mail como lido quando recebe `markRead=true`,
  mesmo em modo somente leitura; isso apareceu no teste ponta a ponta.
- **Login**: senha com hash argon2id, TOTP de 6 dígitos com proteção contra reuso do mesmo
  código, limite de 5 falhas por IP a cada 15 min e 20 falhas no total por hora.
- **Sem sessão nem cookie.** O login vale para uma única autorização; não há sessão para roubar.
  A página de login tem CSP restritiva, não pode ser aberta em iframe e só envia o formulário
  para o próprio gateway.
- **OAuth**: PKCE S256 obrigatório; só o redirect do Claude (`https://claude.ai/api/mcp/auth_callback`)
  é aceito; código de autorização de uso único com validade de 60 s; refresh token rotativo, e
  reuso de um token antigo derruba toda a sessão. Códigos e refresh tokens ficam no SQLite só
  como hash SHA-256 (`data/`, permissão 700/600). Até 50 clientes registrados.
- **JWT**: HS256, `typ at+jwt`, emissor, audiência (a URL do `/mcp`) e validade conferidos.
- **Rede**: os dois processos ouvem só em `127.0.0.1`; o email-mcp exige o token interno, e o
  JWT do Claude não vale lá dentro. A senha da caixa só existe no `.env.email-mcp`.
- **Logs** sem conteúdo de e-mail, tokens, senha ou query string. O cache local do email-mcp
  fica desligado (`MCP_EMAIL_CACHE_ENABLED=false`), então nenhuma cópia das mensagens vai para
  o disco da VPS.

## Por que um servidor próprio para o email-mcp

O comando `email-mcp http` da versão 0.6.0 reaproveita um único transporte stateless para todas
as requisições, e o SDK do MCP recusa isso: da segunda requisição em diante ele responde
HTTP 500. `email-mcp/app.js` cria um servidor MCP novo por requisição e mantém as conexões IMAP.
Ele importa partes internas do pacote, por isso a versão está fixa (`0.6.0`) e a do `imapflow`
também. Antes de atualizar qualquer uma das duas, rode o teste ponta a ponta.

## Testes

```bash
npm test          # unidade e integração (45 testes)
npm run test:e2e  # ponta a ponta (7 testes), precisa de Java e do GreenMail
```

O ponta a ponta sobe um servidor IMAP de teste (GreenMail), manda dois e-mails, sobe o email-mcp
real e o gateway, e usa o cliente MCP oficial fazendo o OAuth inteiro a partir do 401, como o
Claude faz. Ele confere a lista de ferramentas, lista, busca e lê os e-mails, confirma direto no
IMAP que nada foi apagado e que o e-mail continua não lido, testa o refresh, e confere que os
logs não têm conteúdo de e-mail nem segredos.

```bash
curl -LO https://repo1.maven.org/maven2/com/icegreen/greenmail-standalone/2.1.18/greenmail-standalone-2.1.18.jar
GREENMAIL_JAR=$PWD/greenmail-standalone-2.1.18.jar npm run test:e2e
```

## Variáveis

Todas estão comentadas em `.env.gateway.example` e `.env.email-mcp.example`. O gateway recusa
subir com configuração inválida e diz o que está errado (URL sem HTTPS, segredo curto, upstream
fora de loopback etc.).
