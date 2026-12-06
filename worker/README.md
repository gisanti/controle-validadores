# Backend seguro — Controle de Validadores

Este Worker fornece autenticação e acesso ao JSON armazenado em um repositório GitHub **privado**. O token GitHub e a senha nunca devem estar no HTML/JavaScript público.

## Pré-requisitos
- Conta Cloudflare com Workers habilitado.
- Repositório privado `gisanti/controle-validadores-dados` contendo `data/validadores.json` com `{"records":[]}`.
- Fine-grained GitHub token limitado ao repositório privado, com `Contents: Read and write`.

## Publicar
1. Crie um Worker chamado `controle-validadores-api` no painel Cloudflare e cole o conteúdo de `worker.js`.
2. Em Settings → Variables and Secrets, cadastre como **Secrets**: `APP_USERNAME` = `analista01`; `PASSWORD_HASH` = hash PBKDF2 no formato `saltHex:hashHex`; `SESSION_SECRET` = segredo aleatório longo; `GITHUB_TOKEN` = token GitHub de acesso somente ao repositório privado.
3. Cadastre como variables: `ALLOWED_ORIGIN` = `https://gisanti.github.io`; `DATA_REPO_OWNER` = `gisanti`; `DATA_REPO_NAME` = `controle-validadores-dados`.
4. Publique o Worker e anote a URL `https://...workers.dev`.
5. Configure a URL do Worker no front-end como `API_BASE`. O front-end deve usar `credentials: "include"` em todas as chamadas e nunca chamar a API GitHub diretamente.

## Gerar PASSWORD_HASH localmente
Use Node.js 20 ou superior. Execute o script `make-password-hash.mjs` em seu computador; ele solicitará a senha sem enviá-la ao ChatGPT ou ao GitHub. Copie apenas o hash resultante para o Secret `PASSWORD_HASH`.

## Segurança
- Use uma senha forte e exclusiva.
- Nunca coloque secrets em arquivos do repositório.
- Ative proteção contra tentativas repetidas no painel Cloudflare (Rate Limiting).
- O cookie de sessão é HttpOnly, Secure e SameSite=None; a sessão expira em 8 horas.
- A configuração CORS aceita somente a origem definida em `ALLOWED_ORIGIN`.
- A página GitHub Pages continua pública; o conteúdo operacional deve existir somente no repositório privado.
