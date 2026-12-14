# Controles de segurança · Seeds Hub

Mapa entre cada controle, onde está implementado e como foi testado. Testes em `test/seguranca.test.js` (`npm test`).

## 1. Acesso e senha

| Controle | Implementação | Teste |
|---|---|---|
| Só e-mail corporativo | Domínios em `DOMINIOS_PERMITIDOS` (padrão `slcagricola.com.br`), conferidos no login, no "esqueci a senha", no cadastro pelo admin e no script de criação · `src/auth/email-corporativo.js` | Gmail, domínio parecido e subdomínio falso recusados |
| Contas criadas pelo administrador | Não há autocadastro. O admin cria a conta e o sistema gera link para a pessoa definir a senha | Criação e link de uso único |
| Senha forte | ≥ 12 caracteres, maiúscula, minúscula, número e símbolo; ≤ 128; sem senhas comuns, repetição de um caractere, nome ou e-mail · `src/auth/politica-senha.js`. A tela mostra os requisitos enquanto a pessoa digita | Cada requisito ausente é recusado |
| Hash de senha com salt | scrypt (N=32768, r=8, p=1), salt de 16 bytes · `src/auth/cripto.js` | Senha não aparece em texto no banco |
| 3 tentativas | 3 senhas erradas seguidas → bloqueio de 15 min (configurável); conta bloqueada recusa até a senha correta; sessões revogadas; admin pode desbloquear | 2 falhas não bloqueiam; a 3ª bloqueia |
| Sem enumeração de contas | Mesma mensagem e mesmo custo de tempo para conta inexistente, senha errada, senha não definida, conta desativada ou bloqueada | Mensagem idêntica nos 4 casos |
| Esqueci minha senha | Link por e-mail com token aleatório de 32 bytes, guardado como SHA-256, uso único, 30 min; vai no fragmento `#token` (não chega a logs). Resposta igual para e-mail cadastrado ou não | Uso único, expiração, resposta igual |
| Redefinir encerra sessões | Todas as sessões da conta são revogadas | Sessão antiga recebe 401 |

## 2. Sessão

| Controle | Implementação | Teste |
|---|---|---|
| Token só no cookie | Cookie guarda token aleatório de 32 bytes; banco guarda SHA-256 | — |
| Atributos do cookie | HttpOnly, SameSite=Lax, Secure e prefixo `__Host-` quando `COOKIE_SEGURO=true` | Atributos verificados |
| Expiração | 30 min de inatividade e 8 h de duração máxima (configuráveis) | Ambas verificadas |
| Renovação | Nova sessão a cada login; a anterior é apagada | Cookie antigo recebe 401 |
| Invalidação | Logout, desativação, mudança de perfil ou escopo, redefinição de senha | Verificado |
| Aviso de expiração | Portal avisa 2 min antes e renova só se houve uso real da tela | Manual |

## 3. Autorização

| Controle | Implementação | Teste |
|---|---|---|
| Acesso negado por padrão | Matriz explícita perfil × módulo × ação · `src/auth/permissoes.js` | — |
| Validação no servidor | Middlewares em cada rota privada; a tela só espelha | Leitura recebe 403 ao editar e administrar |
| Escopo de dados | Centros de custo por usuário filtram `/api/pdca` e validam operações | Escopos 0540 e 0226 isolados |
| Proteções administrativas | Não desativa/rebaixa a própria conta; mantém ao menos um admin ativo | Último admin protegido |

## 4. Requisições e navegador

| Controle | Implementação | Teste |
|---|---|---|
| CSRF com sessão | Token sincronizador no cabeçalho `X-CSRF-Token` | Sem token, token falso e origem externa recusados |
| CSRF antes do login | Double-submit assinado (HMAC) em login, esqueci e redefinir | Login sem token recusado |
| Checagem de origem | `Origin` precisa ser a própria aplicação ou estar na lista | Origem externa recusada |
| CSP | `script-src 'self'`, sem scripts inline nem `eval`; `frame-ancestors 'none'`; `object-src 'none'`. Estilos inline permitidos para atributos de layout | Cabeçalhos verificados; E2E sem violações |
| Demais cabeçalhos | HSTS (com HTTPS), nosniff, Referrer-Policy no-referrer, Permissions-Policy, COOP/CORP, sem `X-Powered-By` | Verificados |
| HTTPS | Redirecionamento 308 e HSTS quando `FORCAR_HTTPS=true` | Verificado |
| CORS | Nenhuma origem externa por padrão | Origem fora da lista sem cabeçalho |
| Limites por IP | 30 req/15 min em autenticação; 600 req/15 min geral | 429 após o limite |
| Validação de entradas | Esquemas `zod` estritos; JSON até 20 KB | 400 e 413 sem detalhes |
| Consultas parametrizadas | Todas as consultas SQL usam parâmetros | Revisão de código |
| Saída codificada | Conteúdo dinâmico escapado antes de ir para a tela | Revisão de código |
| Redirecionamento seguro | Após login, só caminhos internos | `//site-externo` vira `/` |
| Erros | Mensagens genéricas com código de referência; detalhes só no log do servidor | 404 e 413 sem pilha |

## 5. Auditoria e operação

| Controle | Implementação |
|---|---|
| Eventos | login, logout, conta_bloqueada, conta_desbloqueada, acesso_negado, csrf_rejeitado, limite_excedido, senha_redefinicao_solicitada, senha_redefinida, usuario_criado, usuario_alterado, link_senha_gerado, sessoes_revogadas, operacao, consulta |
| Conteúdo | quando, usuário, evento, resultado, detalhe, IP e ID da requisição. Nunca senha ou token |
| Consulta | Aba Auditoria na administração e JSON no console do servidor |
| Ambientes | `AMBIENTE` separa desenvolvimento, homologação e produção; contas de teste bloqueadas em produção |
| Segredos | Só em variáveis de ambiente; `.env` fora do Git; validação na inicialização |
| Banco | Migrações versionadas (`PRAGMA user_version`) |
| Dependências | `npm audit` sem vulnerabilidades em 14/12/2026 |

## Decisões e riscos conhecidos

- **Simplificação (14/12/2026):** retirados verificação em duas etapas (MFA) e SSO Microsoft. A proteção do acesso fica na senha forte, no bloqueio após 3 tentativas e no domínio corporativo. Podem voltar se a TI exigir.
- **Bloqueio pode ser provocado por terceiros** errando a senha de alguém de propósito. É temporário (15 min) e o admin pode desbloquear.
- **Estilos inline** seguem permitidos na CSP; scripts inline não.
- **SQLite** atende o piloto. Para produção com mais usuários, avaliar com a TI o banco corporativo.
- **Estado de demonstração**: versões, tarefas e decisões ficam na memória do navegador; a auditoria fica no servidor.
