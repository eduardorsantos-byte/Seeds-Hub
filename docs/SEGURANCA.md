# Controles de segurança · Seeds Hub

Mapa entre cada controle do padrão de aplicações da SLC Sementes, onde ele está implementado e como foi testado. Testes em `test/seguranca.test.js` (`npm test`).

## 1. Autenticação e senha

| Controle | Implementação | Teste |
|---|---|---|
| Hash de senha com salt | scrypt (N=32768, r=8, p=1), salt de 16 bytes por senha · `src/auth/cripto.js` | Senha não aparece em texto no banco |
| Comparação em tempo constante | `crypto.timingSafeEqual` | — |
| Sem enumeração de contas | Mesma mensagem e mesmo custo de tempo para conta inexistente, senha errada, conta SSO, desativada ou bloqueada · `src/rotas/auth.js` | Mensagem idêntica nos 4 casos |
| Bloqueio por tentativas | 5 falhas → bloqueio de 15 min (configurável); conta bloqueada recusa até a senha correta; sessões revogadas | Bloqueio e desbloqueio |
| Política de senha | ≥ 12 caracteres, ≤ 128, lista de senhas comuns, sem nome ou e-mail · `src/auth/politica-senha.js` | Senhas fracas rejeitadas |
| Recuperação por token | Token aleatório de 32 bytes, guardado como SHA-256, uso único, 30 min; enviado no fragmento `#token` (não vai para logs) | Uso único, expiração, resposta igual para e-mail inexistente |
| Redefinição encerra sessões | Todas as sessões da conta são revogadas | Sessão antiga recebe 401 |
| Método por usuário | Conta `sso` não entra com senha local; conta `local` não entra via SSO | Conta SSO recusada no login local |
| Primeiro acesso sem senha trafegada | Admin e usuários locais recebem link de definição de senha (24 h), nunca senha provisória | Link de uso único |

## 2. MFA para administradores

| Controle | Implementação | Teste |
|---|---|---|
| MFA obrigatório | Perfil admin só obtém sessão completa após TOTP · `MFA_ADMIN=true` | Sessão parcial sem acesso |
| Segredo cifrado em repouso | AES-256-GCM com `MFA_CHAVE` | Segredo não aparece em texto no banco |
| Código não reutilizável | Guarda o último passo usado | Mesmo código recusado no segundo login |
| Falhas de MFA contam para bloqueio | Mesmo contador do login | — |
| Área admin exige sessão com MFA | `exigirMfa` em `/api/admin` e `/admin` | Sessão sem MFA recebe 403 |
| SSO de admin | MFA delegado ao Entra ID; checagem opcional do claim `amr` | Depende de homologação com a TI |

## 3. Sessão

| Controle | Implementação | Teste |
|---|---|---|
| Token só no cookie | Cookie guarda token aleatório de 32 bytes; banco guarda SHA-256 | — |
| Atributos do cookie | HttpOnly, SameSite=Lax, Secure e prefixo `__Host-` quando `COOKIE_SEGURO=true` | Atributos verificados |
| Expiração | 30 min de inatividade e 8 h de duração máxima (configuráveis) | Ambas verificadas |
| Renovação | Nova sessão no login e na elevação (MFA); a anterior é apagada | Cookie antigo recebe 401 |
| Invalidação | Logout, desativação, mudança de perfil/escopo/método, redefinição de senha e de MFA | Verificado no logout, perfil e desativação |
| Aviso de expiração | Portal avisa 2 min antes e renova só se houve uso real da tela | Manual |

## 4. Autorização

| Controle | Implementação | Teste |
|---|---|---|
| Acesso negado por padrão | Matriz explícita perfil × módulo × ação · `src/auth/permissoes.js` | — |
| Validação no servidor | Middlewares em cada rota privada; a tela só espelha | Leitura recebe 403 ao editar e administrar |
| Escopo de dados | Centros de custo por usuário filtram `/api/pdca` e validam operações | Escopos 0540 e 0226 isolados |
| Operações registradas antes de aplicar | O portal só muda a tela após o servidor autorizar `/api/eventos` | E2E manual |
| Proteções administrativas | Não desativa/rebaixa a própria conta; mantém ao menos um admin ativo | Último admin protegido |

## 5. Requisições e navegador

| Controle | Implementação | Teste |
|---|---|---|
| CSRF com sessão | Token sincronizador no cabeçalho `X-CSRF-Token` | Sem token, token falso e origem externa recusados |
| CSRF antes do login | Double-submit assinado (HMAC) em login, esqueci e redefinir | Login sem token recusado |
| Checagem de origem | Cabeçalho `Origin` precisa ser a própria aplicação ou estar na lista | Origem externa recusada |
| CSP | `script-src 'self'`, sem scripts inline nem `eval`; `frame-ancestors 'none'`; `object-src 'none'`. Estilos inline permitidos para atributos de layout | Cabeçalhos verificados; E2E sem violações |
| Demais cabeçalhos | HSTS (com HTTPS), nosniff, Referrer-Policy no-referrer, Permissions-Policy, COOP/CORP, sem `X-Powered-By` | Verificados |
| HTTPS | Redirecionamento 308 e HSTS quando `FORCAR_HTTPS=true` | Verificado |
| CORS | Nenhuma origem externa por padrão; lista em `ORIGENS_PERMITIDAS` | Origem fora da lista sem cabeçalho |
| Limites | 30 req/15 min por IP em autenticação; 600 req/15 min geral | 429 após o limite |
| Validação de entradas | Esquemas `zod` estritos (campos extras recusados); JSON até 20 KB | 400 e 413 sem detalhes |
| Consultas parametrizadas | Todas as consultas SQL usam parâmetros | Revisão de código |
| Saída codificada | Conteúdo dinâmico escapado antes de ir para a tela (`esc`) | Revisão de código |
| Redirecionamento seguro | Após login, só caminhos internos | `//site-externo` vira `/` |
| Erros | Mensagens genéricas com código de referência; detalhes só no log do servidor | 404 e 413 sem pilha |

## 6. Auditoria e operação

| Controle | Implementação |
|---|---|
| Eventos registrados | login, login_sso, mfa, logout, conta_bloqueada, acesso_negado, csrf_rejeitado, limite_excedido, senha_redefinida, usuario_criado, usuario_alterado, sessoes_revogadas, mfa_resetado, operacao, consulta |
| Conteúdo | quando, usuário, evento, resultado, detalhe, IP e ID da requisição. Nunca senha, token, código MFA ou segredo |
| Consulta | Aba Auditoria na administração; também em JSON no console do servidor para coleta pela TI |
| Ambientes | `AMBIENTE` separa desenvolvimento, homologação e produção; contas de teste bloqueadas em produção |
| Segredos | Só em variáveis de ambiente; `.env` fora do Git; validação na inicialização |
| Banco | Migrações versionadas (`PRAGMA user_version`) |
| Dependências | `npm audit` sem vulnerabilidades em 14/12/2026 |

## Riscos conhecidos e decisões

- **Bloqueio de conta pode ser usado para incomodar** um usuário (alguém erra a senha de propósito). O bloqueio é temporário e o admin pode desbloquear. Com SSO, o controle passa ao Entra ID.
- **Primeiro cadastro do MFA** confia em quem tem a senha naquele momento. Mitigado porque a senha inicial é definida por link de uso único entregue pelo admin.
- **Estilos inline** seguem permitidos na CSP por causa da interface; scripts inline não.
- **SQLite** atende o piloto. Para produção com mais usuários, avaliar com a TI o banco corporativo.
- **Estado de demonstração**: versões, tarefas e decisões ficam na memória do navegador. A trilha de auditoria fica no servidor. Persistir o estado de negócio é a próxima etapa, junto com a fonte oficial de dados.
