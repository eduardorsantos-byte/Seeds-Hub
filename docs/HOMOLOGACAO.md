# Homologação · Seeds Hub v0.2.0

## Testes automatizados

`npm test` executa 24 cenários em banco em memória, com dados fictícios. Resultado em 14/12/2026: **24 aprovados, 0 falhas**.

| Grupo | Cenários |
|---|---|
| Autenticação local | Rotas privadas exigem sessão · CSRF no login · mensagem única contra enumeração · cookie seguro · renovação de sessão · redirecionamento interno · entradas inválidas e corpo grande |
| Bloqueio | 5 falhas bloqueiam até a senha correta; desbloqueio |
| Sessão | Logout com CSRF invalida no servidor · expiração por inatividade e por duração máxima |
| CSRF e origem | Sem token, token falso e origem externa recusados |
| Autorização e escopo | Leitura não altera nem administra · escopos de CC isolados nos dados e nas operações |
| MFA e usuários | Cadastro obrigatório para admin · segredo cifrado · código não reutilizável · link de uso único · desativação e mudança de perfil encerram sessões · último admin protegido · admin sem MFA bloqueado |
| Senha | Resposta igual para e-mail inexistente · token expira · redefinição encerra sessões · nada sensível em texto no banco |
| Cabeçalhos e limites | CSP e demais cabeçalhos · HTTPS/HSTS · CORS · limite por IP · 404 sem detalhes |
| Política de senha | Curtas, comuns e com nome/e-mail recusadas |

## Roteiro manual (executado em desenvolvimento)

| # | Cenário | Esperado | Resultado |
|---|---|---|---|
| 1 | Abrir `/` sem sessão | Vai para o login | OK |
| 2 | Senha errada | Mensagem genérica | OK |
| 3 | Login perfil Leitura, escopo 0540 | Menu sem Governança; PDCA só com CC 0540; botões de edição desabilitados | OK |
| 4 | Leitura chama `/api/admin/usuarios` | 403 | OK |
| 5 | Admin define senha pelo link | Volta ao login com aviso | OK |
| 6 | Admin entra | Cadastro de MFA com QR code | OK |
| 7 | Admin confirma código | Entra no portal; acessa Administração | OK |
| 8 | Analista registra decisão no PDCA | Tarefa criada; evento na auditoria | OK |
| 9 | Admin desativa o analista | Sessão do analista encerrada (401) | OK |
| 10 | Console do navegador | Nenhuma violação de CSP | OK |

## Pendências de homologação

- SSO Entra ID: depende do registro do aplicativo pela TI ([SSO-ENTRA-ID.md](SSO-ENTRA-ID.md)).
- Envio de e-mail: em desenvolvimento o link aparece no console; SMTP a configurar.
- Teste em janela anônima no endereço HTTPS do ambiente de homologação.
- Restauração de backup em ambiente controlado.
- Teste com dados reais mascarados após definição da fonte oficial.

## Versão e reversão

- Versão documentada: 0.2.0 (branch `feature/portal-seguro`).
- Reversão: reimplantar a versão anterior; o banco usa migrações versionadas e esta versão só cria tabelas.
- Publicação em produção somente após aprovação explícita do responsável pelo projeto.
