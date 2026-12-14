# Homologação · Seeds Hub v0.3.0

## Testes automatizados

`npm test` executa 24 cenários em banco em memória, com dados fictícios. Resultado em 14/12/2026: **24 aprovados, 0 falhas**.

| Grupo | Cenários |
|---|---|
| Autenticação | Rotas privadas exigem sessão · CSRF no login · mensagem única contra enumeração · só e-mail @slcagricola.com.br · cookie seguro · renovação de sessão · redirecionamento interno · entradas inválidas e corpo grande |
| Bloqueio | 2 falhas não bloqueiam; a 3ª bloqueia até a senha correta; desbloqueio |
| Sessão | Logout com CSRF invalida no servidor · expiração por inatividade e por duração máxima |
| CSRF e origem | Sem token, token falso e origem externa recusados |
| Autorização e escopo | Leitura não altera nem administra · escopos de CC isolados |
| Gestão de usuários | Admin só cria e-mail corporativo · link de uso único · cada requisito de senha forte exigido · desativação e mudança de perfil encerram sessões · último admin protegido |
| Senha | Esqueci a senha: domínio exigido, resposta igual para e-mail inexistente, token expira, redefinição encerra sessões · nada sensível em texto no banco |
| Cabeçalhos e limites | CSP e demais cabeçalhos · HTTPS/HSTS · CORS · limite por IP · 404 sem detalhes |
| Política de senha | Curtas, sem maiúscula, minúscula, número ou símbolo, comuns e com nome/e-mail recusadas |

## Roteiro manual (executado em desenvolvimento)

| # | Cenário | Esperado | Resultado |
|---|---|---|---|
| 1 | Abrir `/` sem sessão | Vai para o login | OK |
| 2 | E-mail @gmail.com | Mensagem pedindo e-mail corporativo | OK |
| 3 | Senha errada | Mensagem genérica citando 3 tentativas | OK |
| 4 | Definir senha pelo link | Requisitos marcados enquanto digita; volta ao login | OK |
| 5 | Login perfil Leitura, escopo 0540 | Menu sem Governança; PDCA só com CC 0540; edição desabilitada | OK |
| 6 | Admin cria usuário e desativa outro | Link gerado; sessão do desativado encerrada | OK |
| 7 | Console do navegador | Nenhuma violação de CSP | OK |

## Pendências de homologação

- Envio de e-mail real: em desenvolvimento o link aparece no terminal; SMTP a configurar com a TI.
- Teste em janela anônima no endereço HTTPS do ambiente de homologação.
- Restauração de backup em ambiente controlado.
- Teste com dados reais mascarados após definição da fonte oficial.

## Versão e reversão

- Versão documentada: 0.3.0 (branch `feature/portal-seguro`).
- Reversão: reimplantar a versão anterior; o banco usa migrações versionadas.
- Publicação em produção somente após aprovação explícita do responsável pelo projeto.
