# Matriz de acessos · Seeds Hub

Fonte de verdade: `src/auth/permissoes.js`. Acesso negado por padrão: o que não está na tabela não é permitido. A matriz também aparece na aba **Matriz de permissões** da administração.

## Perfis

| Perfil | Uso |
|---|---|
| Administrador | Cria contas, define perfis e escopos, gera links de senha, consulta a auditoria. Acesso total |
| Gestor (coordenação) | Consulta tudo, decide e incorpora versões |
| Analista | Opera os módulos de negócio |
| Leitura | Somente consulta |

Todas as contas usam e-mail @slcagricola.com.br e são criadas pelo administrador.

## Permissões por módulo

| Módulo | Administrador | Gestor | Analista | Leitura |
|---|---|---|---|---|
| Início | consultar | consultar | consultar | consultar |
| Planejamento de Sementes | consultar, editar, exportar | consultar, editar, exportar | consultar, editar | consultar |
| Planejamento Orçamentário | consultar, editar, exportar | consultar, editar, exportar | consultar, editar, exportar | consultar |
| PDCA de Despesas | consultar, editar, importar, exportar | consultar, editar, exportar | consultar, editar, importar, exportar | consultar |
| Tasks | consultar, editar, exportar | consultar, editar, exportar | consultar, editar | consultar |
| Mapa da área | consultar | consultar | consultar | consultar |
| Governança | consultar | consultar | consultar | — |
| Administração de usuários | consultar, administrar | — | — | — |

**Editar** cobre: disponibilizar versão (Planejamento de Sementes), incorporar versão (Planejamento Orçamentário), registrar decisão (PDCA) e mudar status de tarefa (Tasks).

## Escopo de dados

Cada usuário tem uma lista de centros de custo (`*` = todos). O servidor:

- devolve em `/api/pdca` só as linhas do escopo;
- recusa operações com centro de custo fora do escopo (403 e evento `acesso_negado`).

Próximos escopos a avaliar com a área: unidade (UBS), safra e cenário.

## Regras administrativas

- Mudar perfil, escopo ou status encerra as sessões da pessoa.
- Ninguém desativa nem rebaixa a própria conta.
- Sempre resta ao menos um administrador ativo.
- Toda mudança fica na auditoria com o valor anterior e o novo.

## A validar com a liderança

- Quem recebe cada perfil na equipe (proposta inicial: Eduardo admin; coordenação como gestor; analistas e assistentes como analista; demais áreas como leitura).
- Se o perfil Analista deve incorporar versões ao orçamento ou só o Gestor.
