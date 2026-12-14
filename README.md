# Seeds Hub

**Home for Unified Business Information** · Administração de Produção de Sementes

Um acesso único aos apps da área, conectando planejamento, orçamento, despesas, investimentos e ações. Este repositório traz o portal do piloto de **Custos e Despesas** com autenticação, controle de acesso e trilha de auditoria.

> **Situação:** protótipo funcional para o programa Ideias&Resultados. Os dados de negócio são **fictícios**. Hospedagem, SSO corporativo, envio de e-mail e uso de dados reais dependem de alinhamento com a TI (veja [Pendências](#pendências-que-dependem-da-ti)).

## O que tem no portal

| Módulo | O que faz |
|---|---|
| Início | Visão do fechamento, rede de informação entre os apps (bolhas interativas), ciclo do piloto, ações e rastreabilidade |
| Planejamento de Sementes | Volume por cultivar, fazenda e indústria; área; produtividade; versões de cenário; alternância **sacas (200 mil sementes) ↔ BG (25 sacas)** |
| Planejamento Orçamentário | Orçamento por linha de custo, impacto da revisão, distribuição mensal, memorial de cálculo e CAPEX |
| PDCA | Orçado × realizado por centro de custo, desvio, hipótese do agente e registro de decisão |
| Tasks | Ações com responsável e prazo, status devolvido ao portal |
| Mapa da área e Governança | Seis macroprocessos, conexões entre frentes, fontes de registro e pendências com a TI |
| Administração | Usuários, perfis, escopos, método de acesso, MFA e auditoria |

## Segurança em resumo

- **Login local** com senha protegida por scrypt com salt, bloqueio após tentativas, mensagens que não revelam se a conta existe e recuperação por link de uso único.
- **SSO Microsoft Entra ID** pronto para receber os parâmetros da TI (OIDC com PKCE, state e nonce).
- **MFA obrigatório para administradores** (TOTP, compatível com Microsoft Authenticator).
- **Sessão no servidor** com cookie HttpOnly/SameSite/Secure, expiração por inatividade e duração máxima, renovação no login e encerramento ao mudar acesso.
- **Autorização no servidor** por perfil, módulo, ação e escopo de centro de custo; acesso negado por padrão.
- **CSRF**, **CSP** sem scripts inline, HSTS, CORS restrito, limite de requisições, validação de entradas e erros sem detalhes internos.
- **Auditoria** de autenticação, mudanças de acesso, falhas de autorização e operações.

Detalhes e evidências: [docs/SEGURANCA.md](docs/SEGURANCA.md) · [docs/MATRIZ-DE-ACESSOS.md](docs/MATRIZ-DE-ACESSOS.md) · [docs/SSO-ENTRA-ID.md](docs/SSO-ENTRA-ID.md) · [docs/HOMOLOGACAO.md](docs/HOMOLOGACAO.md)

## Como executar

Requisitos: Node.js 20 ou superior.

```bash
npm install
cp .env.example .env
# Preencha SESSAO_SEGREDO e MFA_CHAVE com valores longos e aleatórios:
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"

# Primeiro administrador (gera link de uso único para definir a senha)
npm run criar-admin -- --email seu.email@empresa.com.br --nome "Seu Nome"

# Opcional, só em desenvolvimento/homologação: contas de teste com dados fictícios
npm run seed-homologacao

npm start            # http://localhost:3000
npm test             # testes de segurança e homologação
```

No primeiro login do administrador, o portal pede o cadastro do MFA no aplicativo autenticador.

## Estrutura

```
src/
  app.js              montagem: cabeçalhos, HTTPS, CORS, limites, rotas, erros
  config.js           configuração por ambiente (variáveis de ambiente)
  db.js               SQLite com migrações versionadas
  auditoria.js        trilha de auditoria
  email.js            envio de e-mails (console em dev; SMTP a definir com a TI)
  auth/               cripto, sessão, CSRF, TOTP, política de senha, permissões, middlewares
  rotas/              auth (login, MFA, SSO, senha), api (negócio), admin (usuários e auditoria)
  dados/demo.js       dados fictícios do PDCA (substituir pela fonte oficial)
public/               páginas sem login: entrar, MFA, esqueci a senha, definir senha, erro
app/                  portal e administração (só com sessão válida)
scripts/              criar administrador, contas de teste
test/                 testes automatizados de segurança
prototipo/            versão estática original, para demonstração offline
docs/                 segurança, matriz de acessos, SSO, homologação
```

## Pendências que dependem da TI

1. Hospedagem corporativa com HTTPS, domínio e certificado; separação de desenvolvimento, homologação e produção.
2. Registro do aplicativo no Microsoft Entra ID e parâmetros por ambiente ([docs/SSO-ENTRA-ID.md](docs/SSO-ENTRA-ID.md)).
3. Cofre de segredos para `SESSAO_SEGREDO`, `MFA_CHAVE` e `ENTRA_CLIENT_SECRET`.
4. SMTP corporativo para o link de redefinição de senha.
5. Backups automáticos, retenção, RPO/RTO e teste de restauração.
6. Envio dos logs de auditoria para a ferramenta corporativa de monitoramento.
7. Fonte oficial dos dados (arquivo controlado, integração com o SAC ou visão no Data Lake).
