# Seeds Hub

**Home for Unified Business Information** · Administração de Produção de Sementes

Um acesso único aos apps da área, conectando planejamento, orçamento, despesas, investimentos e ações. Este repositório traz o portal do piloto de **Custos e Despesas** com autenticação, controle de acesso e trilha de auditoria.

> **Situação:** protótipo funcional para o programa Ideias&Resultados. Os dados de negócio são **fictícios**. Hospedagem, envio de e-mail e uso de dados reais dependem de alinhamento com a TI (veja [Pendências](#pendências-que-dependem-da-ti)).

## O que tem no portal

| Módulo | O que faz |
|---|---|
| Início | Visão do fechamento, rede de informação entre os apps (bolhas interativas), ciclo do piloto, ações e rastreabilidade |
| Planejamento de Sementes | Volume por cultivar, fazenda e indústria; área; produtividade; versões de cenário; alternância **sacas (200 mil sementes) ↔ BG (25 sacas)** |
| Planejamento Orçamentário | Orçamento por linha de custo, impacto da revisão, distribuição mensal, memorial de cálculo e CAPEX |
| PDCA | Orçado × realizado por centro de custo, desvio, hipótese do agente e registro de decisão |
| Tasks | Ações com responsável e prazo, status devolvido ao portal |
| Mapa da área e Governança | Seis macroprocessos, conexões entre frentes, fontes de registro e pendências com a TI |
| Administração | Usuários, perfis, escopos, links de senha e auditoria |

## Segurança em resumo

- **Só e-mails @slcagricola.com.br** podem ter conta, entrar ou pedir nova senha. Contas são criadas pelo administrador.
- **Senha forte**: ao menos 12 caracteres com maiúscula, minúscula, número e símbolo; sem senhas comuns, nome ou e-mail. Guardada com scrypt e salt.
- **3 tentativas**: depois disso, a conta fica bloqueada por 15 minutos. Mensagens não revelam se a conta existe.
- **Esqueci minha senha**: link de uso único por e-mail, válido por 30 minutos.
- **Sessão no servidor** com cookie HttpOnly/SameSite/Secure, expiração por inatividade e duração máxima, renovação no login e encerramento ao mudar acesso.
- **Autorização no servidor** por perfil, módulo, ação e escopo de centro de custo; acesso negado por padrão.
- **CSRF**, **CSP** sem scripts inline, HSTS, CORS restrito, limite de requisições, validação de entradas e erros sem detalhes internos.
- **Auditoria** de autenticação, mudanças de acesso, falhas de autorização e operações.

Detalhes e evidências: [docs/SEGURANCA.md](docs/SEGURANCA.md) · [docs/MATRIZ-DE-ACESSOS.md](docs/MATRIZ-DE-ACESSOS.md) · [docs/HOMOLOGACAO.md](docs/HOMOLOGACAO.md)

## Como executar

Requisitos: Node.js 20 ou superior.

```bash
npm install
cp .env.example .env
# Preencha SESSAO_SEGREDO com um valor longo e aleatório:
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"

# Primeiro administrador (gera link de uso único para definir a senha)
npm run criar-admin -- --email nome.sobrenome@slcagricola.com.br --nome "Seu Nome"

# Opcional, só em desenvolvimento/homologação: contas de teste com dados fictícios
npm run seed-homologacao

npm start            # http://localhost:3000
npm test             # testes de segurança e homologação
```

O administrador cria as demais contas na tela **Administração**; cada pessoa recebe um link para definir a própria senha.

## Estrutura

```
src/
  app.js              montagem: cabeçalhos, HTTPS, CORS, limites, rotas, erros
  config.js           configuração por ambiente (variáveis de ambiente)
  db.js               SQLite com migrações versionadas
  auditoria.js        trilha de auditoria
  email.js            envio de e-mails (console em dev; SMTP a definir com a TI)
  auth/               cripto, sessão, CSRF, política de senha, e-mail corporativo, permissões, middlewares
  rotas/              auth (login, logout, senha), api (negócio), admin (usuários e auditoria)
  dados/demo.js       dados fictícios do PDCA (substituir pela fonte oficial)
public/               páginas sem login: entrar, esqueci a senha, definir senha, erro
app/                  portal e administração (só com sessão válida)
scripts/              criar administrador, contas de teste
test/                 testes automatizados de segurança
prototipo/            versão estática original, para demonstração offline
docs/                 segurança, matriz de acessos, homologação
```

## Pendências que dependem da TI

1. Hospedagem corporativa com HTTPS, domínio e certificado; separação de desenvolvimento, homologação e produção.
2. Cofre de segredos para `SESSAO_SEGREDO`.
3. SMTP corporativo para enviar o link de "Esqueci minha senha" (em desenvolvimento, o link aparece no terminal).
4. Backups automáticos, retenção, RPO/RTO e teste de restauração.
5. Envio dos logs de auditoria para a ferramenta corporativa de monitoramento.
6. Fonte oficial dos dados (arquivo controlado, integração com o SAC ou visão no Data Lake).

Evolução possível, se a TI pedir: acesso com conta Microsoft (SSO) e verificação em duas etapas. Foram retirados nesta versão para simplificar.
