'use strict';
// Cria contas de teste com dados fictícios, uma única vez por ambiente de desenvolvimento ou homologação.
// As senhas são geradas aleatoriamente e exibidas só nesta execução. Bloqueado em produção.
const { config, validar } = require('../src/config');
const { abrir } = require('../src/db');
const { hashSenha, tokenAleatorio } = require('../src/auth/cripto');

if (config.ehProducao) { console.error('Contas de teste não podem ser criadas em produção.'); process.exit(1); }
const erros = validar(config);
if (erros.length) { console.error(erros.join('\n')); process.exit(1); }
const db = abrir(config.dbArquivo);
const contas = [
  { nome: 'Gestor Teste', email: 'gestor.teste@exemplo.com', perfil: 'gestor', escopo: ['*'] },
  { nome: 'Analista Teste', email: 'analista.teste@exemplo.com', perfil: 'analista', escopo: ['0226', '0540'] },
  { nome: 'Leitura Teste', email: 'leitura.teste@exemplo.com', perfil: 'leitura', escopo: ['0540'] },
];
const agora = Date.now();
console.log(`\nContas de teste · ambiente ${config.ambiente}`);
for (const c of contas) {
  if (db.prepare('SELECT 1 FROM usuarios WHERE email = ?').get(c.email)) { console.log(`- ${c.email}: já existe (mantida)`); continue; }
  const senha = `Teste-${tokenAleatorio(9)}`;
  db.prepare(`INSERT INTO usuarios (nome, email, perfil, escopo_cc, metodo, senha_hash, criado_em, atualizado_em)
    VALUES (?, ?, ?, ?, 'local', ?, ?, ?)`).run(c.nome, c.email, c.perfil, JSON.stringify(c.escopo), hashSenha(senha), agora, agora);
  console.log(`- ${c.email} · ${c.perfil} · escopo ${c.escopo.join(',')} · senha: ${senha}`);
}
console.log('\nGuarde as senhas agora: elas não serão exibidas de novo.');
