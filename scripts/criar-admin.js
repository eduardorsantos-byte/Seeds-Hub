'use strict';
// Cria o primeiro administrador sem senha no terminal: gera um link de uso único (24 h)
// para a pessoa definir a própria senha. Só e-mails do domínio corporativo são aceitos.
// Uso: npm run criar-admin -- --email nome.sobrenome@slcagricola.com.br --nome "Nome Sobrenome"
const { config, validar } = require('../src/config');
const { abrir } = require('../src/db');
const { tokenAleatorio, sha256 } = require('../src/auth/cripto');
const { permitido, mensagem } = require('../src/auth/email-corporativo');

const arg = n => { const i = process.argv.indexOf(`--${n}`); return i > 0 ? process.argv[i + 1] : undefined; };
const email = String(arg('email') || '').trim().toLowerCase();
const nome = String(arg('nome') || '').trim();
const erros = validar(config);
if (erros.length) { console.error(erros.join('\n')); process.exit(1); }
if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || nome.length < 2) {
  console.error('Uso: npm run criar-admin -- --email nome.sobrenome@slcagricola.com.br --nome "Nome Sobrenome"'); process.exit(1);
}
if (!permitido(email, config)) { console.error(mensagem(config)); process.exit(1); }
const db = abrir(config.dbArquivo);
if (db.prepare('SELECT 1 FROM usuarios WHERE email = ?').get(email)) { console.error('Já existe um usuário com este e-mail.'); process.exit(1); }
const agora = Date.now();
const id = db.prepare(`INSERT INTO usuarios (nome, email, perfil, escopo_cc, criado_em, atualizado_em)
  VALUES (?, ?, 'admin', '["*"]', ?, ?)`).run(nome, email, agora, agora).lastInsertRowid;
const token = tokenAleatorio(32);
db.prepare('INSERT INTO tokens_senha (usuario_id, token_hash, expira_em, criado_em) VALUES (?, ?, ?, ?)').run(id, sha256(token), agora + 24 * 3600000, agora);
db.prepare(`INSERT INTO auditoria (quando, email, evento, resultado, detalhe) VALUES (?, ?, 'usuario_criado', 'ok', 'administrador inicial via terminal')`).run(agora, email);
console.log(`\nAdministrador criado: ${nome} <${email}>`);
console.log(`Link para definir a senha (uso único, válido por 24 h):\n${config.urlBase}/redefinir.html#token=${token}\n`);
console.log('Entregue o link por canal seguro (ex.: Teams corporativo).');
