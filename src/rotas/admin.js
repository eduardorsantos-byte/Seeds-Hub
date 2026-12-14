'use strict';
// Área administrativa: usuários, perfis, escopos, método de acesso e auditoria.
// Exige perfil admin, sessão com MFA e CSRF. Mudanças de acesso revogam sessões e ficam auditadas.
const express = require('express');
const { z } = require('zod');
const { PERFIS, tabela, escopo, MODULOS, ACOES } = require('../auth/permissoes');

const perfil = z.enum(Object.keys(PERFIS));
const escopoCc = z.array(z.string().regex(/^(\*|\d{4})$/)).min(1).max(50);
const metodo = z.enum(['local', 'sso']);
const nome = z.string().trim().min(2).max(120);

const esquemaNovo = z.object({ nome, email: z.string().trim().toLowerCase().email().max(254), perfil, escopo: escopoCc, metodo }).strict();
const esquemaAlterar = z.object({ nome, perfil, escopo: escopoCc, metodo, ativo: z.boolean() }).partial().strict();

function criarRotasAdmin(ctx) {
  const { db, cfg, mw, csrf, sessoes, auditar } = ctx;
  const r = express.Router();
  r.use(mw.exigirSessao(), mw.exigir('admin', 'administrar'), mw.exigirMfa, csrf.exigirSessaoCsrf);
  const agora = () => Date.now();

  const publico = u => ({
    id: u.id, nome: u.nome, email: u.email, perfil: u.perfil, escopo: escopo(u), metodo: u.metodo,
    ativo: Boolean(u.ativo), mfa: Boolean(u.mfa_ativo), senhaDefinida: Boolean(u.senha_hash),
    bloqueado: Boolean(u.bloqueado_ate && u.bloqueado_ate > agora()), ultimoLogin: u.ultimo_login,
    sessoesAtivas: db.prepare('SELECT COUNT(*) n FROM sessoes WHERE usuario_id = ? AND expira_em > ?').get(u.id, agora()).n,
  });

  function alvo(req, res) {
    const id = Number(req.params.id);
    const u = Number.isInteger(id) ? db.prepare('SELECT * FROM usuarios WHERE id = ?').get(id) : null;
    if (!u) res.status(404).json({ erro: 'Usuário não encontrado.', codigo: 'nao_encontrado' });
    return u;
  }
  const linkSenha = token => `${cfg.urlBase}/redefinir.html#token=${token}`;
  const adminsAtivos = () => db.prepare("SELECT COUNT(*) n FROM usuarios WHERE perfil = 'admin' AND ativo = 1").get().n;

  r.get('/usuarios', (req, res) => {
    res.json({ usuarios: db.prepare('SELECT * FROM usuarios ORDER BY nome').all().map(publico) });
  });

  r.post('/usuarios', (req, res) => {
    const p = esquemaNovo.safeParse(req.body);
    if (!p.success) return res.status(400).json({ erro: 'Revise os campos do usuário.', codigo: 'entrada_invalida', campos: p.error.issues.map(i => i.path.join('.')) });
    const d = p.data;
    if (db.prepare('SELECT 1 FROM usuarios WHERE email = ?').get(d.email)) return res.status(409).json({ erro: 'Já existe um usuário com este e-mail.', codigo: 'duplicado' });
    const info = db.prepare(`INSERT INTO usuarios (nome, email, perfil, escopo_cc, metodo, criado_em, atualizado_em)
                             VALUES (?, ?, ?, ?, ?, ?, ?)`).run(d.nome, d.email, d.perfil, JSON.stringify(d.escopo), d.metodo, agora(), agora());
    const u = db.prepare('SELECT * FROM usuarios WHERE id = ?').get(info.lastInsertRowid);
    auditar(req, { evento: 'usuario_criado', resultado: 'ok', detalhe: `${u.email} · ${u.perfil} · ${u.metodo} · escopo ${d.escopo.join(',')}` });
    const resposta = { usuario: publico(u) };
    if (u.metodo === 'local') resposta.linkDefinicaoSenha = linkSenha(ctx.criarTokenSenha(u.id, 24 * 60));
    res.status(201).json(resposta);
  });

  r.patch('/usuarios/:id', (req, res) => {
    const u = alvo(req, res); if (!u) return;
    const p = esquemaAlterar.safeParse(req.body);
    if (!p.success || !Object.keys(p.data).length) return res.status(400).json({ erro: 'Nenhuma alteração válida.', codigo: 'entrada_invalida' });
    const d = p.data;
    const proprio = u.id === req.usuario.id;
    if (proprio && (d.ativo === false || (d.perfil && d.perfil !== 'admin'))) {
      return res.status(400).json({ erro: 'Você não pode desativar nem rebaixar a própria conta.', codigo: 'autoalteracao' });
    }
    const perdeAdmin = u.perfil === 'admin' && u.ativo && (d.ativo === false || (d.perfil && d.perfil !== 'admin'));
    if (perdeAdmin && adminsAtivos() <= 1) return res.status(400).json({ erro: 'Mantenha ao menos um administrador ativo.', codigo: 'ultimo_admin' });

    const mudancas = [];
    const novo = {
      nome: d.nome ?? u.nome, perfil: d.perfil ?? u.perfil,
      escopo_cc: d.escopo ? JSON.stringify(d.escopo) : u.escopo_cc,
      metodo: d.metodo ?? u.metodo, ativo: d.ativo === undefined ? u.ativo : d.ativo ? 1 : 0,
    };
    for (const k of Object.keys(novo)) if (String(novo[k]) !== String(u[k])) mudancas.push(`${k}: ${u[k]} → ${novo[k]}`);
    if (!mudancas.length) return res.json({ usuario: publico(u) });
    const senha = novo.metodo === 'sso' ? null : u.senha_hash;
    db.prepare(`UPDATE usuarios SET nome = ?, perfil = ?, escopo_cc = ?, metodo = ?, ativo = ?, senha_hash = ?, atualizado_em = ? WHERE id = ?`)
      .run(novo.nome, novo.perfil, novo.escopo_cc, novo.metodo, novo.ativo, senha, agora(), u.id);
    const afetaAcesso = ['perfil', 'escopo_cc', 'metodo', 'ativo'].some(k => String(novo[k]) !== String(u[k]));
    const revogadas = afetaAcesso ? sessoes.revogarUsuario(u.id) : 0;
    auditar(req, { evento: 'usuario_alterado', resultado: 'ok', detalhe: `${u.email} · ${mudancas.join(' · ')}${revogadas ? ` · ${revogadas} sessão(ões) revogada(s)` : ''}` });
    res.json({ usuario: publico(db.prepare('SELECT * FROM usuarios WHERE id = ?').get(u.id)), sessoesRevogadas: revogadas });
  });

  r.post('/usuarios/:id/link-senha', (req, res) => {
    const u = alvo(req, res); if (!u) return;
    if (!u.ativo || u.metodo !== 'local') return res.status(400).json({ erro: 'Disponível apenas para contas locais ativas.', codigo: 'metodo_invalido' });
    const link = linkSenha(ctx.criarTokenSenha(u.id, 24 * 60));
    auditar(req, { evento: 'link_senha_gerado', resultado: 'ok', detalhe: u.email });
    res.json({ linkDefinicaoSenha: link, validadeHoras: 24 });
  });

  r.post('/usuarios/:id/revogar-sessoes', (req, res) => {
    const u = alvo(req, res); if (!u) return;
    const n = sessoes.revogarUsuario(u.id);
    auditar(req, { evento: 'sessoes_revogadas', resultado: 'ok', detalhe: `${u.email} · ${n}` });
    res.json({ sessoesRevogadas: n });
  });

  r.post('/usuarios/:id/desbloquear', (req, res) => {
    const u = alvo(req, res); if (!u) return;
    db.prepare('UPDATE usuarios SET tentativas_falhas = 0, bloqueado_ate = NULL, atualizado_em = ? WHERE id = ?').run(agora(), u.id);
    auditar(req, { evento: 'conta_desbloqueada', resultado: 'ok', detalhe: u.email });
    res.json({ ok: true });
  });

  r.post('/usuarios/:id/resetar-mfa', (req, res) => {
    const u = alvo(req, res); if (!u) return;
    db.prepare('UPDATE usuarios SET mfa_segredo = NULL, mfa_ativo = 0, mfa_ultimo_passo = NULL, atualizado_em = ? WHERE id = ?').run(agora(), u.id);
    const n = sessoes.revogarUsuario(u.id);
    auditar(req, { evento: 'mfa_resetado', resultado: 'ok', detalhe: `${u.email} · ${n} sessão(ões) revogada(s)` });
    res.json({ ok: true, sessoesRevogadas: n });
  });

  r.get('/auditoria', (req, res) => {
    const limite = Math.min(Math.max(Number(req.query.limite) || 200, 1), 1000);
    const evento = typeof req.query.evento === 'string' && /^[a-z_]{2,40}$/.test(req.query.evento) ? req.query.evento : null;
    const linhas = evento
      ? db.prepare('SELECT * FROM auditoria WHERE evento = ? ORDER BY id DESC LIMIT ?').all(evento, limite)
      : db.prepare('SELECT * FROM auditoria ORDER BY id DESC LIMIT ?').all(limite);
    res.json({ eventos: linhas });
  });

  r.get('/matriz', (req, res) => res.json({ modulos: MODULOS, acoes: ACOES, perfis: tabela() }));

  return r;
}

module.exports = { criarRotasAdmin };
