'use strict';
// Rotas de autenticação: login com senha, logout e recuperação de senha por e-mail corporativo.
const express = require('express');
const { z } = require('zod');
const { verificarSenha, hashSenha, HASH_FICTICIO, tokenAleatorio, sha256 } = require('../auth/cripto');
const { validarSenha, REQUISITOS } = require('../auth/politica-senha');
const { permitido, mensagem, esquemaEmail } = require('../auth/email-corporativo');
const { resumo, escopo, PERFIS } = require('../auth/permissoes');

const MSG_ESQUECI = 'Se o e-mail estiver cadastrado, você receberá um link para redefinir a senha.';

const esquemaLogin = z.object({ email: esquemaEmail, senha: z.string().min(1).max(128) }).strict();
const esquemaEsqueci = z.object({ email: esquemaEmail }).strict();
const esquemaRedefinir = z.object({ token: z.string().min(20).max(200), senha: z.string().min(1).max(256) }).strict();

// Aceita só caminhos internos, para não virar redirecionamento aberto.
const destinoSeguro = d => (typeof d === 'string' && /^\/(?!\/)[\w\-/.?=&#]*$/.test(d) ? d : '/');

function criarRotasAuth(ctx) {
  const { db, cfg, sessoes, csrf, mw, auditar, enviarEmail, limites } = ctx;
  const r = express.Router();
  const agora = () => Date.now();
  const MSG_LOGIN = `E-mail ou senha inválidos. Após ${cfg.loginMaxTentativas} tentativas, o acesso fica bloqueado por ${cfg.loginBloqueioMin} minutos.`;

  const usuarioPorEmail = db.prepare('SELECT * FROM usuarios WHERE email = ?');
  const usuarioPorId = db.prepare('SELECT * FROM usuarios WHERE id = ?');

  function registrarFalha(u, req) {
    const t = u.tentativas_falhas + 1;
    if (t >= cfg.loginMaxTentativas) {
      db.prepare('UPDATE usuarios SET tentativas_falhas = 0, bloqueado_ate = ?, atualizado_em = ? WHERE id = ?')
        .run(agora() + cfg.loginBloqueioMin * 60000, agora(), u.id);
      sessoes.revogarUsuario(u.id);
      auditar(req, { evento: 'conta_bloqueada', resultado: 'bloqueado', usuario: u, detalhe: `${t} senhas incorretas seguidas` });
    } else {
      db.prepare('UPDATE usuarios SET tentativas_falhas = ?, atualizado_em = ? WHERE id = ?').run(t, agora(), u.id);
    }
  }

  r.get('/config', (req, res) => res.json({
    ambiente: cfg.ambiente, dominios: cfg.dominiosPermitidos,
    tentativas: cfg.loginMaxTentativas, bloqueioMin: cfg.loginBloqueioMin,
    requisitosSenha: REQUISITOS.map(q => ({ id: q.id, texto: q.texto })),
  }));

  r.get('/csrf', (req, res) => res.json({ csrf: csrf.emitirPre(req, res) }));

  // ---------- Login ----------
  r.post('/login', limites.login, csrf.exigirPre, (req, res) => {
    const p = esquemaLogin.safeParse(req.body);
    if (!p.success) return res.status(400).json({ erro: 'Informe um e-mail válido e a senha.', codigo: 'entrada_invalida' });
    const { email, senha } = p.data;
    if (!permitido(email, cfg)) {
      auditar(req, { evento: 'login', resultado: 'falha', email, detalhe: 'domínio não autorizado' });
      return res.status(400).json({ erro: mensagem(cfg), codigo: 'dominio_nao_permitido' });
    }
    const u = usuarioPorEmail.get(email);
    const falha = () => res.status(401).json({ erro: MSG_LOGIN, codigo: 'credenciais_invalidas' });

    if (!u) {
      verificarSenha(senha, HASH_FICTICIO); // mesmo custo de tempo de uma conta real
      auditar(req, { evento: 'login', resultado: 'falha', email, detalhe: 'usuário inexistente' });
      return falha();
    }
    if (u.bloqueado_ate && u.bloqueado_ate > agora()) {
      verificarSenha(senha, HASH_FICTICIO);
      auditar(req, { evento: 'login', resultado: 'falha', usuario: u, detalhe: 'conta bloqueada temporariamente' });
      return falha();
    }
    if (!u.ativo || !u.senha_hash) {
      verificarSenha(senha, u.senha_hash || HASH_FICTICIO);
      auditar(req, { evento: 'login', resultado: 'falha', usuario: u, detalhe: !u.ativo ? 'conta desativada' : 'senha ainda não definida' });
      return falha();
    }
    if (!verificarSenha(senha, u.senha_hash)) {
      registrarFalha(u, req);
      auditar(req, { evento: 'login', resultado: 'falha', usuario: u, detalhe: 'senha incorreta' });
      return falha();
    }

    db.prepare('UPDATE usuarios SET tentativas_falhas = 0, bloqueado_ate = NULL, ultimo_login = ?, atualizado_em = ? WHERE id = ?').run(agora(), agora(), u.id);
    sessoes.criar(req, res, u); // nova sessão a cada login (descarta a anterior)
    auditar(req, { evento: 'login', resultado: 'ok', usuario: u });
    res.json({ proximo: destinoSeguro(req.query.proximo) });
  });

  // ---------- Logout ----------
  r.post('/logout', mw.exigirSessao(), csrf.exigirSessaoCsrf, (req, res) => {
    auditar(req, { evento: 'logout', resultado: 'ok' });
    sessoes.destruir(req, res);
    res.json({ proximo: '/login.html?saiu=1' });
  });

  // ---------- Esqueci a senha ----------
  r.post('/esqueci', limites.auth, csrf.exigirPre, async (req, res) => {
    const p = esquemaEsqueci.safeParse(req.body);
    if (!p.success) return res.status(400).json({ erro: 'Informe um e-mail válido.', codigo: 'entrada_invalida' });
    if (!permitido(p.data.email, cfg)) return res.status(400).json({ erro: mensagem(cfg), codigo: 'dominio_nao_permitido' });
    const u = usuarioPorEmail.get(p.data.email);
    if (u && u.ativo) {
      const token = criarTokenSenha(u.id, cfg.tokenSenhaMin);
      await enviarEmail({
        para: u.email, assunto: 'Seeds Hub · redefinição de senha',
        texto: `Olá, ${u.nome}.\nPara redefinir sua senha, acesse em até ${cfg.tokenSenhaMin} minutos:\n${cfg.urlBase}/redefinir.html#token=${token}\nSe não foi você, ignore este e-mail.`,
      }).catch(e => console.error('[e-mail]', e.message));
      auditar(req, { evento: 'senha_redefinicao_solicitada', resultado: 'ok', usuario: u });
    } else {
      auditar(req, { evento: 'senha_redefinicao_solicitada', resultado: 'ignorado', email: p.data.email });
    }
    res.json({ mensagem: MSG_ESQUECI });
  });

  function criarTokenSenha(usuarioId, minutos) {
    const token = tokenAleatorio(32);
    db.transaction(() => {
      db.prepare('DELETE FROM tokens_senha WHERE usuario_id = ? AND usado_em IS NULL').run(usuarioId);
      db.prepare('INSERT INTO tokens_senha (usuario_id, token_hash, expira_em, criado_em) VALUES (?, ?, ?, ?)')
        .run(usuarioId, sha256(token), agora() + minutos * 60000, agora());
    })();
    return token;
  }
  ctx.criarTokenSenha = criarTokenSenha;

  // ---------- Definir / redefinir senha ----------
  r.post('/redefinir', limites.auth, csrf.exigirPre, (req, res) => {
    const p = esquemaRedefinir.safeParse(req.body);
    const invalido = () => res.status(400).json({ erro: 'Link inválido ou expirado. Solicite um novo em "Esqueci minha senha".', codigo: 'token_invalido' });
    if (!p.success) return invalido();
    const t = db.prepare('SELECT * FROM tokens_senha WHERE token_hash = ? AND usado_em IS NULL AND expira_em > ?').get(sha256(p.data.token), agora());
    if (!t) { auditar(req, { evento: 'senha_redefinida', resultado: 'falha', detalhe: 'link inválido ou expirado' }); return invalido(); }
    const u = usuarioPorId.get(t.usuario_id);
    if (!u || !u.ativo) return invalido();
    const erros = validarSenha(p.data.senha, u);
    if (erros.length) return res.status(400).json({ erro: 'A senha não atende aos requisitos.', codigo: 'senha_fraca', erros });
    db.transaction(() => {
      db.prepare('UPDATE usuarios SET senha_hash = ?, tentativas_falhas = 0, bloqueado_ate = NULL, atualizado_em = ? WHERE id = ?')
        .run(hashSenha(p.data.senha), agora(), u.id);
      db.prepare('UPDATE tokens_senha SET usado_em = ? WHERE id = ?').run(agora(), t.id);
    })();
    sessoes.revogarUsuario(u.id);
    auditar(req, { evento: 'senha_redefinida', resultado: 'ok', usuario: u });
    res.json({ proximo: '/login.html?redefinida=1' });
  });

  // ---------- Quem sou eu ----------
  r.get('/eu', mw.exigirSessao(), (req, res) => {
    const u = req.usuario;
    res.json({
      nome: u.nome, email: u.email, perfil: u.perfil, perfilNome: PERFIS[u.perfil].nome,
      escopo: escopo(u), permissoes: resumo(u), csrf: req.sessao.csrf,
      expiraEm: sessoes.expiraEm(req.sessao), inatividadeMin: cfg.sessaoInatividadeMin, ambiente: cfg.ambiente,
    });
  });

  return r;
}

module.exports = { criarRotasAuth, destinoSeguro };
