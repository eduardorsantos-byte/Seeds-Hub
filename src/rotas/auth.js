'use strict';
// Rotas de autenticação: login local, MFA (TOTP), logout, recuperação de senha e SSO Microsoft Entra ID.
const express = require('express');
const { z } = require('zod');
const QRCode = require('qrcode');
const { verificarSenha, hashSenha, HASH_FICTICIO, tokenAleatorio, sha256, cifrar, decifrar } = require('../auth/cripto');
const { validarSenha } = require('../auth/politica-senha');
const totp = require('../auth/totp');
const { resumo, escopo, PERFIS } = require('../auth/permissoes');

const MSG_LOGIN = 'E-mail ou senha inválidos. Após várias tentativas, o acesso fica bloqueado por alguns minutos.';
const MSG_ESQUECI = 'Se o e-mail estiver cadastrado com login local, você receberá um link para redefinir a senha.';

const email = z.string().trim().toLowerCase().email().max(254);
const esquemaLogin = z.object({ email, senha: z.string().min(1).max(128) }).strict();
const esquemaCodigo = z.object({ codigo: z.string().trim().regex(/^\d{6}$/) }).strict();
const esquemaEsqueci = z.object({ email }).strict();
const esquemaRedefinir = z.object({ token: z.string().min(20).max(200), senha: z.string().min(1).max(256) }).strict();

// Aceita só caminhos internos, para não virar redirecionamento aberto.
const destinoSeguro = d => (typeof d === 'string' && /^\/(?!\/)[\w\-/.?=&#]*$/.test(d) ? d : '/');

function criarRotasAuth(ctx) {
  const { db, cfg, sessoes, csrf, mw, auditar, enviarEmail, limites } = ctx;
  const r = express.Router();
  const agora = () => Date.now();

  const usuarioPorEmail = db.prepare('SELECT * FROM usuarios WHERE email = ?');
  const usuarioPorId = db.prepare('SELECT * FROM usuarios WHERE id = ?');

  function registrarFalha(u, req, detalhe) {
    const t = u.tentativas_falhas + 1;
    if (t >= cfg.loginMaxTentativas) {
      db.prepare('UPDATE usuarios SET tentativas_falhas = 0, bloqueado_ate = ?, atualizado_em = ? WHERE id = ?')
        .run(agora() + cfg.loginBloqueioMin * 60000, agora(), u.id);
      sessoes.revogarUsuario(u.id);
      auditar(req, { evento: 'conta_bloqueada', resultado: 'bloqueado', usuario: u, detalhe: `${t} falhas · ${detalhe}` });
    } else {
      db.prepare('UPDATE usuarios SET tentativas_falhas = ?, atualizado_em = ? WHERE id = ?').run(t, agora(), u.id);
    }
  }

  r.get('/config', (req, res) => res.json({ sso: cfg.ssoHabilitado, ambiente: cfg.ambiente }));

  r.get('/csrf', (req, res) => res.json({ csrf: csrf.emitirPre(req, res) }));

  // ---------- Login local ----------
  r.post('/login', limites.login, csrf.exigirPre, (req, res) => {
    const p = esquemaLogin.safeParse(req.body);
    if (!p.success) return res.status(400).json({ erro: 'Informe um e-mail válido e a senha.', codigo: 'entrada_invalida' });
    const { email: em, senha } = p.data;
    const u = usuarioPorEmail.get(em);
    const falha = () => res.status(401).json({ erro: MSG_LOGIN, codigo: 'credenciais_invalidas' });

    if (!u) {
      verificarSenha(senha, HASH_FICTICIO); // mesmo custo de tempo de uma conta real
      auditar(req, { evento: 'login', resultado: 'falha', email: em, detalhe: 'usuário inexistente' });
      return falha();
    }
    if (u.bloqueado_ate && u.bloqueado_ate > agora()) {
      verificarSenha(senha, HASH_FICTICIO);
      auditar(req, { evento: 'login', resultado: 'falha', usuario: u, detalhe: 'conta bloqueada temporariamente' });
      return falha();
    }
    if (!u.ativo || u.metodo !== 'local' || !u.senha_hash) {
      verificarSenha(senha, u.senha_hash || HASH_FICTICIO);
      const motivo = !u.ativo ? 'conta desativada' : u.metodo !== 'local' ? 'conta configurada para SSO' : 'senha ainda não definida';
      auditar(req, { evento: 'login', resultado: 'falha', usuario: u, detalhe: motivo });
      return falha();
    }
    if (!verificarSenha(senha, u.senha_hash)) {
      registrarFalha(u, req, 'senha incorreta');
      auditar(req, { evento: 'login', resultado: 'falha', usuario: u, detalhe: 'senha incorreta' });
      return falha();
    }

    db.prepare('UPDATE usuarios SET tentativas_falhas = 0, bloqueado_ate = NULL, atualizado_em = ? WHERE id = ?').run(agora(), u.id);
    if (cfg.mfaAdmin && u.perfil === 'admin') {
      const estagio = u.mfa_ativo ? 'mfa_pendente' : 'mfa_cadastro';
      sessoes.criar(req, res, u, { estagio });
      auditar(req, { evento: 'login', resultado: 'parcial', usuario: u, detalhe: 'senha válida · aguardando MFA' });
      return res.json({ proximo: '/mfa.html' });
    }
    sessoes.criar(req, res, u);
    db.prepare('UPDATE usuarios SET ultimo_login = ? WHERE id = ?').run(agora(), u.id);
    auditar(req, { evento: 'login', resultado: 'ok', usuario: u, detalhe: 'login local' });
    res.json({ proximo: destinoSeguro(req.query.proximo) });
  });

  // ---------- MFA (TOTP) ----------
  const sessaoParcial = [mw.exigirSessao(['mfa_pendente', 'mfa_cadastro']), csrf.exigirSessaoCsrf];

  r.get('/mfa/estado', mw.exigirSessao(['mfa_pendente', 'mfa_cadastro']), (req, res) =>
    res.json({ estagio: req.sessao.estagio, csrf: req.sessao.csrf, email: req.usuario.email }));

  r.post('/mfa/cadastro/iniciar', limites.auth, ...sessaoParcial, async (req, res) => {
    if (req.sessao.estagio !== 'mfa_cadastro') return res.status(409).json({ erro: 'O MFA já está cadastrado.', codigo: 'mfa_ja_cadastrado' });
    const segredo = totp.gerarSegredo();
    db.prepare('UPDATE usuarios SET mfa_segredo = ?, mfa_ativo = 0, atualizado_em = ? WHERE id = ?')
      .run(cifrar(segredo, cfg.mfaChave), agora(), req.usuario.id);
    const url = totp.urlOtpauth(segredo, req.usuario.email);
    res.json({ segredo, qr: await QRCode.toDataURL(url, { margin: 1, width: 220 }) });
  });

  function concluirMfa(req, res, u, passo, evento) {
    db.prepare('UPDATE usuarios SET mfa_ativo = 1, mfa_ultimo_passo = ?, tentativas_falhas = 0, ultimo_login = ?, atualizado_em = ? WHERE id = ?')
      .run(passo, agora(), agora(), u.id);
    sessoes.criar(req, res, u, { estagio: 'completa', mfaOk: true }); // rotação na elevação de privilégio
    auditar(req, { evento, resultado: 'ok', usuario: u });
    res.json({ proximo: '/' });
  }

  r.post('/mfa/cadastro/confirmar', limites.auth, ...sessaoParcial, (req, res) => {
    const p = esquemaCodigo.safeParse(req.body);
    const u = usuarioPorId.get(req.usuario.id);
    if (req.sessao.estagio !== 'mfa_cadastro' || !u.mfa_segredo) return res.status(409).json({ erro: 'Inicie o cadastro do MFA.', codigo: 'mfa_nao_iniciado' });
    const passo = p.success ? totp.verificar(decifrar(u.mfa_segredo, cfg.mfaChave), p.data.codigo) : null;
    if (passo === null) {
      auditar(req, { evento: 'mfa_cadastro', resultado: 'falha', usuario: u });
      return res.status(401).json({ erro: 'Código inválido. Confira o horário do celular e tente de novo.', codigo: 'mfa_invalido' });
    }
    concluirMfa(req, res, u, passo, 'mfa_cadastrado');
  });

  r.post('/mfa/verificar', limites.auth, ...sessaoParcial, (req, res) => {
    const p = esquemaCodigo.safeParse(req.body);
    const u = usuarioPorId.get(req.usuario.id);
    if (req.sessao.estagio !== 'mfa_pendente') return res.status(409).json({ erro: 'Verificação não esperada.', codigo: 'estagio_invalido' });
    const passo = p.success && u.mfa_segredo
      ? totp.verificar(decifrar(u.mfa_segredo, cfg.mfaChave), p.data.codigo, { ultimoPasso: u.mfa_ultimo_passo })
      : null;
    if (passo === null) {
      registrarFalha(u, req, 'código MFA incorreto');
      auditar(req, { evento: 'mfa', resultado: 'falha', usuario: u });
      const bloqueado = usuarioPorId.get(u.id).bloqueado_ate > agora();
      if (bloqueado) sessoes.destruir(req, res);
      return res.status(401).json({ erro: bloqueado ? MSG_LOGIN : 'Código inválido ou já utilizado.', codigo: bloqueado ? 'conta_bloqueada' : 'mfa_invalido' });
    }
    concluirMfa(req, res, u, passo, 'mfa');
  });

  // ---------- Sessão atual ----------
  r.post('/logout', mw.exigirSessao(['completa', 'mfa_pendente', 'mfa_cadastro']), csrf.exigirSessaoCsrf, (req, res) => {
    auditar(req, { evento: 'logout', resultado: 'ok' });
    sessoes.destruir(req, res);
    res.json({ proximo: '/login.html?saiu=1' });
  });

  // ---------- Recuperação de senha ----------
  r.post('/esqueci', limites.auth, csrf.exigirPre, async (req, res) => {
    const p = esquemaEsqueci.safeParse(req.body);
    if (!p.success) return res.status(400).json({ erro: 'Informe um e-mail válido.', codigo: 'entrada_invalida' });
    const u = usuarioPorEmail.get(p.data.email);
    if (u && u.ativo && u.metodo === 'local') {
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

  r.post('/redefinir', limites.auth, csrf.exigirPre, (req, res) => {
    const p = esquemaRedefinir.safeParse(req.body);
    const invalido = () => res.status(400).json({ erro: 'Link inválido ou expirado. Solicite um novo.', codigo: 'token_invalido' });
    if (!p.success) return invalido();
    const t = db.prepare('SELECT * FROM tokens_senha WHERE token_hash = ? AND usado_em IS NULL AND expira_em > ?').get(sha256(p.data.token), agora());
    if (!t) { auditar(req, { evento: 'senha_redefinida', resultado: 'falha', detalhe: 'token inválido ou expirado' }); return invalido(); }
    const u = usuarioPorId.get(t.usuario_id);
    if (!u || !u.ativo || u.metodo !== 'local') return invalido();
    const erros = validarSenha(p.data.senha, u);
    if (erros.length) return res.status(400).json({ erro: erros.join(' '), codigo: 'senha_fraca', erros });
    db.transaction(() => {
      db.prepare('UPDATE usuarios SET senha_hash = ?, tentativas_falhas = 0, bloqueado_ate = NULL, atualizado_em = ? WHERE id = ?')
        .run(hashSenha(p.data.senha), agora(), u.id);
      db.prepare('UPDATE tokens_senha SET usado_em = ? WHERE id = ?').run(agora(), t.id);
    })();
    sessoes.revogarUsuario(u.id);
    auditar(req, { evento: 'senha_redefinida', resultado: 'ok', usuario: u });
    res.json({ proximo: '/login.html?redefinida=1' });
  });

  // ---------- SSO Microsoft Entra ID ----------
  let clienteOidc = null;
  async function obterCliente() {
    if (clienteOidc) return clienteOidc;
    const { Issuer } = require('openid-client');
    const emissor = await Issuer.discover(`https://login.microsoftonline.com/${cfg.entra.tenantId}/v2.0`);
    clienteOidc = new emissor.Client({
      client_id: cfg.entra.clientId, client_secret: cfg.entra.clientSecret,
      redirect_uris: [cfg.entra.redirectUri], response_types: ['code'],
    });
    return clienteOidc;
  }

  r.get('/sso/entrar', limites.auth, async (req, res, next) => {
    if (!cfg.ssoHabilitado) return res.redirect(303, '/login.html?erro=sso_indisponivel');
    try {
      const { generators } = require('openid-client');
      const cliente = await obterCliente();
      const state = generators.state(), nonce = generators.nonce(), verificador = generators.codeVerifier();
      db.prepare('DELETE FROM sso_transacoes WHERE expira_em < ?').run(agora());
      db.prepare('INSERT INTO sso_transacoes (state, nonce, verificador, expira_em) VALUES (?, ?, ?, ?)').run(state, nonce, verificador, agora() + 10 * 60000);
      res.redirect(303, cliente.authorizationUrl({
        scope: 'openid profile email', state, nonce,
        code_challenge: generators.codeChallenge(verificador), code_challenge_method: 'S256',
      }));
    } catch (e) { next(e); }
  });

  r.get('/sso/retorno', limites.auth, async (req, res) => {
    const erroSso = detalhe => { auditar(req, { evento: 'login_sso', resultado: 'falha', detalhe }); return res.redirect(303, '/login.html?erro=sso'); };
    if (!cfg.ssoHabilitado) return erroSso('SSO desabilitado');
    try {
      const cliente = await obterCliente();
      const params = cliente.callbackParams(req);
      const tx = db.prepare('SELECT * FROM sso_transacoes WHERE state = ?').get(String(params.state || ''));
      if (tx) db.prepare('DELETE FROM sso_transacoes WHERE state = ?').run(tx.state);
      if (!tx || tx.expira_em < agora()) return erroSso('state inválido ou expirado');
      const tokens = await cliente.callback(cfg.entra.redirectUri, params, { state: tx.state, nonce: tx.nonce, code_verifier: tx.verificador });
      const c = tokens.claims();
      if (c.tid !== cfg.entra.tenantId) return erroSso('tenant diferente do configurado');
      const em = String(c.email || c.preferred_username || '').toLowerCase();
      let u = c.oid ? db.prepare('SELECT * FROM usuarios WHERE entra_oid = ?').get(c.oid) : null;
      if (!u && em) {
        u = usuarioPorEmail.get(em);
        if (u && u.entra_oid && u.entra_oid !== c.oid) return erroSso('oid não corresponde ao cadastro');
        if (u && !u.entra_oid) db.prepare('UPDATE usuarios SET entra_oid = ? WHERE id = ?').run(c.oid, u.id);
      }
      if (!u || !u.ativo || u.metodo !== 'sso') return erroSso(`identidade sem habilitação no Hub (${em || 'sem e-mail'})`);
      if (cfg.mfaAdmin && u.perfil === 'admin' && cfg.entra.exigirMfaAdmin && !(c.amr || []).includes('mfa')) {
        return erroSso('administrador sem MFA no provedor');
      }
      sessoes.criar(req, res, u, { estagio: 'completa', mfaOk: true });
      db.prepare('UPDATE usuarios SET ultimo_login = ? WHERE id = ?').run(agora(), u.id);
      auditar(req, { evento: 'login_sso', resultado: 'ok', usuario: u });
      res.redirect(303, '/');
    } catch (e) {
      return erroSso(`erro no retorno do provedor: ${e.message}`);
    }
  });

  // ---------- Quem sou eu ----------
  r.get('/eu', mw.exigirSessao(), (req, res) => {
    const u = req.usuario;
    res.json({
      nome: u.nome, email: u.email, perfil: u.perfil, perfilNome: PERFIS[u.perfil].nome,
      metodo: u.metodo, escopo: escopo(u), permissoes: resumo(u), csrf: req.sessao.csrf,
      expiraEm: sessoes.expiraEm(req.sessao), inatividadeMin: cfg.sessaoInatividadeMin, ambiente: cfg.ambiente,
    });
  });

  return r;
}

module.exports = { criarRotasAuth, destinoSeguro };
