'use strict';
// Sessões no servidor. O cookie guarda só um token aleatório; o banco guarda o SHA-256 dele.
// Expira por inatividade e por duração máxima. É renovada no login e na elevação (MFA)
// e invalidada no logout, na desativação da conta ou na mudança de privilégios.
const { tokenAleatorio, sha256 } = require('./cripto');

function lerCookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach(par => {
    const i = par.indexOf('=');
    if (i > 0) {
      const k = par.slice(0, i).trim();
      try { out[k] = decodeURIComponent(par.slice(i + 1).trim()); } catch { /* ignora cookie malformado */ }
    }
  });
  return out;
}

function criarSessoes({ db, cfg }) {
  const NOME = cfg.cookieSeguro ? '__Host-sh_sessao' : 'sh_sessao';
  const INATIVO_MS = cfg.sessaoInatividadeMin * 60 * 1000;
  const MAX_MS = cfg.sessaoMaxHoras * 60 * 60 * 1000;

  function atributos(maxAgeMs) {
    const a = ['Path=/', 'HttpOnly', 'SameSite=Lax'];
    if (cfg.cookieSeguro) a.push('Secure');
    a.push(maxAgeMs === 0 ? 'Max-Age=0' : `Max-Age=${Math.floor(maxAgeMs / 1000)}`);
    return a.join('; ');
  }
  function definirCookie(res, valor, maxAgeMs) {
    const atual = res.getHeader('Set-Cookie');
    const lista = Array.isArray(atual) ? atual : atual ? [atual] : [];
    res.setHeader('Set-Cookie', [...lista.filter(c => !c.startsWith(NOME + '=')), `${NOME}=${encodeURIComponent(valor)}; ${atributos(maxAgeMs)}`]);
  }

  function criar(req, res, usuario, { estagio = 'completa', mfaOk = false } = {}) {
    // Rotação: qualquer sessão anterior deste navegador é descartada antes de emitir a nova.
    const anterior = lerCookies(req)[NOME];
    if (anterior) db.prepare('DELETE FROM sessoes WHERE id = ?').run(sha256(anterior));
    const token = tokenAleatorio(32);
    const agora = Date.now();
    const s = {
      id: sha256(token), usuario_id: usuario.id, csrf: tokenAleatorio(24), estagio,
      mfa_ok: mfaOk ? 1 : 0, criado_em: agora, ultimo_acesso: agora, expira_em: agora + MAX_MS,
      ip: req.ip, agente: String(req.headers['user-agent'] || '').slice(0, 200),
    };
    db.prepare(`INSERT INTO sessoes (id, usuario_id, csrf, estagio, mfa_ok, criado_em, ultimo_acesso, expira_em, ip, agente)
                VALUES (@id, @usuario_id, @csrf, @estagio, @mfa_ok, @criado_em, @ultimo_acesso, @expira_em, @ip, @agente)`).run(s);
    definirCookie(res, token, MAX_MS);
    return s;
  }

  // Retorna { sessao, usuario } ou { motivo } quando não há sessão válida.
  function ler(req) {
    const token = lerCookies(req)[NOME];
    if (!token) return { motivo: 'ausente' };
    const id = sha256(token);
    const s = db.prepare('SELECT * FROM sessoes WHERE id = ?').get(id);
    if (!s) return { motivo: 'invalida' };
    const agora = Date.now();
    if (agora > s.expira_em || agora - s.ultimo_acesso > INATIVO_MS) {
      db.prepare('DELETE FROM sessoes WHERE id = ?').run(id);
      return { motivo: 'expirada' };
    }
    const u = db.prepare('SELECT * FROM usuarios WHERE id = ?').get(s.usuario_id);
    if (!u || !u.ativo) {
      db.prepare('DELETE FROM sessoes WHERE usuario_id = ?').run(s.usuario_id);
      return { motivo: 'invalida' };
    }
    if (agora - s.ultimo_acesso > 30 * 1000) {
      db.prepare('UPDATE sessoes SET ultimo_acesso = ? WHERE id = ?').run(agora, id);
      s.ultimo_acesso = agora;
    }
    return { sessao: s, usuario: u };
  }

  function destruir(req, res) {
    const token = lerCookies(req)[NOME];
    if (token) db.prepare('DELETE FROM sessoes WHERE id = ?').run(sha256(token));
    definirCookie(res, '', 0);
  }

  const revogarUsuario = usuarioId => db.prepare('DELETE FROM sessoes WHERE usuario_id = ?').run(usuarioId).changes;
  const limparExpiradas = () => db.prepare('DELETE FROM sessoes WHERE expira_em < ? OR ultimo_acesso < ?')
    .run(Date.now(), Date.now() - INATIVO_MS).changes;
  const expiraEm = s => Math.min(s.expira_em, s.ultimo_acesso + INATIVO_MS);

  return { NOME, criar, ler, destruir, revogarUsuario, limparExpiradas, expiraEm };
}

module.exports = { criarSessoes, lerCookies };
