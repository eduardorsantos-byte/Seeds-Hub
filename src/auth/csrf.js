'use strict';
// Proteção CSRF.
// · Com sessão: token sincronizador guardado na sessão e enviado no cabeçalho X-CSRF-Token.
// · Sem sessão (login, esqueci, redefinir): double-submit assinado. O cookie HttpOnly guarda o HMAC
//   do token; o navegador envia o token no cabeçalho; o servidor confere HMAC(token) = cookie.
// · Defesa adicional: se o cabeçalho Origin vier, ele precisa ser a própria aplicação.
const { tokenAleatorio, hmac, iguais } = require('./cripto');
const { lerCookies } = require('./sessao');

const METODOS_ESCRITA = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function criarCsrf({ cfg }) {
  const NOME_PRE = cfg.cookieSeguro ? '__Host-sh_pre' : 'sh_pre';

  function origemValida(req) {
    const origem = req.headers.origin;
    if (!origem) return true; // navegadores enviam Origin em POST cross-site; ausência = mesma origem ou cliente não-navegador
    const propria = `${req.protocol}://${req.get('host')}`;
    return origem === propria || origem === cfg.urlBase || cfg.origensPermitidas.includes(origem);
  }

  function emitirPre(req, res) {
    const token = tokenAleatorio(24);
    const attrs = ['Path=/', 'HttpOnly', 'SameSite=Strict', 'Max-Age=3600'];
    if (cfg.cookieSeguro) attrs.push('Secure');
    res.append('Set-Cookie', `${NOME_PRE}=${hmac(cfg.sessaoSegredo, token)}; ${attrs.join('; ')}`);
    return token;
  }

  function exigirPre(req, res, next) {
    const cookie = lerCookies(req)[NOME_PRE];
    const token = req.get('x-csrf-token');
    if (!origemValida(req) || !cookie || !token || !iguais(hmac(cfg.sessaoSegredo, token), cookie)) {
      return res.status(403).json({ erro: 'A página expirou. Recarregue e tente novamente.', codigo: 'csrf' });
    }
    next();
  }

  // Usar depois de exigirSessao: req.sessao existe.
  function exigirSessaoCsrf(req, res, next) {
    if (!METODOS_ESCRITA.has(req.method)) return next();
    if (!origemValida(req) || !iguais(req.get('x-csrf-token'), req.sessao?.csrf)) {
      req.ctx.auditar(req, { evento: 'csrf_rejeitado', resultado: 'negado', detalhe: `${req.method} ${req.path}` });
      return res.status(403).json({ erro: 'Sua sessão precisa ser atualizada. Recarregue a página.', codigo: 'csrf' });
    }
    next();
  }

  return { emitirPre, exigirPre, exigirSessaoCsrf, origemValida };
}

module.exports = { criarCsrf };
