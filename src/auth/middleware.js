'use strict';
// Middlewares de autenticação e autorização. Toda rota privada passa por aqui no servidor;
// esconder um botão na tela nunca é o único controle.
const { pode } = require('./permissoes');

function criarMiddlewares({ cfg, sessoes }) {
  function carregarSessao(req, res, next) {
    const r = sessoes.ler(req);
    req.sessao = r.sessao || null;
    req.usuario = r.usuario || null;
    req.motivoSessao = r.motivo || null;
    next();
  }

  const ehApi = req => req.originalUrl.startsWith('/api/') || req.originalUrl.startsWith('/auth/');

  // estagios: quais estágios de sessão a rota aceita (padrão: só sessão completa)
  function exigirSessao(estagios = ['completa']) {
    return (req, res, next) => {
      if (req.sessao && estagios.includes(req.sessao.estagio)) return next();
      if (req.sessao && req.sessao.estagio !== 'completa') {
        if (ehApi(req)) return res.status(401).json({ erro: 'Conclua a verificação em duas etapas.', codigo: 'mfa_requerido' });
        return res.redirect(303, '/mfa.html');
      }
      const expirou = req.motivoSessao === 'expirada';
      if (ehApi(req)) {
        return res.status(401).json({
          erro: expirou ? 'Sua sessão expirou. Entre novamente.' : 'Faça login para continuar.',
          codigo: expirou ? 'sessao_expirada' : 'nao_autenticado',
        });
      }
      return res.redirect(303, '/login.html' + (expirou ? '?expirou=1' : ''));
    };
  }

  function exigir(modulo, acao) {
    return (req, res, next) => {
      if (pode(req.usuario, modulo, acao)) return next();
      req.ctx.auditar(req, { evento: 'acesso_negado', resultado: 'negado', detalhe: `${acao} em ${modulo} · ${req.method} ${req.path}` });
      if (ehApi(req)) return res.status(403).json({ erro: 'Você não tem permissão para esta ação.', codigo: 'sem_permissao' });
      return res.redirect(303, '/erro.html?c=403');
    };
  }

  // Defesa em profundidade: área administrativa exige sessão que passou por MFA.
  function exigirMfa(req, res, next) {
    if (!cfg.mfaAdmin || req.sessao?.mfa_ok) return next();
    req.ctx.auditar(req, { evento: 'acesso_negado', resultado: 'negado', detalhe: 'área administrativa sem MFA' });
    return res.status(403).json({ erro: 'A área administrativa exige verificação em duas etapas.', codigo: 'mfa_requerido' });
  }

  return { carregarSessao, exigirSessao, exigir, exigirMfa };
}

module.exports = { criarMiddlewares };
