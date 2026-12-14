'use strict';
// Montagem da aplicação: cabeçalhos de segurança, HTTPS, CORS restrito, limites de requisição,
// sessões, rotas públicas e privadas, páginas de erro sem detalhes internos.
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const { abrir } = require('./db');
const { criarSessoes } = require('./auth/sessao');
const { criarCsrf } = require('./auth/csrf');
const { criarMiddlewares } = require('./auth/middleware');
const { criarAuditoria } = require('./auditoria');
const { criarEmail } = require('./email');
const { criarRotasAuth } = require('./rotas/auth');
const { criarRotasApi } = require('./rotas/api');
const { criarRotasAdmin } = require('./rotas/admin');

const RAIZ = path.join(__dirname, '..');

function criarApp(cfg, { db: dbExistente } = {}) {
  const db = dbExistente || abrir(cfg.dbArquivo);
  const ctx = { cfg, db };
  ctx.auditar = criarAuditoria(ctx);
  ctx.sessoes = criarSessoes(ctx);
  ctx.csrf = criarCsrf(ctx);
  ctx.mw = criarMiddlewares(ctx);
  ctx.enviarEmail = criarEmail(ctx);

  const msgLimite = { erro: 'Muitas tentativas. Aguarde alguns minutos e tente novamente.', codigo: 'limite' };
  const limitador = limit => rateLimit({
    windowMs: 15 * 60 * 1000, limit, standardHeaders: 'draft-7', legacyHeaders: false,
    handler: (req, res) => {
      ctx.auditar(req, { evento: 'limite_excedido', resultado: 'negado', detalhe: `${req.method} ${req.path}` });
      res.status(429).json(msgLimite);
    },
  });
  ctx.limites = { auth: limitador(cfg.limiteAuth), login: limitador(cfg.limiteAuth) };

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', cfg.trustProxy);

  // Identificador de requisição para correlacionar erros e auditoria.
  app.use((req, res, next) => {
    req.idReq = crypto.randomUUID();
    req.ctx = ctx;
    res.setHeader('X-Request-Id', req.idReq);
    next();
  });

  // HTTPS obrigatório quando configurado (produção).
  if (cfg.forcarHttps) {
    app.use((req, res, next) => (req.secure ? next() : res.redirect(308, `https://${req.get('host')}${req.originalUrl}`)));
  }

  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"], // atributos style da interface; scripts inline seguem bloqueados
        imgSrc: ["'self'", 'data:'],
        fontSrc: ["'self'"],
        connectSrc: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        ...(cfg.forcarHttps ? { upgradeInsecureRequests: [] } : {}),
      },
    },
    hsts: cfg.forcarHttps ? { maxAge: 31536000, includeSubDomains: true } : false,
    referrerPolicy: { policy: 'no-referrer' },
    crossOriginEmbedderPolicy: false,
  }));
  app.use((req, res, next) => {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    next();
  });

  // CORS: só origens listadas em ORIGENS_PERMITIDAS. Sem lista, nenhuma origem externa é autorizada.
  app.use((req, res, next) => {
    const origem = req.headers.origin;
    if (origem && cfg.origensPermitidas.includes(origem)) {
      res.setHeader('Access-Control-Allow-Origin', origem);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Vary', 'Origin');
      if (req.method === 'OPTIONS') {
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-CSRF-Token');
        return res.sendStatus(204);
      }
    }
    next();
  });

  app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: cfg.limiteGeral, standardHeaders: 'draft-7', legacyHeaders: false,
    handler: (req, res) => res.status(429).json(msgLimite) }));
  app.use(express.json({ limit: '20kb', strict: true }));

  // Respostas privadas e de autenticação não ficam em cache.
  app.use(['/api', '/auth', '/app', '/admin'], (req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });
  app.get('/', (req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });

  app.use(ctx.mw.carregarSessao);

  // ---------- Público ----------
  app.use('/fonts', express.static(path.join(RAIZ, 'node_modules/@fontsource/montserrat/files'), { maxAge: '30d', index: false }));
  app.use(express.static(path.join(RAIZ, 'public'), { index: false, extensions: false }));
  app.use('/auth', criarRotasAuth(ctx));

  // ---------- Privado ----------
  app.use('/api/admin', criarRotasAdmin(ctx));
  app.use('/api', criarRotasApi(ctx));
  app.get('/', ctx.mw.exigirSessao(), ctx.mw.exigir('inicio', 'consultar'), (req, res) => res.sendFile(path.join(RAIZ, 'app/index.html')));
  app.get('/admin', ctx.mw.exigirSessao(), ctx.mw.exigir('admin', 'administrar'), (req, res) => {
    if (cfg.mfaAdmin && !req.sessao.mfa_ok) return res.redirect(303, '/erro.html?c=403');
    res.sendFile(path.join(RAIZ, 'app/admin.html'));
  });
  app.use('/app', ctx.mw.exigirSessao(), express.static(path.join(RAIZ, 'app'), { index: false }));

  // ---------- Erros ----------
  app.use((req, res) => {
    if (req.originalUrl.startsWith('/api/') || req.originalUrl.startsWith('/auth/')) return res.status(404).json({ erro: 'Recurso não encontrado.', codigo: 'nao_encontrado' });
    res.status(404).sendFile(path.join(RAIZ, 'public/erro.html'));
  });
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    const status = err.type === 'entity.too.large' ? 413 : err.type === 'entity.parse.failed' ? 400 : 500;
    if (status === 500) console.error(JSON.stringify({ tipo: 'erro', req: req.idReq, rota: `${req.method} ${req.path}`, mensagem: err.message, ...(cfg.ehProducao ? {} : { pilha: err.stack }) }));
    const msg = { 400: 'Requisição inválida.', 413: 'Conteúdo muito grande.', 500: 'Erro interno. Informe o código ao suporte.' }[status];
    if (req.originalUrl.startsWith('/api/') || req.originalUrl.startsWith('/auth/') || req.is('json')) {
      return res.status(status).json({ erro: msg, codigo: status === 500 ? 'erro_interno' : 'requisicao_invalida', referencia: req.idReq });
    }
    res.status(status).sendFile(path.join(RAIZ, 'public/erro.html'));
  });

  // Limpeza periódica de sessões expiradas.
  const limpeza = setInterval(() => ctx.sessoes.limparExpiradas(), 10 * 60 * 1000);
  limpeza.unref();

  return { app, ctx };
}

module.exports = { criarApp };
