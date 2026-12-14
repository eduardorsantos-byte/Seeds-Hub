'use strict';
// Configuração por ambiente. Segredos vêm de variáveis de ambiente (nunca do código).
require('dotenv').config({ quiet: true });

const ambiente = process.env.AMBIENTE || 'desenvolvimento'; // desenvolvimento | homologacao | producao
const ehProducao = ambiente === 'producao';
const num = (v, padrao) => (v === undefined || v === '' ? padrao : Number(v));
const bool = (v, padrao) => (v === undefined || v === '' ? padrao : ['1', 'true', 'sim'].includes(String(v).toLowerCase()));

const config = {
  ambiente,
  ehProducao,
  porta: num(process.env.PORTA, 3000),
  urlBase: (process.env.URL_BASE || 'http://localhost:3000').replace(/\/$/, ''),
  // Atrás de proxy reverso/load balancer da TI, informe o número de saltos confiáveis.
  trustProxy: num(process.env.TRUST_PROXY, 0),
  forcarHttps: bool(process.env.FORCAR_HTTPS, ehProducao),
  cookieSeguro: bool(process.env.COOKIE_SEGURO, ambiente !== 'desenvolvimento'),

  // Segredos
  sessaoSegredo: process.env.SESSAO_SEGREDO || '',

  // Sessão
  sessaoInatividadeMin: num(process.env.SESSAO_INATIVIDADE_MIN, 30),
  sessaoMaxHoras: num(process.env.SESSAO_MAX_HORAS, 8),

  // Login
  loginMaxTentativas: num(process.env.LOGIN_MAX_TENTATIVAS, 3),
  loginBloqueioMin: num(process.env.LOGIN_BLOQUEIO_MIN, 15),
  tokenSenhaMin: num(process.env.TOKEN_SENHA_MIN, 30),
  // Só e-mails destes domínios podem ter conta, entrar ou pedir redefinição de senha.
  dominiosPermitidos: (process.env.DOMINIOS_PERMITIDOS || 'slcagricola.com.br').split(',').map(s => s.trim().toLowerCase()).filter(Boolean),

  // Limites de requisição (por IP, janela de 15 min)
  limiteGeral: num(process.env.LIMITE_GERAL, 600),
  limiteAuth: num(process.env.LIMITE_AUTH, 30),

  // CORS: por padrão nenhuma origem externa. Liste origens separadas por vírgula se necessário.
  origensPermitidas: (process.env.ORIGENS_PERMITIDAS || '').split(',').map(s => s.trim()).filter(Boolean),

  dbArquivo: process.env.DB_ARQUIVO || './dados/seeds-hub.db',
  envioEmail: process.env.ENVIO_EMAIL || 'console', // console (dev/homologação) | smtp (a configurar com a TI)

};

function validar(cfg = config) {
  const erros = [];
  if (cfg.sessaoSegredo.length < 32) erros.push('SESSAO_SEGREDO deve ter ao menos 32 caracteres.');
  if (!cfg.dominiosPermitidos.length) erros.push('DOMINIOS_PERMITIDOS precisa ter ao menos um domínio.');
  if (cfg.ehProducao && !cfg.cookieSeguro) erros.push('Em produção, COOKIE_SEGURO deve ser verdadeiro.');
  if (cfg.ehProducao && !cfg.urlBase.startsWith('https://')) erros.push('Em produção, URL_BASE deve usar HTTPS.');
  return erros;
}

module.exports = { config, validar };
