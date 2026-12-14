'use strict';
// Regra de e-mail corporativo: só domínios autorizados (padrão: slcagricola.com.br)
// podem ter conta, entrar ou pedir redefinição de senha.
const { z } = require('zod');

const dominio = email => String(email).split('@').pop().toLowerCase();
const permitido = (email, cfg) => cfg.dominiosPermitidos.includes(dominio(email));
const mensagem = cfg => `Use seu e-mail corporativo ${cfg.dominiosPermitidos.map(d => '@' + d).join(' ou ')}.`;

const esquemaEmail = z.string().trim().toLowerCase().email().max(254);

module.exports = { permitido, mensagem, esquemaEmail };
