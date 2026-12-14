'use strict';
// APIs de negócio. Cada rota valida sessão, permissão por módulo/ação e escopo de dados no servidor.
const express = require('express');
const { z } = require('zod');
const { pode, noEscopo, MODULOS } = require('../auth/permissoes');
const { PDCA, PDCA_META } = require('../dados/demo');

const esquemaEvento = z.object({
  modulo: z.enum(Object.keys(MODULOS).filter(m => m !== 'admin')),
  tipo: z.enum(['consulta', 'operacao']),
  descricao: z.string().trim().min(3).max(300),
  cc: z.string().regex(/^\d{4}$/).optional(),
}).strict();

function criarRotasApi(ctx) {
  const { mw, csrf, auditar } = ctx;
  const r = express.Router();
  r.use(mw.exigirSessao(), csrf.exigirSessaoCsrf);

  // Linhas do PDCA filtradas pelo escopo de centros de custo do usuário.
  r.get('/pdca', mw.exigir('pdca', 'consultar'), (req, res) => {
    res.json({ ...PDCA_META, linhas: PDCA.filter(l => noEscopo(req.usuario, l.cc)), dadosFicticios: true });
  });

  // Registro de consultas e operações do portal (observabilidade e trilha de decisões).
  r.post('/eventos', (req, res) => {
    const p = esquemaEvento.safeParse(req.body);
    if (!p.success) return res.status(400).json({ erro: 'Dados do evento inválidos.', codigo: 'entrada_invalida' });
    const { modulo, tipo, descricao, cc } = p.data;
    const acao = tipo === 'operacao' ? 'editar' : 'consultar';
    if (!pode(req.usuario, modulo, acao) || (cc && !noEscopo(req.usuario, cc))) {
      auditar(req, { evento: 'acesso_negado', resultado: 'negado', detalhe: `${acao} em ${modulo}${cc ? ' · CC ' + cc : ''}` });
      return res.status(403).json({ erro: 'Você não tem permissão para esta ação.', codigo: 'sem_permissao' });
    }
    auditar(req, { evento: tipo, resultado: 'ok', detalhe: `${MODULOS[modulo]}${cc ? ' · CC ' + cc : ''} · ${descricao}` });
    res.json({ ok: true, quando: Date.now() });
  });

  return r;
}

module.exports = { criarRotasApi };
