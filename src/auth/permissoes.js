'use strict';
// Matriz de permissões por perfil, módulo e ação. Acesso negado por padrão:
// o que não está listado aqui não é permitido. O escopo de dados (centros de custo)
// é aplicado em cada API que devolve ou altera registros.

const MODULOS = {
  inicio: 'Início',
  plansem: 'Planejamento de Sementes',
  planorc: 'Planejamento Orçamentário',
  pdca: 'PDCA de Despesas',
  tasks: 'Tasks of Seeds Production',
  mapa: 'Mapa da área',
  governanca: 'Governança',
  admin: 'Administração de usuários',
};
const ACOES = ['consultar', 'editar', 'importar', 'exportar', 'administrar'];

const NEGOCIO = ['plansem', 'planorc', 'pdca', 'tasks'];
const TODOS_MENOS_ADMIN = Object.keys(MODULOS).filter(m => m !== 'admin');

function matriz(def) {
  const m = {};
  for (const [acao, mods] of Object.entries(def)) for (const mod of mods) (m[mod] ||= new Set()).add(acao);
  return m;
}

const PERFIS = {
  admin: {
    nome: 'Administrador',
    descricao: 'Gerencia usuários, perfis e escopos. Acesso total. MFA obrigatório.',
    permissoes: matriz({
      consultar: Object.keys(MODULOS), editar: NEGOCIO, importar: ['pdca'],
      exportar: NEGOCIO, administrar: ['admin'],
    }),
  },
  gestor: {
    nome: 'Gestor (coordenação)',
    descricao: 'Consulta tudo, decide e incorpora versões no escopo atribuído.',
    permissoes: matriz({ consultar: TODOS_MENOS_ADMIN, editar: NEGOCIO, exportar: NEGOCIO }),
  },
  analista: {
    nome: 'Analista',
    descricao: 'Opera os módulos de negócio no escopo atribuído.',
    permissoes: matriz({ consultar: TODOS_MENOS_ADMIN, editar: NEGOCIO, importar: ['pdca'], exportar: ['pdca', 'planorc'] }),
  },
  leitura: {
    nome: 'Leitura',
    descricao: 'Somente consulta, no escopo atribuído.',
    permissoes: matriz({ consultar: ['inicio', 'plansem', 'planorc', 'pdca', 'tasks', 'mapa'] }),
  },
};

function pode(usuario, modulo, acao) {
  const p = PERFIS[usuario?.perfil];
  return Boolean(p && p.permissoes[modulo] && p.permissoes[modulo].has(acao));
}

function escopo(usuario) {
  try {
    const e = JSON.parse(usuario.escopo_cc || '[]');
    return Array.isArray(e) ? e.map(String) : [];
  } catch { return []; }
}
const noEscopo = (usuario, cc) => { const e = escopo(usuario); return e.includes('*') || e.includes(String(cc)); };

function resumo(usuario) {
  const p = PERFIS[usuario.perfil];
  const r = {};
  for (const mod of Object.keys(MODULOS)) {
    const acoes = ACOES.filter(a => p?.permissoes[mod]?.has(a));
    if (acoes.length) r[mod] = acoes;
  }
  return r;
}

function tabela() {
  return Object.entries(PERFIS).map(([id, p]) => ({
    perfil: id, nome: p.nome, descricao: p.descricao,
    modulos: Object.fromEntries(Object.keys(MODULOS).map(m => [m, ACOES.filter(a => p.permissoes[m]?.has(a))])),
  }));
}

module.exports = { MODULOS, ACOES, PERFIS, pode, escopo, noEscopo, resumo, tabela };
