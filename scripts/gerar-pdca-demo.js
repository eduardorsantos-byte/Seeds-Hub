'use strict';
// Gera os dados FICTÍCIOS do PDCA (orçado mensal por conta e CC, realizado dos meses fechados).
// Saída: src/dados/pdca-demo.json, usado pelo servidor e pelo protótipo estático.
const fs = require('fs');
const path = require('path');

let semente = 2627;
const aleatorio = () => { semente = (semente * 16807) % 2147483647; return (semente - 1) / 2147483646; };
const r2 = v => Math.round(v * 100) / 100;

const MESES = ['Set/26', 'Out/26', 'Nov/26', 'Dez/26', 'Jan/27', 'Fev/27', 'Mar/27', 'Abr/27', 'Mai/27', 'Jun/27', 'Jul/27', 'Ago/27'];
const FECHADOS = 3; // Set, Out e Nov/26
// Sazonalidade das despesas operacionais (pico no beneficiamento) e do pessoal (13º em dezembro)
const SAZ_OPER = [0.85, 0.85, 0.9, 0.95, 0.95, 1.05, 1.2, 1.25, 1.15, 1.0, 0.95, 0.9];
const SAZ_PESS = [1, 1, 1, 1.85, 1, 1, 1.05, 1.05, 1.05, 1, 1, 1];

const CONTAS = [
  ['MT02', 'Gasto com pessoal', 'pessoal', { '0226': 6.10, '0540': 4.40 }],
  ['MT36', 'Outros aluguéis', 'operacional', { '0226': 0.82, '0540': 0.48 }],
  ['MT09', 'Despesas com viagens', 'operacional', { '0226': 0.36, '0540': 0.21 }],
  ['MT18', 'Contribuições a associações de classe', 'operacional', { '0226': 0.35, '0540': 0 }],
  ['MT28', 'Honorários e serviços de terceiros', 'operacional', { '0226': 0.18, '0540': 0.12 }],
  ['MT15', 'Depreciação', 'operacional', { '0226': 0.06, '0540': 0.15 }],
  ['MT04', 'Treinamento', 'operacional', { '0226': 0.09, '0540': 0.06 }],
  ['MT32', 'Material de expediente', 'operacional', { '0226': 0.08, '0540': 0.05 }],
  ['MT01', 'Despesas com veículos', 'operacional', { '0226': 0.05, '0540': 0.08 }],
  ['MT08', 'Manutenção e conservação de bens', 'operacional', { '0226': 0.02, '0540': 0.06 }],
  ['MT12', 'Energia elétrica', 'operacional', { '0226': 0, '0540': 0.19 }],
  ['MT20', 'Fretes e carretos', 'operacional', { '0226': 0.03, '0540': 0.11 }],
];

const linhas = [];
for (const cc of ['0226', '0540']) {
  for (const [cod, conta, tipo, anual] of CONTAS) {
    const total = anual[cc] * 1e6; // R$ por safra
    if (!total) continue;
    const saz = tipo === 'pessoal' ? SAZ_PESS : SAZ_OPER;
    const soma = saz.reduce((a, b) => a + b, 0);
    const orc = saz.map(w => r2(total * w / soma));
    const fator = tipo === 'pessoal' ? 0.9 + aleatorio() * 0.06 : 0.75 + aleatorio() * 0.45;
    const real = orc.slice(0, FECHADOS).map(v => r2(v * (fator + (aleatorio() - 0.5) * 0.08)));
    linhas.push({ cc, cod, conta, tipo, orc, real });
  }
}

const saida = { dadosFicticios: true, safra: '26/27', meses: MESES, fechados: FECHADOS, linhas };
fs.writeFileSync(path.join(__dirname, '../src/dados/pdca-demo.json'), JSON.stringify(saida));
const soma = (f) => linhas.reduce((a, l) => a + f(l), 0);
console.log('linhas', linhas.length, '· orçado safra R$', (soma(l => l.orc.reduce((a, b) => a + b, 0)) / 1e6).toFixed(2), 'mi · realizado R$', (soma(l => l.real.reduce((a, b) => a + b, 0)) / 1e6).toFixed(2), 'mi');
