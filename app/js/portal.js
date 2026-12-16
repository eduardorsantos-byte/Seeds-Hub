'use strict';
/* ============ SESSÃO, PERMISSÕES E COMUNICAÇÃO SEGURA COM O SERVIDOR ============
   A tela esconde o que o perfil não acessa, mas quem decide é o servidor:
   toda operação passa por /api/eventos, que valida sessão, permissão, escopo e CSRF. */
let SESSAO = null;
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const MODULO_DA_VIEW = { inicio: 'inicio', plansem: 'plansem', planorc: 'planorc', capex: 'planorc', pdca: 'pdca', tasks: 'tasks', mapa: 'mapa', governanca: 'governanca', paineis: 'inicio' };
const pode = (mod, acao) => Boolean(SESSAO && SESSAO.permissoes[mod] && SESSAO.permissoes[mod].includes(acao));
// Módulos das demais frentes ainda são prévias "em breve": visíveis a quem acessa o portal.
const podeVer = view => (typeof MODULO_FUTURO !== 'undefined' && MODULO_FUTURO[view]) ? pode('inicio', 'consultar') : pode(MODULO_DA_VIEW[view] || view, 'consultar');
const podeEditar = mod => pode(mod, 'editar');

async function api(url, { method = 'GET', corpo } = {}) {
  let r;
  try {
    r = await fetch(url, {
      method, credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': SESSAO ? SESSAO.csrf : '' },
      body: corpo ? JSON.stringify(corpo) : undefined,
    });
  } catch {
    throw Object.assign(new Error('Sem conexão com o servidor. Verifique a rede e tente novamente.'), { codigo: 'rede' });
  }
  if (r.status === 401) { location.replace('/login.html?expirou=1'); throw Object.assign(new Error('Sessão expirada'), { codigo: 'sessao' }); }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(d.erro || 'Não foi possível concluir a ação.'), { codigo: d.codigo, status: r.status, referencia: d.referencia });
  return d;
}

// Registra a operação no servidor antes de aplicar na tela. Retorna true se autorizada.
async function operar(evento, { silencioso = false } = {}) {
  try {
    await api('/api/eventos', { method: 'POST', corpo: { ...evento, descricao: String(evento.descricao).slice(0, 300) } });
    marcarAtividade();
    return true;
  } catch (e) {
    if (!silencioso && e.codigo !== 'sessao') toast(esc(e.message) + (e.referencia ? ` <small>(ref. ${esc(e.referencia.slice(0, 8))})</small>` : ''));
    return false;
  }
}

// Expiração por inatividade: avisa antes e renova a sessão apenas se houve uso real da tela.
let ultimaAtividade = Date.now(), ultimaRenovacao = Date.now(), avisouExpiracao = false;
function marcarAtividade() { ultimaAtividade = Date.now(); avisouExpiracao = false; }
['click', 'keydown', 'pointerdown'].forEach(ev => document.addEventListener(ev, marcarAtividade, { passive: true }));
function vigiarSessao() {
  setInterval(async () => {
    const limite = SESSAO.inatividadeMin * 60000, ocioso = Date.now() - ultimaAtividade;
    if (ocioso < 60000 && Date.now() - ultimaRenovacao > 4 * 60000) {
      try { const eu = await api('/auth/eu'); SESSAO.csrf = eu.csrf; SESSAO.expiraEm = eu.expiraEm; ultimaRenovacao = Date.now(); } catch { /* api trata 401 */ }
    }
    if (!avisouExpiracao && ocioso > limite - 2 * 60000) { avisouExpiracao = true; toast('Sua sessão expira em 2 minutos por inatividade.'); }
    if (ocioso > limite || Date.now() > SESSAO.expiraEm) { try { await api('/auth/eu'); } catch { /* redireciona */ } }
  }, 30000);
}

async function sair() {
  try { await api('/auth/logout', { method: 'POST', corpo: {} }); } catch { /* segue */ }
  location.replace('/login.html?saiu=1');
}

function aplicarPerfil() {
  const iniciais = SESSAO.nome.split(/\s+/).filter(Boolean).slice(0, 2).map(p => p[0].toUpperCase()).join('');
  document.getElementById('avatarBtn').textContent = iniciais;
  document.getElementById('uNome').textContent = SESSAO.nome;
  document.getElementById('uPerfil').textContent = SESSAO.perfilNome;
  document.getElementById('umNome').textContent = SESSAO.nome;
  document.getElementById('umEmail').textContent = SESSAO.email;
  document.getElementById('umEscopo').textContent = 'Escopo: ' + (SESSAO.escopo.includes('*') ? 'todos os centros de custo' : 'CC ' + SESSAO.escopo.join(', '));
  document.getElementById('lnkAdmin').hidden = !pode('admin', 'administrar');
  const nomes = { desenvolvimento: 'Desenvolvimento', homologacao: 'Homologação', producao: '' };
  const selo = document.getElementById('seloAmbiente');
  selo.textContent = nomes[SESSAO.ambiente] ?? SESSAO.ambiente; selo.hidden = !selo.textContent;
  // Menu e abas: só módulos que o perfil consulta
  document.querySelectorAll('#nav a[data-v]').forEach(a => { if (!a.dataset.g) a.hidden = !podeVer(a.dataset.v); });
  document.querySelectorAll('#nav .sb-grupo').forEach(gr => { gr.hidden = ![...gr.querySelectorAll('a[data-v]')].some(a => !a.hidden); });
  const grupo = document.querySelector('#nav .nav-grupo');
  if (grupo) {
    const algum = podeVer('plansem') || podeVer('planorc');
    grupo.hidden = !algum;
    const gatilho = grupo.querySelector('a[data-g]');
    if (gatilho && !podeVer('plansem') && podeVer('planorc')) gatilho.dataset.v = 'planorc';
  }
  document.querySelectorAll('.subtabs button').forEach(b => { b.hidden = !podeVer(b.dataset.go); });
  const btn = document.getElementById('avatarBtn'), menu = document.getElementById('userMenu');
  btn.addEventListener('click', e => { e.stopPropagation(); menu.hidden = !menu.hidden; btn.setAttribute('aria-expanded', String(!menu.hidden)); });
  document.addEventListener('click', e => { if (!menu.hidden && !menu.contains(e.target)) { menu.hidden = true; btn.setAttribute('aria-expanded', 'false'); } });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') { menu.hidden = true; btn.setAttribute('aria-expanded', 'false'); fecharPainel(); } });
}

// Ações da interface por delegação (sem handlers inline, compatível com a CSP).
document.addEventListener('click', e => {
  const el = e.target.closest('[data-ir],[data-acao]');
  if (!el) return;
  if (el.dataset.ir) { e.preventDefault(); return ir(el.dataset.ir); }
  const a = el.dataset.acao;
  if (a === 'rolar') document.getElementById(el.dataset.alvo).scrollIntoView({ behavior: 'smooth' });
  else if (a === 'modo') modoApps(el.dataset.m);
  else if (a === 'fechar-painel') fecharPainel();
  else if (a === 'versao-sem') { state.versaoSem = el.dataset.v; renderPlanSem(); }
  else if (a === 'mover') mover(Number(el.dataset.id), Number(el.dataset.dir));
  else if (a === 'sair') sair();
  else if (a === 'abrir-menu') abrirMenu();
  else if (a === 'fechar-menu') fecharMenu();
  else if (a === 'alternar-menu') alternarMenu();
});

async function iniciar() {
  try {
    SESSAO = await api('/auth/eu');
    aplicarPerfil();
    if (podeVer('pdca')) {
      const d = await api('/api/pdca');
      PDCA.length = 0; PDCA.push(...d.linhas); PDCA_MESES = d.meses; PDCA_FECHADOS = d.fechados;
    }
  } catch (e) {
    if (e.codigo !== 'sessao') document.body.insertAdjacentHTML('afterbegin', `<div style="background:#F7E6E3;color:#7A2A1F;padding:12px 20px;text-align:center">${esc(e.message)}</div>`);
    if (!SESSAO) return;
  }
  renderApps(); renderFluxo(); renderMapa(); renderGov(); configLinks(); renderTudo(); mostrar();
  vigiarSessao();
}


/* ============ CONFIGURAÇÃO DOS APPS ============
   Cole aqui as URLs publicadas dos apps. Vazio = "URL a configurar". */
const APPS_URL = {
  planejamento: "https://orcamento-sementes-operacional.frizzycicada.chatgpt.site/#premissas",
  pdca: "",
  tasks: "",
  capex: ""
};

/* ============ PAINÉIS DA ÁREA (em uso hoje) ============
   Publicados e mantidos pelo dono de cada painel. O Hub só abre o link. */
const PAINEIS = [
  {id:'tv-algodao',cultura:'Algodão',titulo:'Painel TV Algodão',safra:'Safra 25/26',cor:'#9BB6BA',
   url:'https://claude.ai/artifact/VC6dSWfbzoCZJTPYVDw7nA',dono:'Guilherme Nunes',frente:'Estoques e Expedição',
   base:'Alocação de Lotes · atualizada pelo dono do painel',
   d:'Acompanhamento diário da alocação de lotes e da programação de tratamento do algodão, por unidade e por pedido.',
   telas:['Alocação por unidade','Onde está parado','Atendimento por safra','Programação de TSI','Estoque e critérios do lote','Semente matriz','Destino dos pedidos','Previsão de pedidos','Página do programador']},
  {id:'tv-soja',cultura:'Soja',titulo:'Painel TV Soja',safra:'',cor:'#C8A565',
   url:'https://claude.ai/artifact/GxD8wJw8X87EP67xyY88nh',dono:'Guilherme Nunes',frente:'Estoques e Expedição',
   base:'Alocação de Lotes · atualizada pelo dono do painel',
   d:'Acompanhamento da alocação de lotes de soja nas cinco unidades, com tratamento de sementes, estoque, matriz e destino dos pedidos.',
   telas:['Alocação por unidade','Onde está parado','Atendimento por safra','Programação de TSI','Estoque e critérios do lote','Semente matriz','Destino dos pedidos','Previsão de pedidos']}
];

/* ============ DADOS FICTÍCIOS ============ */
const fmt = v => v.toLocaleString('pt-BR',{minimumFractionDigits:2,maximumFractionDigits:2});
const pct = v => (v>0?'+':'')+fmt(v)+'%';

// Dados FICTÍCIOS (scripts/gerar-pdca-demo.js). Valores em R$; real = meses fechados.
let PDCA = []; // carregado de /api/pdca, filtrado pelo escopo do usuário
let PDCA_MESES = ["Set/26", "Out/26", "Nov/26", "Dez/26", "Jan/27", "Fev/27", "Mar/27", "Abr/27", "Mai/27", "Jun/27", "Jul/27", "Ago/27"];
let PDCA_FECHADOS = 3;
const CAPEX = [
  {id:'c1',nome:'Reforma do secador · UBS 1',ordem:'OI-410023',mes:'Out/26',prev:350.00,desemb:120.00,status:'Atrasado · entrega prevista Jan/27'},
  {id:'c2',nome:'Nova linha de tratamento (TSI)',ordem:'OI-410031',mes:'Dez/26',prev:480.00,desemb:0.00,status:'No prazo'},
  {id:'c3',nome:'Balança rodoviária · UBS 2',ordem:'OI-410040',mes:'Set/26',prev:95.00,desemb:95.00,status:'Concluído'}
];
const VERSOES = [
  {v:'v1',nome:'Cenário base',data:'12/08/2026',autor:'Coord. de Campo',desc:'Plano inicial da safra 26/27.'},
  {v:'v2',nome:'Revisão forecast',data:'18/09/2026',autor:'Coord. Administrativa',desc:'Área +4% após contratação de cooperados.'},
  {v:'v3',nome:'Revisão de volume por cultivar',data:'21/11/2026',autor:'Coord. de Campo',desc:'Cultivar B −22% por janela de plantio; Cultivar E +10%.'}
];
// Linhas de produção · área (ha) e produtividade (sacas de 200 mil sementes/ha) · dados fictícios
const PRODUCAO = [
  {cult:'Cultivar A',faz:'Fazenda 1',ind:'UBS 1',area:820,prod:38},
  {cult:'Cultivar A',faz:'Fazenda 2',ind:'UBS 1',area:540,prod:37},
  {cult:'Cultivar B',faz:'Fazenda 1',ind:'UBS 1',area:760,prod:36},
  {cult:'Cultivar B',faz:'Fazenda 3',ind:'UBS 2',area:480,prod:35},
  {cult:'Cultivar C',faz:'Fazenda 2',ind:'UBS 1',area:600,prod:40},
  {cult:'Cultivar C',faz:'Fazenda 4',ind:'UBS 2',area:520,prod:39},
  {cult:'Cultivar D',faz:'Fazenda 3',ind:'UBS 2',area:450,prod:34},
  {cult:'Cultivar D',faz:'Fazenda 4',ind:'Parceiro de beneficiamento',area:380,prod:33},
  {cult:'Cultivar E',faz:'Fazenda 1',ind:'Parceiro de beneficiamento',area:300,prod:41},
  {cult:'Cultivar E',faz:'Fazenda 3',ind:'UBS 2',area:350,prod:40}
];
function areaVersao(r,v){ let a=r.area; if(v!=='v1') a*=1.04; if(v==='v3'){ if(r.cult==='Cultivar B') a*=0.78; if(r.cult==='Cultivar E') a*=1.10; } return a; }
function linhasVersao(v){ return PRODUCAO.map(r=>{const area=areaVersao(r,v); return {...r,area,sc:area*r.prod};}); }
// Premissas de custo · variáveis em R$/saca, fixos em R$ mil por safra · hipóteses
const CUSTOS = [
  {l:'Beneficiamento e classificação',tipo:'var',v:6.20},
  {l:'Insumos de TSI',tipo:'var',v:5.80},
  {l:'Embalagens',tipo:'var',v:2.40},
  {l:'Mão de obra temporária',tipo:'var',v:1.90},
  {l:'Fretes internos',tipo:'var',v:1.10},
  {l:'Energia elétrica · UBS',tipo:'var',v:1.00},
  {l:'Mão de obra fixa',tipo:'fix',v:640.00},
  {l:'Manutenção de máquinas',tipo:'fix',v:220.00},
  {l:'Serviços de terceiros',tipo:'fix',v:170.00},
  {l:'Combustíveis e lubrificantes',tipo:'fix',v:116.00}
];
const MESES = ['Jul/26','Ago/26','Set/26','Out/26','Nov/26','Dez/26','Jan/27','Fev/27','Mar/27','Abr/27','Mai/27','Jun/27'];
const PESO_VAR = [0.02,0.02,0.03,0.04,0.05,0.06,0.08,0.14,0.18,0.18,0.12,0.08]; // sazonalidade do beneficiamento · hipótese
let state = {
  versaoSel:'v2', versaoOrc:'v2', versaoSem:'v3', publicadas:new Set(['v1','v2']), un:'sc',
  tarefas:[
    {id:101,tit:'Revisar rateio de energia entre UBS',resp:'Valmir Neto',prazo:'10/12/2026',col:'B',origem:'PDCA · CC 0540 · Out/26'},
    {id:102,tit:'Conciliar extração do SAC com fechamento',resp:'Eduardo Reis',prazo:'16/12/2026',col:'A',origem:'PDCA · rotina mensal'},
    {id:103,tit:'Validar frequência de revisões de CAPEX',resp:'Eduardo Reis',prazo:'05/12/2026',col:'C',origem:'Piloto · premissa de estimativa'}
  ],
  log:[
    {t:'21/11 14:32',m:'<b>Planejamento</b> criou a versão v3 · Revisão de volume por cultivar'},
    {t:'02/12 09:10',m:'<b>PDCA</b> carregou o fechamento de Nov/26 · fonte: extração SAC (arquivo controlado)'},
    {t:'02/12 09:12',m:'<b>Hub</b> conciliou o realizado com o total de referência · diferença R$ 0,00 mil'}
  ],
  decididos:{}
};

/* ============ LOGO ============ */
// Se o arquivo do logo não existir, mostra o espaço reservado.
document.querySelectorAll('img[data-logo]').forEach(img=>{
  const falha=()=>{ img.hidden=true; const r=document.getElementById(img.dataset.logo); if(r) r.hidden=false; };
  if(img.complete && img.naturalWidth===0) falha(); else img.addEventListener('error',falha);
});

/* ============ FRENTES E MÓDULOS ============ */
// Mapa completo do Seeds Hub. Módulos com "ativo" funcionam no piloto; os demais abrem uma prévia "em breve".
const FRENTES = [
  {id:'compras',n:1,nome:'Compras e Pagamentos',resp:'Gabriela Kulman · Bianca Polesello',itens:[
    {id:'m-solicitacoes',nome:'Solicitações das fazendas',desc:'Pedidos de itens feitos pelas fazendas no Power Apps e acompanhados até a abertura da requisição.',sist:['Power Apps','Microsoft Lists'],kpis:['Solicitações em aberto','Aguardando requisição','Atendidas no mês','Tempo médio até a RC'],cols:['Solicitação','Fazenda','Item','Data','Situação']},
    {id:'m-requisicoes',nome:'Requisições e ordens de compra',desc:'Requisições abertas no SAP, cotação e ordem de compra conduzidas por Suprimentos com o aval da área.',sist:['SAP'],kpis:['RCs abertas','Em cotação','OCs emitidas','Valor comprometido'],cols:['RC','OC','Fornecedor','Valor','Situação']},
    {id:'m-pagamentos',nome:'Entregas e pagamentos',desc:'Situação de ponta a ponta até a entrega na fazenda ou o pagamento do fornecedor, reaproveitando as ferramentas existentes.',sist:['SAP'],kpis:['Entregas previstas','Entregues','Pagamentos a vencer','Pagamentos em atraso'],cols:['OC','Fornecedor','Entrega','Vencimento','Situação']}]},
  {id:'estoques',n:2,nome:'Estoques e Expedição',resp:'Guilherme Nunes · Gabriela Kulman',itens:[
    {id:'m-inventario',nome:'Inventário de insumos de TSI',desc:'Comparação do estoque físico com o saldo registrado, com divergências e ajustes.',sist:['SAP','Planilhas'],kpis:['Itens inventariados','Divergências','Acurácia','Último inventário'],cols:['Insumo','Unidade','Físico','Registrado','Diferença']},
    {id:'m-alocacao',painel:true,nome:'Alocação de lotes',desc:'Cruzamento dos pedidos do Salesforce com o estoque disponível, alocando lotes conforme qualidade e destinação.',sist:['Salesforce','SimpleFarm'],kpis:['Pedidos a alocar','Lotes disponíveis','Alocados','Pendências de qualidade'],cols:['Pedido','Cliente','Cultivar','Lote','Situação']},
    {id:'m-tratamento',painel:true,nome:'Programação de tratamento',desc:'Programação do tratamento conforme o pacote contratado e a janela de entrega.',sist:['SAP','SimpleFarm'],kpis:['Ordens programadas','Na janela','Fora da janela','Capacidade usada'],cols:['Ordem','Pacote','Lote','Janela','Situação']},
    {id:'paineis',nome:'Painéis TV Algodão e Soja',ativo:true,ic:'bi'},
    {id:'m-expedicao',nome:'Expedição e faturamento',desc:'Acompanhamento da expedição e do faturamento dos pedidos alocados.',sist:['SimpleFarm','Agrotis'],kpis:['Cargas previstas','Expedidas','Faturadas','Pendentes'],cols:['Pedido','Carga','Destino','Data','Situação']}]},
  {id:'regulacao',n:3,nome:'Regulação e Suporte às Unidades',resp:'Edilson Souza',itens:[
    {id:'m-sei',nome:'Peticionamentos SEI · MAPA',desc:'Acompanhamento dos processos peticionados no SEI junto ao MAPA, com prazos e responsáveis.',sist:['SEI'],kpis:['Processos abertos','Aguardando MAPA','Prazos na semana','Concluídos no ano'],cols:['Processo','Assunto','Unidade','Prazo','Situação']},
    {id:'m-campos',nome:'Inscrição de campos e mapas',desc:'Inscrição de campos de produção e mapas de produção que outras frentes precisam consultar.',sist:['SEI','Planilhas'],kpis:['Campos inscritos','Pendentes','Área inscrita','Mapas entregues'],cols:['Campo','Fazenda','Cultivar','Área','Situação']},
    {id:'m-renasem',nome:'RENASEM de colaboradores e unidades',desc:'Controle de inscrições e renovações no RENASEM de colaboradores e unidades.',sist:['MAPA'],kpis:['Registros ativos','A renovar em 90 dias','Vencidos','Unidades cobertas'],cols:['Registro','Titular','Tipo','Validade','Situação']},
    {id:'m-grus',nome:'Pagamentos de GRUs',desc:'Emissão e pagamento das GRUs ligadas aos processos regulatórios.',sist:['SEI','SAP'],kpis:['GRUs emitidas','A pagar','Pagas no mês','Valor no ano'],cols:['GRU','Processo','Valor','Vencimento','Situação']}]},
  {id:'orcamento',n:4,nome:'Orçamento, Custos e Investimentos',resp:'Eduardo Reis · Valmir Neto',piloto:true,itens:[
    {id:'plansem',nome:'Planejamento de Sementes',ativo:true,ic:'semente'},
    {id:'planorc',nome:'Planejamento Orçamentário',ativo:true,ic:'plan'},
    {id:'pdca',nome:'PDCA de Despesas',ativo:true,ic:'pdca'},
    {id:'capex',nome:'CAPEX',ativo:true,ic:'capex'},
    {id:'m-dre',nome:'DRE gerencial',desc:'Projeção de despesas validada no PDCA subsidiando a linha de despesas da DRE, com período, origem e versão. A consolidação e o envio do CPV seguem com o time de Custos e Orçamento da companhia.',sist:['SAC','Planilhas'],kpis:['Linhas alimentadas','Versão enviada','Diferença conciliada','Último envio'],cols:['Linha','Período','Origem','Versão','Situação']},
    {id:'m-mercado',nome:'Inteligência de Mercado',desc:'Capacidade futura proposta: indexadores de contratos, demanda por cultura e referências de mercado para o planejamento.',sist:['A definir'],kpis:['Indicadores acompanhados','Atualizados','Alertas','Última leitura'],cols:['Indicador','Fonte','Valor','Data','Tendência'],futuro:true}]},
  {id:'contratos',n:5,nome:'Parcerias e Contratos de Produção',resp:'Gabriela Kulman · Bianca Polesello',itens:[
    {id:'m-cooperados',nome:'Contratos com cooperados',desc:'Contratos com cooperados produtores: condições pactuadas, volumes e situação das tratativas.',sist:['eLaw','E-mail'],kpis:['Contratos vigentes','Em negociação','Volume contratado','A renovar'],cols:['Contrato','Cooperado','Cultivar','Volume','Situação']},
    {id:'m-beneficiamento',nome:'Parceiros de beneficiamento',desc:'Contratos com parceiros de beneficiamento e capacidade contratada por safra.',sist:['eLaw'],kpis:['Parceiros ativos','Capacidade contratada','Utilizada','Pendências'],cols:['Parceiro','Unidade','Capacidade','Utilizado','Situação']},
    {id:'m-vencimentos',nome:'Volumes, vencimentos e pagamentos',desc:'Vencimentos e pagamentos dos contratos, que podem alimentar Planejamento e Orçamento após validação.',sist:['eLaw','SAP'],kpis:['Vencimentos no mês','Pagamentos previstos','Pagos','Em atraso'],cols:['Contrato','Parcela','Valor','Vencimento','Situação']}]},
  {id:'indicadores',n:6,nome:'Indicadores e Automação',resp:'Guilherme Nunes · Valmir Neto',itens:[
    {id:'paineis',nome:'Painéis da área',ativo:true,ic:'bi'},
    {id:'m-relatorios',nome:'Relatórios e automações',desc:'Relatórios em HTML e automações por regras: importações, validações, conciliações e sincronizações.',sist:['HTML','Scripts'],kpis:['Automações ativas','Execuções no mês','Falhas','Horas poupadas'],cols:['Automação','Frente','Frequência','Última execução','Situação']},
    {id:'m-agente',nome:'Agentes de IA',desc:'Agentes supervisionados que consultam fontes autorizadas e preparam análises preliminares. O primeiro candidato é o agente de desvios do PDCA.',sist:['IA'],kpis:['Agentes ativos','Análises preparadas','Validadas','Custo por análise'],cols:['Agente','Frente','Análise','Revisor','Situação'],futuro:true}]},
];
const TRANSVERSAL = [{id:'tasks',nome:'Tasks of Seeds Production',ic:'tasks'},{id:'mapa',nome:'Mapa da área',ic:'mapa'},{id:'governanca',nome:'Governança',ic:'gov'}];
const MODULO_FUTURO = {};
FRENTES.forEach(f=>f.itens.forEach(m=>{ if(!m.ativo) MODULO_FUTURO[m.id]={...m,frente:f}; }));
const ICS = {
  inicio:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 11 12 4l9 7"/><path d="M5 10v10h14V10"/></svg>',
  mapa:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8 7l3 9M16 7l-3 9M8.5 6h7"/></svg>',
  gov:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3 4 6v6c0 4.5 3.4 8 8 9 4.6-1 8-4.5 8-9V6z"/><path d="m9 12 2 2 4-4"/></svg>',
  chev:'<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="m9 6 6 6-6 6"/></svg>',
};
function icone(k){ return ICS[k] || (typeof IC!=='undefined' && IC[k]) || ICS.inicio; }
function renderSidebar(){
  const item=(id,nome,ic,inativo)=>`<a class="sb-item ${inativo?'inativo':''}" data-v="${id}" href="#${id}" title="${nome}${inativo?' · em breve':''}">${ic?`<span class="sb-ico">${icone(ic)}</span>`:''}<span class="sb-rot">${nome}</span>${inativo?'<span class="em-breve">em breve</span>':''}</a>`;
  document.getElementById('nav').innerHTML =
    item('inicio','Início','inicio') +
    `<div class="sb-sec">Frentes</div>` +
    FRENTES.map(f=>`<details class="sb-grupo ${f.piloto?'piloto':'futuro'}" ${f.piloto?'open':''}>
      <summary title="${f.nome}"><span class="sb-num">0${f.n}</span><span class="sb-gtxt">${f.nome}<small>${f.resp}</small></span>${f.piloto?'<span class="sb-selo">Piloto</span>':''}<span class="sb-chev">${ICS.chev}</span></summary>
      <div class="sb-itens">${f.itens.map(m=>item(m.id,m.nome,null,!m.ativo)).join('')}</div></details>`).join('') +
    `<div class="sb-sec">Transversal</div>` + TRANSVERSAL.map(t=>item(t.id,t.nome,t.ic)).join('');
}
function abrirMenu(){ document.body.classList.add('sb-aberto'); }
function fecharMenu(){ document.body.classList.remove('sb-aberto'); }
function alternarMenu(){
  const r=document.body.classList.toggle('sb-recolhido');
  try{ localStorage.setItem('sh_menu_recolhido', r?'1':'0'); }catch(e){}
}
try{ if(localStorage.getItem('sh_menu_recolhido')==='1') document.body.classList.add('sb-recolhido'); }catch(e){}

function renderFrentesHome(){
  document.getElementById('frentesHome').innerHTML = FRENTES.map(f=>{
    const ativos=f.itens.filter(m=>m.ativo).length;
    return `<div class="card frente ${f.piloto?'piloto':''}" data-ir="${f.itens[0].id}">
      <div class="topo"><span class="n">0${f.n}</span>${f.piloto?'<span class="tag t-validado">Piloto ativo</span>':ativos?'<span class="tag t-existe">Painéis conectados</span>':'<span class="tag t-dev">Em breve</span>'}</div>
      <h3>${f.nome}</h3><div class="resp">${f.resp}</div>
      <ul>${f.itens.map(m=>`<li class="${m.ativo?'on':''}">${m.nome}</li>`).join('')}</ul>
      <div style="font-size:10.5px;color:var(--muted);margin-top:auto;padding-top:4px">${ativos?`${ativos} de ${f.itens.length} módulos ativos`:`${f.itens.length} módulos previstos · mapeamento com a frente`}</div>
    </div>`;}).join('');
}

function renderModulo(m){
  const f=m.frente;
  // Conexões da frente a partir dos fluxos da rede (origem → destino · informação)
  const nomeNo = id => { const n=REDE_NOS.find(x=>x.id===id); return n ? (n.label || (APPS.find(a=>a.k===n.app)||{}).nome || id) : id; };
  const noDaFrente = {compras:'compras',estoques:'estoques',regulacao:'regulacao',contratos:'contratos',indicadores:'indicadores',orcamento:'dre'}[f.id];
  const conex=REDE_LIG.filter(l=>l[0]===noDaFrente||l[1]===noDaFrente).map(l=>[nomeNo(l[0]),'',l[2],nomeNo(l[1]),'']);
  document.getElementById('v-modulo').innerHTML = `
  <div class="cab-mod">
    <div><span class="eyebrow">Frente 0${f.n} · ${f.nome}</span><h1>${m.nome}</h1><p>${m.desc}</p></div>
    <div style="display:flex;flex-direction:column;align-items:flex-end;gap:10px">
      <span class="tag ${m.futuro?'t-proposto':'t-dev'}" style="background:#fff">${m.futuro?'Capacidade futura proposta':'Em breve · módulo a desenvolver'}</span>
      <div style="display:flex;gap:8px"><button class="btn btn-claro btn-sm" disabled title="Disponível após o desenvolvimento">Abrir app</button><button class="btn btn-claro btn-sm" disabled title="Disponível após o desenvolvimento">Exportar</button></div>
    </div>
  </div>
  <div class="mod-info">
    <div class="card"><h4>Responsáveis</h4><p><b>${f.resp}</b></p><p style="color:var(--muted);font-size:12px;margin-top:4px">Validam regras, dados e entregas da frente.</p></div>
    <div class="card"><h4>Sistemas e controles hoje</h4><div style="display:flex;flex-wrap:wrap;gap:6px">${m.sist.map(x=>`<span class="chip">${x}</span>`).join('')}</div><p style="color:var(--muted);font-size:12px;margin-top:8px">Continuam como referência dos registros sob sua responsabilidade.</p></div>
    <div class="card"><h4>Situação no Seeds Hub</h4><p>${m.futuro?'Proposta para fases futuras, depois do piloto.':'Mapeamento com a frente pendente. Entra após os resultados do piloto.'}</p></div>
  </div>
  ${m.painel?`<div class="card pn-ref" style="margin-top:16px"><div><b style="color:var(--verde-900)">Hoje acompanhado nos Painéis TV Algodão e Soja</b><div style="color:var(--muted);font-size:12.5px;margin-top:2px">Enquanto o módulo não entra no Hub, a rotina segue nos painéis mantidos pela frente.</div></div><a class="btn btn-verde btn-sm" href="#paineis">Ver painéis</a></div>`:''}
  <div class="previa">
    <div class="faixa-previa"><span>Prévia · disponível após o mapeamento com a frente</span></div>
    <div class="conteudo">
      <div class="grid g4">${m.kpis.map(k=>`<div class="card kpi"><div class="rot">${k}</div><div class="val num">—</div><div class="esq" style="width:60%;margin-top:8px"></div></div>`).join('')}</div>
      <div class="card" style="margin-top:16px;padding:8px 8px 14px">
        <table class="tabela"><thead><tr>${m.cols.map(c=>`<th>${c}</th>`).join('')}</tr></thead>
        <tbody>${[1,2,3,4,5].map(i=>`<tr>${m.cols.map((c,j)=>`<td><span class="esq" style="width:${40+((i*7+j*13)%50)}%"></span></td>`).join('')}</tr>`).join('')}</tbody></table>
      </div>
    </div>
  </div>
  <div class="grid g2" style="margin-top:16px">
    <div class="card"><h3 style="font-size:15px;color:var(--verde-900);margin-bottom:12px">Próximos passos</h3>
      <ol class="passos-mod"><li>Ouvir ${f.resp.split(' · ')[0]} e mapear a rotina e as informações que outras frentes consomem</li><li>Validar regras, fontes oficiais e responsáveis pela validação</li><li>Definir com a TI a integração com ${m.sist[0]} e o acesso pelo Hub</li><li>Priorizar a entrada após os resultados do piloto</li></ol></div>
    <div class="card"><h3 style="font-size:15px;color:var(--verde-900);margin-bottom:12px">Conexões previstas com outras frentes</h3>
      ${conex.length?conex.map(c=>`<div style="padding:8px 0;border-bottom:1px solid #EEF3F0;font-size:12.5px"><b>${c[0]} → ${c[3]}</b><div style="color:var(--muted)">${c[2]}</div></div>`).join(''):'<div class="vazio">Conexões a identificar no mapeamento da frente.</div>'}
    </div>
  </div>`;
}

function renderPaineis(){
  const esc = t => String(t).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
  document.getElementById('pnQtd').textContent = PAINEIS.length+' painéis em uso hoje';
  document.getElementById('pnGrid').innerHTML = PAINEIS.map(p=>`
    <div class="card pn-card">
      <div class="pn-tela" style="--pn-c:${p.cor}" aria-hidden="true">
        <span class="pn-tv">MODO TV</span>
        <div><div class="pn-ey" style="color:${p.cor}">${esc(p.cultura)}${p.safra?' · '+esc(p.safra):''}</div><div class="pn-tit">${esc(p.titulo)}</div></div>
        <div class="pn-mini"><i></i><i></i><i></i><i></i><i></i></div>
        <div class="pn-bars">${[60,85,40,95,70,55,90,35,75,65,80,50].map(h=>`<b style="height:${h}%"></b>`).join('')}</div>
      </div>
      <div class="pn-corpo">
        <p>${esc(p.d)}</p>
        <div class="pn-telas">${p.telas.map(t=>`<span class="chip">${esc(t)}</span>`).join('')}</div>
        <div class="pn-meta"><div><b>Dono</b>${esc(p.dono)}</div><div><b>Frente</b>${esc(p.frente)}</div><div><b>Base</b>${esc(p.base)}</div></div>
        <div class="pn-acoes">${p.url?`<a class="btn btn-verde" href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">Abrir painel ↗</a>`:`<span class="btn btn-linha" title="Endereço a configurar em PAINEIS">Endereço a configurar</span>`}<a class="btn btn-linha" href="#m-alocacao">Ver módulo de alocação</a></div>
      </div>
    </div>`).join('');
}

function renderCapex(){
  const cp=CAPEX.reduce((a,x)=>a+x.prev,0), cd=CAPEX.reduce((a,x)=>a+x.desemb,0), atras=CAPEX.filter(c=>c.status.startsWith('Atras')).length;
  document.getElementById('kpisCapex').innerHTML=`
    <div class="card kpi"><div class="rot">Previsto no cronograma</div><div class="val num">R$ ${fmt(cp)} mil</div><div class="det">${CAPEX.length} ordens de investimento</div></div>
    <div class="card kpi"><div class="rot">Desembolsado</div><div class="val num">R$ ${fmt(cd)} mil</div><div class="det">${fmt(cd/cp*100)}% executado</div><div class="barra"><i style="width:${cd/cp*100}%;background:var(--verde-700)"></i></div></div>
    <div class="card kpi"><div class="rot">A desembolsar</div><div class="val num">R$ ${fmt(cp-cd)} mil</div><div class="det">Até o fim da safra</div></div>
    <div class="card kpi"><div class="rot">Ordens atrasadas</div><div class="val num">${atras}</div><div class="det">Visíveis ao PDCA e ao agente</div></div>`;
  document.getElementById('tCapex').innerHTML = CAPEX.map(c=>`<tr><td>${c.nome}</td><td>${c.ordem}</td><td>${c.mes}</td><td class="r num">${fmt(c.prev)}</td><td class="r num">${fmt(c.desemb)}</td><td class="r num">${fmt(c.desemb/c.prev*100)}%</td>
    <td><span class="tag ${c.status.startsWith('Atras')?'t-depende':c.status==='Concluído'?'t-existe':'t-validado'}">${c.status}</span></td></tr>`).join('');
}

/* ============ NAVEGAÇÃO ============ */
function ir(v){
  if(!podeVer(v)){ toast('Seu perfil não tem acesso a este módulo.'); return; }
  location.hash = v;
}
const existeView = v => Boolean(document.getElementById('v-'+v) || MODULO_FUTURO[v]);
function mostrar(){
  let v = (location.hash||'#inicio').slice(1);
  if(!existeView(v) || !podeVer(v)){ v='inicio'; history.replaceState(null,'','#inicio'); }
  if(MODULO_FUTURO[v]) renderModulo(MODULO_FUTURO[v]);
  const alvo = MODULO_FUTURO[v] ? 'modulo' : v;
  document.querySelectorAll('.view').forEach(s=>s.classList.toggle('ativa', s.id==='v-'+alvo));
  document.querySelectorAll('#nav a[data-v]').forEach(a=>a.classList.toggle('ativo', a.dataset.v===v));
  document.querySelectorAll('#nav .sb-grupo').forEach(g=>{ if(g.querySelector('a.ativo')) g.open=true; });
  document.querySelectorAll('.subtabs button').forEach(b=>b.classList.toggle('on', b.dataset.go===v));
  fecharMenu();
  window.scrollTo({top:0});
}
document.getElementById('nav').addEventListener('click',e=>{
  if(e.target.closest('summary') && document.body.classList.contains('sb-recolhido')) alternarMenu(); // menu recolhido: abre ao clicar numa frente
  const a=e.target.closest('a[data-v]'); if(!a) return; e.preventDefault(); ir(a.dataset.v);
});
window.addEventListener('hashchange',mostrar);

function toast(msg){const t=document.getElementById('toast');t.innerHTML=msg;t.classList.add('on');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove('on'),3200);}
function agora(){const d=new Date();return d.toLocaleDateString('pt-BR',{day:'2-digit',month:'2-digit'})+' '+d.toLocaleTimeString('pt-BR',{hour:'2-digit',minute:'2-digit'});}
function registrar(m){state.log.unshift({t:agora(),m});renderLog();}

/* ============ ÍCONES ============ */
const IC = {
  plan:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M3 20h18"/><path d="M6 16V9"/><path d="M11 16V5"/><path d="M16 16v-5"/><path d="M20 16V8"/></svg>',
  pdca:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 4v5h-5"/><path d="M8 12l3 3 5-6"/></svg>',
  tasks:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="4" y="4" width="16" height="16" rx="3"/><path d="m8 12 3 3 5-6"/></svg>',
  capex:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M3 21h18"/><path d="M5 21V10l7-5 7 5v11"/><path d="M10 21v-6h4v6"/></svg>',
  dre:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M6 3h9l4 4v14H6z"/><path d="M9 12h7M9 16h7M9 8h4"/></svg>',
  ia:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/><circle cx="12" cy="12" r="5"/><path d="M10 12h4"/></svg>',
  reg:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/><path d="m10 14 2 2 4-4"/></svg>',
  contrato:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M8 13l3 3 7-7"/><path d="M3 12l4 4"/><path d="M14 6l2-2 5 5-2 2"/><path d="M3 8l5-5 3 3"/></svg>',
  bi:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="3" y="4" width="18" height="14" rx="2"/><path d="M7 14v-3M11 14V9M15 14v-5M19 14v-2"/><path d="M8 21h8"/></svg>',
  mercado:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M3 17l6-6 4 4 8-8"/><path d="M15 7h6v6"/></svg>',
  caixa:'<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M3 7l9-4 9 4-9 4z"/><path d="M3 7v10l9 4 9-4V7"/></svg>'
};

/* ============ RENDER: INÍCIO ============ */
const APPS = [
  {k:'planejamento',nome:'Planejamento de Sementes e Orçamentário',d:'Um app com dois módulos: cenários de produção e versões orçamentárias, com premissas registradas.',ic:IC.plan,tag:['t-dev','Em desenvolvimento'],ia:'ChatGPT',view:'plansem'},
  {k:'pdca',nome:'PDCA de Despesas',d:'Orçado × realizado, desvios e projeção de fechamento por CC.',ic:IC.pdca,tag:['t-dev','Em desenvolvimento'],ia:'Claude',view:'pdca'},
  {k:'tasks',nome:'Tasks of Seeds Production',d:'Ações com responsável, prazo e status ligados à decisão de origem.',ic:IC.tasks,tag:['t-dev','Em desenvolvimento'],ia:'Claude',view:'tasks'},
  {k:'capex',nome:'CAPEX',d:'Investimentos e cronograma de desembolsos. Referência: BI corporativo e SAP.',ic:IC.capex,tag:['t-existe','BI existe hoje'],view:'capex'},
  {k:'agente',nome:'Agente de desvios',d:'Reúne evidências e sugere hipóteses a verificar. A pessoa valida.',ic:IC.ia,tag:['t-proposto','Proposto'],view:'m-agente'},
  {k:'dre',nome:'DRE gerencial',d:'Projeção validada no PDCA subsidiando a linha de despesas, com versão e origem.',ic:IC.dre,tag:['t-proposto','Expansão'],futuro:1,view:'m-dre'},
  {k:'compras',nome:'Compras e Pagamentos',d:'Situação ponta a ponta da solicitação da fazenda ao pagamento.',ic:IC.caixa,tag:['t-dev','Em breve'],futuro:1,view:'m-solicitacoes'},
  {k:'estoques',nome:'Estoques e Expedição',d:'Inventário de TSI, alocação de lotes e programação de tratamento.',ic:IC.caixa,tag:['t-dev','Em breve'],futuro:1,view:'m-alocacao'},
  {k:'regulacao',nome:'Regulação e Suporte',d:'Peticionamentos SEI/MAPA, inscrição de campos, RENASEM e GRUs.',ic:IC.reg,tag:['t-dev','Em breve'],futuro:1,view:'m-sei'},
  {k:'contratos',nome:'Parcerias e Contratos',d:'Contratos com cooperados e parceiros de beneficiamento, volumes e vencimentos.',ic:IC.contrato,tag:['t-dev','Em breve'],futuro:1,view:'m-cooperados'},
  {k:'indicadores',nome:'Painéis da área',d:'Painéis TV de Algodão e Soja em uso hoje: alocação de lotes, TSI, estoque e destino dos pedidos.',ic:IC.bi,tag:['t-existe','2 painéis conectados'],view:'paineis'},
  {k:'mercado',nome:'Inteligência de Mercado',d:'Indexadores de contratos e demanda por cultura para apoiar o planejamento.',ic:IC.mercado,tag:['t-proposto','Futuro'],futuro:1,view:'m-mercado'}
];
function renderApps(){
  renderFrentesHome(); renderPaineis();
  document.getElementById('apps').innerHTML = APPS.map(a=>`
   <div class="card app ${a.futuro?'futuro':''}" ${a.view?`data-ir="${a.view}"`:''}>
     <div class="ico">${a.ic}</div><h3>${a.nome}</h3><p>${a.d}</p>
     <div class="rodape"><span class="tag ${a.tag[0]}">${a.tag[1]}</span>${a.ia?`<span class="chip">GitHub · ${a.ia}</span>`:''}</div>
   </div>`).join('');
}
const FLUXO = [
  {f:'Planejar',t:'Cenário',d:'Planejamento de Sementes cria ou revisa a versão',ic:IC.plan},
  {f:'Planejar',t:'Orçamento',d:'Incorpora a versão escolhida com premissas e impactos',ic:IC.dre},
  {f:'Planejar',t:'CAPEX',d:'Disponibiliza investimentos e cronograma',ic:IC.capex},
  {f:'Acompanhar',t:'PDCA',d:'Compara realizado com a referência e projeta o fechamento',ic:IC.pdca},
  {f:'Agir',t:'Hub',d:'Consulta o desvio, cruza com CAPEX e registra a decisão',ic:IC.ia},
  {f:'Agir',t:'Tasks',d:'Recebe a ação com dono e prazo e devolve o status',ic:IC.tasks}
];
function renderFluxo(){
  document.getElementById('fluxo').innerHTML = FLUXO.map(p=>`<div class="passo"><span class="fase">${p.f}</span><div class="bolha">${p.ic}</div><h5>${p.t}</h5><p>${p.d}</p></div>`).join('');
}
function renderHeroCiclo(){
  const decidiu = Object.keys(state.decididos).length>0;
  const etapas=[
    ['Cenário v3 criado no Planejamento',true],
    [`Orçamento usando ${state.versaoOrc}`, state.versaoOrc==='v3'],
    ['Fechamento Nov/26 carregado no PDCA',true],
    ['Decisão sobre desvio registrada',decidiu],
    ['Ação acompanhada no Tasks',decidiu]
  ];
  const el=document.getElementById('heroCiclo'); if(!el) return;
  el.innerHTML = etapas.map((e,i)=>`<li><span class="pt ${e[1]?'ok':''}">${e[1]?'✓':i+1}</span>${e[0]}</li>`).join('');
}
function renderAcoesHome(){
  const ab=state.tarefas.filter(x=>x.col!=='C');
  document.getElementById('acoesHome').innerHTML = ab.length? ab.map(t=>`
    <div style="display:flex;justify-content:space-between;gap:10px;padding:10px 0;border-bottom:1px solid #EEF3F0">
      <div><b style="font-size:13px;color:var(--verde-900)">${esc(t.tit)}</b><div style="font-size:11.5px;color:var(--muted)">${esc(t.resp)} · até ${esc(t.prazo)} · ${esc(t.origem)}</div></div>
      <span class="tag ${t.col==='A'?'t-proposto':'t-validado'}">${t.col==='A'?'A fazer':'Em andamento'}</span>
    </div>`).join('') : '<div class="vazio">Nenhuma ação em aberto.</div>';
}
function renderLog(){
  document.getElementById('logHome').innerHTML = state.log.slice(0,6).map(l=>`<li><time>${l.t}</time><span>${l.m}</span></li>`).join('');
}

/* ============ RENDER: PLANEJAMENTO (DUAS TELAS) ============ */
const UN = {sc:{nome:'sacas',curto:'sc',div:1},bg:{nome:'BG',curto:'BG',div:25}};
const conv = sc => sc/UN[state.un].div;               // sacas -> unidade ativa
const fmtVol = sc => fmt(conv(sc)/1000)+' mil '+UN[state.un].nome;
function agrupa(linhas,chave){const m={};linhas.forEach(r=>{m[r[chave]]=(m[r[chave]]||0)+r.sc;});return m;}
function setUn(u){ state.un=u; renderPlanSem(); renderPlanOrc(); }
document.querySelectorAll('.un-toggle button').forEach(b=>b.onclick=()=>setUn(b.dataset.un));
document.querySelectorAll('.subtabs button').forEach(b=>b.onclick=()=>ir(b.dataset.go));

// barras horizontais: itens [{label,a,b?}] · a = série principal, b = comparação
function barras(el,itens,opts){
  const max=Math.max(...itens.flatMap(i=>[i.a,i.b||0]))||1;
  document.getElementById(el).innerHTML = itens.map(i=>`
    <div class="barra-l">
      <span class="bl-rot">${i.label}</span>
      <div class="bl-trilha">
        <i class="bl-a" style="width:${i.a/max*100}%" data-tip="${i.label}|${opts.sa}: ${opts.f(i.a)}${i.b!=null?'|'+opts.sb+': '+opts.f(i.b):''}"></i>
        ${i.b!=null?`<i class="bl-b" style="width:${i.b/max*100}%" data-tip="${i.label}|${opts.sa}: ${opts.f(i.a)}|${opts.sb}: ${opts.f(i.b)}"></i>`:''}
      </div>
      <span class="bl-val num">${opts.f(i.a)}${i.b!=null?`<small class="delta-neu">${Math.abs(i.a-i.b)<0.005?'sem variação':(i.a>i.b?'▲ +':'▼ ')+fmt((i.a-i.b)/i.b*100)+'%'}</small>`:''}</span>
    </div>`).join('');
}
const vizTip=document.createElement('div'); vizTip.className='viz-tip'; document.body.appendChild(vizTip);
document.addEventListener('mousemove',e=>{
  const t=e.target.closest('[data-tip]');
  if(!t){vizTip.style.opacity=0;return;}
  const [h,...ls]=t.dataset.tip.split('|');
  vizTip.innerHTML=`<b>${h}</b>${ls.map(l=>`<div>${l}</div>`).join('')}`;
  vizTip.style.opacity=1; vizTip.style.left=(e.clientX+14)+'px'; vizTip.style.top=(e.clientY+14)+'px';
});

function marcarUn(){ document.querySelectorAll('.un-toggle button').forEach(b=>b.classList.toggle('on',b.dataset.un===state.un)); }

function renderPlanSem(){
  marcarUn();
  const v=state.versaoSem, vo=state.versaoOrc;
  const sel=document.getElementById('selVerSem');
  sel.innerHTML=VERSOES.map(x=>`<option value="${x.v}" ${x.v===v?'selected':''}>Versão ${x.v} · ${x.nome}</option>`).join('');
  sel.onchange=()=>{state.versaoSem=sel.value;renderPlanSem();};
  document.getElementById('cmpSem').innerHTML=`Comparando com <span class="tag t-validado">${vo} · no Orçamento</span>`;
  const L=linhasVersao(v), LO=linhasVersao(vo);
  const sc=L.reduce((a,r)=>a+r.sc,0), scO=LO.reduce((a,r)=>a+r.sc,0);
  const area=L.reduce((a,r)=>a+r.area,0), areaO=LO.reduce((a,r)=>a+r.area,0);
  const d=(x,y)=>`<span class="delta-neu">${Math.abs(x-y)<0.005?'sem variação vs. '+vo:(x>y?'▲ +':'▼ ')+fmt((x-y)/y*100)+'% vs. '+vo}</span>`;
  const u=UN[state.un].nome;
  document.getElementById('kpisSem').innerHTML=`
    <div class="card kpi"><div class="rot">Volume total</div><div class="val num">${fmtVol(sc)}</div><div class="det">${d(sc,scO)}</div></div>
    <div class="card kpi"><div class="rot">Área de produção</div><div class="val num">${fmt(area)} ha</div><div class="det">${d(area,areaO)}</div></div>
    <div class="card kpi"><div class="rot">Produtividade média</div><div class="val num">${fmt(conv(sc)/area)} ${u}/ha</div><div class="det">Volume ÷ área</div></div>
    <div class="card kpi"><div class="rot">Abrangência</div><div class="val num">${new Set(L.map(r=>r.cult)).size} cultivares</div><div class="det">${new Set(L.map(r=>r.faz)).size} fazendas · ${new Set(L.map(r=>r.ind)).size} indústrias</div></div>`;
  const fv=x=>fmt(conv(x)/1000)+' mil';
  const gC=agrupa(L,'cult'), gCO=agrupa(LO,'cult');
  document.getElementById('legCult').innerHTML=`<span><i class="sw sw-a"></i>Versão ${v}</span><span><i class="sw sw-b"></i>${vo} · Orçamento</span><span class="chip">mil ${u}</span>`;
  barras('gCult',Object.keys(gC).map(k=>({label:k,a:gC[k],b:gCO[k]})),{f:fv,sa:'Versão '+v,sb:vo+' · Orçamento'});
  const gF=agrupa(L,'faz'), gI=agrupa(L,'ind');
  barras('gFaz',Object.keys(gF).sort().map(k=>({label:k,a:gF[k]})),{f:x=>fmt(conv(x)/1000)+' mil '+u,sa:'Versão '+v});
  barras('gInd',Object.keys(gI).sort((a,b)=>gI[b]-gI[a]).map(k=>({label:k,a:gI[k]})),{f:x=>fmt(conv(x)/1000)+' mil '+u,sa:'Versão '+v});
  document.getElementById('versoesSem').innerHTML=VERSOES.map(x=>`
    <div class="versao ${x.v===v?'sel':''}" style="cursor:pointer" data-acao="versao-sem" data-v="${x.v}">
      <div class="v">${x.v}</div><div style="flex:1"><b style="font-size:13px">${x.nome}</b>
      <div style="font-size:11.5px;color:var(--muted)">${x.data} · ${x.autor}</div><div style="font-size:12px;margin-top:3px">${x.desc}</div>
      <div style="margin-top:6px;display:flex;gap:6px;flex-wrap:wrap">${state.publicadas.has(x.v)?'<span class="tag t-existe">Disponível ao Orçamento</span>':'<span class="tag t-proposto">Em revisão</span>'}${x.v===vo?'<span class="tag t-validado">No Orçamento</span>':''}</div></div></div>`).join('');
  const bp=document.getElementById('btnPublicar'); const pub=state.publicadas.has(v);
  bp.disabled=pub||!podeEditar('plansem'); bp.textContent= !podeEditar('plansem')?'Seu perfil não pode disponibilizar versões': pub?`Versão ${v} já disponível ao Orçamento`:`Disponibilizar versão ${v} ao Orçamento`;
  bp.onclick=async()=>{ if(!await operar({modulo:'plansem',tipo:'operacao',descricao:`Disponibilizou a versão ${v} ao Orçamento · ${fmtVol(sc)}`})) return; state.publicadas.add(v); registrar(`<b>Planejamento de Sementes</b> disponibilizou a versão ${v} ao Orçamento · ${fmtVol(sc)}`); toast(`Versão <b>${v}</b> disponível ao Orçamento`); renderPlanSem(); renderPlanOrc();};
  document.getElementById('thProd').textContent=`Produtiv. (${u}/ha)`;
  document.getElementById('thVol').textContent=`Volume (mil ${u})`;
  document.getElementById('detNota').textContent=`Versão ${v} · ${L.length} combinações cultivar × fazenda × indústria`;
  document.getElementById('tSem').innerHTML=L.map((r,i)=>{const o=LO[i].sc, dd=(r.sc-o)/o*100;
    return `<tr><td>${r.cult}</td><td>${r.faz}</td><td>${r.ind}</td><td class="r num">${fmt(r.area)}</td><td class="r num">${fmt(conv(r.prod))}</td><td class="r num">${fmt(conv(r.sc)/1000)}</td>
    <td class="r num delta-neu">${Math.abs(dd)<0.005?'—':(dd>0?'▲ +':'▼ ')+fmt(dd)+'%'}</td></tr>`;}).join('')
    + `<tr><td colspan="3"><b>Total</b></td><td class="r num"><b>${fmt(area)}</b></td><td class="r num"><b>${fmt(conv(sc)/area)}</b></td><td class="r num"><b>${fmt(conv(sc)/1000)}</b></td><td class="r num"><b>${d(sc,scO).replace(/ vs\. v\d/,'')}</b></td></tr>`;
}

function orcamento(v){
  const sc=linhasVersao(v).reduce((a,r)=>a+r.sc,0);
  const linhas=CUSTOS.map(c=>({...c,total: c.tipo==='var'? sc*c.v/1000 : c.v}));
  const variavel=linhas.filter(l=>l.tipo==='var').reduce((a,l)=>a+l.total,0);
  const fixo=linhas.filter(l=>l.tipo==='fix').reduce((a,l)=>a+l.total,0);
  const unitVar=CUSTOS.filter(c=>c.tipo==='var').reduce((a,c)=>a+c.v,0);
  return {sc,linhas,variavel,fixo,total:variavel+fixo,unitVar};
}
function renderPlanOrc(){
  marcarUn();
  if(!state.publicadas.has(state.versaoSel)) state.versaoSel=state.versaoOrc;
  const v=state.versaoSel, vo=state.versaoOrc, u=UN[state.un].nome, div=UN[state.un].div;
  const sel=document.getElementById('selVerOrc');
  sel.innerHTML=VERSOES.filter(x=>state.publicadas.has(x.v)).map(x=>`<option value="${x.v}" ${x.v===v?'selected':''}>Analisar versão ${x.v} · ${x.nome}</option>`).join('');
  sel.onchange=()=>{state.versaoSel=sel.value;renderPlanOrc();};
  const pend=VERSOES.filter(x=>!state.publicadas.has(x.v)).map(x=>x.v);
  document.getElementById('cmpOrc').innerHTML=`Versão no Orçamento <span class="tag t-validado">${vo}</span>${pend.length?` · <span class="tag t-proposto">${pend.join(', ')} em revisão no Planejamento de Sementes</span>`:''}`;
  const A=orcamento(vo), B=orcamento(v);
  const d=(x,y)=>`<span class="${x>y?'delta-up':x<y?'delta-down':''}">${Math.abs(x-y)<0.005?'sem variação':(x>y?'+':'')+fmt((x-y)/y*100)+'% vs. '+vo}</span>`;
  const cu=x=>x.total*1000/(x.sc/div);
  document.getElementById('kpisOrc').innerHTML=`
    <div class="card kpi"><div class="rot">Orçamento total · safra</div><div class="val num">R$ ${fmt(B.total)} mil</div><div class="det">${d(B.total,A.total)}</div></div>
    <div class="card kpi"><div class="rot">Custos variáveis</div><div class="val num">R$ ${fmt(B.variavel)} mil</div><div class="det">${fmtVol(B.sc)} · ${d(B.variavel,A.variavel)}</div></div>
    <div class="card kpi"><div class="rot">Custos fixos</div><div class="val num">R$ ${fmt(B.fixo)} mil</div><div class="det">Independem do volume</div></div>
    <div class="card kpi"><div class="rot">Custo unitário</div><div class="val num">R$ ${fmt(cu(B))}/${u==='sacas'?'saca':'BG'}</div><div class="det">${d(cu(B),cu(A))}</div></div>`;
  document.getElementById('thPrem').textContent=`Premissa`;
  document.getElementById('thOrcA').textContent=`${vo} · Orçamento`;
  document.getElementById('thOrcB').textContent=`${v} · em análise`;
  const lin=(l,i)=>{const a=A.linhas[i].total,b=l.total,dv=b-a;
    return `<tr><td>${l.l}</td><td><span class="chip">${l.tipo==='var'?'Variável':'Fixo'}</span></td>
    <td class="r num" style="white-space:nowrap">${l.tipo==='var'?'R$ '+fmt(l.v*div)+'/'+(u==='sacas'?'saca':'BG'):'R$ '+fmt(l.v)+' mil'}</td>
    <td class="r num">${fmt(a)}</td><td class="r num">${fmt(b)}</td>
    <td class="r num ${dv>0.005?'delta-up':dv<-0.005?'delta-down':''}">${Math.abs(dv)<0.005?'—':(dv>0?'+':'')+fmt(dv)}</td></tr>`;};
  document.getElementById('tOrc').innerHTML = B.linhas.map(lin).join('')
    + `<tr><td colspan="3"><b>Total</b></td><td class="r num"><b>${fmt(A.total)}</b></td><td class="r num"><b>${fmt(B.total)}</b></td><td class="r num"><b class="${B.total>A.total?'delta-up':B.total<A.total?'delta-down':''}">${Math.abs(B.total-A.total)<0.005?'—':(B.total>A.total?'+':'')+fmt(B.total-A.total)}</b></td></tr>`;
  const dsc=B.sc-A.sc;
  document.getElementById('impacto').innerHTML=`
    <div class="mini" style="grid-template-columns:1fr 1fr">
      <div><span>Volume ${vo} · Orçamento</span><b class="num">${fmtVol(A.sc)}</b></div>
      <div><span>Volume ${v} · em análise</span><b class="num">${fmtVol(B.sc)}</b></div>
      <div><span>Variação de volume</span><b class="num ${dsc>0?'delta-up':dsc<0?'delta-down':''}">${dsc>0?'+':''}${fmt(conv(dsc)/1000)} mil ${u}</b></div>
      <div><span>Impacto no orçamento</span><b class="num">R$ ${dsc>0?'+':''}${fmt(B.total-A.total)} mil</b></div>
    </div>
    <p class="aviso">Impacto = variação de volume × custo variável de R$ ${fmt(B.unitVar*div)}/${u==='sacas'?'saca':'BG'}. Custos fixos não mudam com a revisão.</p>`;
  const bi=document.getElementById('btnIncorporar'); bi.disabled = v===vo||!podeEditar('planorc');
  bi.textContent = !podeEditar('planorc') ? 'Seu perfil não pode incorporar versões' : v===vo ? `Versão ${v} já está no Orçamento` : `Incorporar versão ${v} ao Orçamento`;
  bi.onclick=async()=>{ if(!await operar({modulo:'planorc',tipo:'operacao',descricao:`Incorporou a versão ${v} ao Orçamento (antes ${vo}) · R$ ${fmt(B.total)} mil`})) return; const ant=state.versaoOrc; state.versaoOrc=v;
    registrar(`<b>Planejamento Orçamentário</b> incorporou a versão ${v} (antes ${ant}) · orçamento R$ ${fmt(B.total)} mil · ${esc(SESSAO.nome)}`);
    renderPlanSem(); renderPlanOrc(); renderHeroCiclo(); toast(`Versão <b>${v}</b> incorporada ao Orçamento`); };
  // distribuição mensal (versão em análise)
  const mes=MESES.map((m,i)=>({m,var:B.variavel*PESO_VAR[i],fix:B.fixo/12}));
  const mx=Math.max(...mes.map(x=>x.var+x.fix));
  document.getElementById('chipMes').textContent=`R$ mil · versão ${v}`;
  document.getElementById('gMes').innerHTML=`<div class="colunas">${mes.map(x=>{const t=x.var+x.fix;
    return `<div class="col" data-tip="${x.m}|Total: R$ ${fmt(t)} mil|Variável: R$ ${fmt(x.var)} mil|Fixo: R$ ${fmt(x.fix)} mil"><span class="col-v num">${t>=mx*.999?fmt(t):''}</span><i style="height:${t/mx*100}%"></i><span class="col-r">${x.m.slice(0,3)}</span></div>`;}).join('')}</div>
    <p class="aviso">Variáveis distribuídos pela sazonalidade do beneficiamento (hipótese a validar); fixos em doze parcelas iguais.</p>`;
  document.getElementById('memorial').innerHTML=`
    <li><b>Volume (sacas)</b> = Área (ha) × Produtividade (sacas/ha)</li>
    <li><b>Volume (BG)</b> = Volume (sacas) ÷ 25</li>
    <li><b>Custo variável</b> = Volume (sacas) × Σ premissas (R$/saca) ÷ 1.000 = ${fmt(B.sc)} × ${fmt(B.unitVar)} ÷ 1.000 = R$ ${fmt(B.variavel)} mil</li>
    <li><b>Orçamento total</b> = Variável + Fixos = ${fmt(B.variavel)} + ${fmt(B.fixo)} = R$ ${fmt(B.total)} mil</li>
    <li><b>Custo unitário</b> = Orçamento × 1.000 ÷ Volume na unidade = R$ ${fmt(cu(B))}/${u==='sacas'?'saca':'BG'}</li>
    <li>Sem arredondamento intermediário; exibição com 2 casas. Fontes: versão ${v} do Planejamento de Sementes e premissas de custo (hipóteses).</li>`;
  document.getElementById('capex').innerHTML = CAPEX.map(c=>`<tr><td>${c.nome}</td><td>${c.ordem}</td><td>${c.mes}</td><td class="r num">${fmt(c.prev)}</td><td class="r num">${fmt(c.desemb)}</td>
    <td><span class="tag ${c.status.startsWith('Atras')?'t-depende':c.status==='Concluído'?'t-existe':'t-validado'}">${c.status}</span></td></tr>`).join('');
}

/* ============ RENDER: PDCA ============ */
const fmtR = v => (v<0 ? '-'+fmtR(-v) : v>=1e6 ? 'R$ '+fmt(v/1e6)+' mi' : 'R$ '+fmt(v/1e3)+' mil');
const fmtEixo = v => (v>=1e6 ? fmt(v/1e6).replace(',00','')+' mi' : v>=1e3 ? Math.round(v/1e3)+' mil' : '0');
const somaArr = a => a.reduce((x,y)=>x+y,0);
const pdcaSel = { cc:'', meses:new Set() };
// Projeção = realizado dos meses fechados + orçado dos meses a realizar × ritmo da conta (realizado ÷ orçado acumulado).
function seriePdca(linhas){
  const n=PDCA_MESES.length, F=PDCA_FECHADOS, orc=Array(n).fill(0), real=Array(F).fill(0), proj=Array(n).fill(0);
  linhas.forEach(l=>{
    const oAc=somaArr(l.orc.slice(0,F)), rAc=somaArr(l.real), ritmo=oAc?rAc/oAc:1;
    l.orc.forEach((v,i)=>{ orc[i]+=v; proj[i]+= i<F ? (l.real[i]||0) : v*ritmo; });
    l.real.forEach((v,i)=>{ real[i]+=v; });
  });
  return {orc,real,proj};
}
const linhasPdca = () => PDCA.filter(l=>!pdcaSel.cc || l.cc===pdcaSel.cc);
const deltaHtml = (x,ref,txt) => { const d=ref?(x-ref)/ref*100:0; return `<small class="${d>0.005?'delta-up':d<-0.005?'delta-down':''}">${d>0?'+':''}${fmt(d)}% ${txt}</small>`; };

function renderPDCA(){
  const ccs=[...new Set(PDCA.map(l=>l.cc))].sort();
  if(pdcaSel.cc && !ccs.includes(pdcaSel.cc)) pdcaSel.cc='';
  const box=document.getElementById('pdcaCC');
  box.innerHTML=['',...ccs].map(c=>`<button type="button" data-cc="${c}" class="${pdcaSel.cc===c?'on':''}">${c?'CC '+c:'Total'}</button>`).join('');
  box.querySelectorAll('button').forEach(b=>b.addEventListener('click',()=>{ pdcaSel.cc=b.dataset.cc; renderPDCA(); }));
  const F=PDCA_FECHADOS, ult=PDCA_MESES[F-1];
  document.getElementById('pdcaRef').textContent=`Safra ${PDCA_MESES[0]} a ${PDCA_MESES[PDCA_MESES.length-1]} · meses fechados até ${ult} · ${pdcaSel.cc?'CC '+pdcaSel.cc:'Total'+(ccs.length?' ('+ccs.map(c=>'CC '+c).join(' + ')+')':'')} · dados fictícios`;
  const L=linhasPdca();
  if(!L.length){
    document.getElementById('pdcaMacro').innerHTML='<div class="vazio" style="grid-column:1/-1">Nenhum centro de custo no seu escopo de acesso.</div>';
    ['gCurva','gMesPdca','tContas','pdcaMeses'].forEach(id=>document.getElementById(id).innerHTML='');
    return;
  }
  // Macro: total, operacional e pessoal
  document.getElementById('pdcaMacro').innerHTML=[['Orçamento total',null],['Orçamento operacional','operacional'],['Orçamento pessoal','pessoal']].map(([nome,tipo],i)=>{
    const sr=seriePdca(L.filter(l=>!tipo||l.tipo===tipo));
    const safra=somaArr(sr.orc), oAc=somaArr(sr.orc.slice(0,F)), rAc=somaArr(sr.real), proj=somaArr(sr.proj);
    return `<div class="card kpi macro-pdca ${i===0?'destaque':''}">
      <div class="rot">${nome}</div><div class="val num">${fmtR(safra)}</div><div class="det">Orçado da safra</div>
      <div class="mp-linhas">
        <div><span>Realizado até ${ult}</span><b class="num">${fmtR(rAc)}</b>${deltaHtml(rAc,oAc,'vs. orçado')}</div>
        <div><span>Projeção de fechamento</span><b class="num">${fmtR(proj)}</b>${deltaHtml(proj,safra,'vs. safra')}</div>
      </div>
      <div class="barra"><i style="width:${safra?Math.min(100,rAc/safra*100):0}%;background:${i===2?'var(--info)':i===1?'var(--ouro)':'var(--verde-700)'}"></i></div>
      <div class="det" style="margin-top:6px">${fmt(safra?rAc/safra*100:0)}% da safra realizado</div></div>`;}).join('');
  desenharPdca();
  renderTabelaContas();
}

function desenharPdca(){ desenharCurva(); desenharMeses(); }

function desenharCurva(){
  const el=document.getElementById('gCurva'), W=el.clientWidth; if(!W) return;
  const H=300, pl=56, pr=Math.min(170,W*0.22), pt=18, pb=34, n=PDCA_MESES.length, F=PDCA_FECHADOS;
  const sr=seriePdca(linhasPdca()); if(!sr.orc.length) return;
  const acum=a=>a.reduce((r,v,i)=>(r.push((r[i-1]||0)+v),r),[]);
  const oA=acum(sr.orc), rA=acum(sr.real), pA=acum(sr.proj);
  const maxY=Math.max(oA[n-1],pA[n-1])*1.08||1;
  const x=i=>pl+i*(W-pl-pr)/(n-1), y=v=>pt+(H-pt-pb)*(1-v/maxY);
  const passo=[1e5,2e5,5e5,1e6,2e6,2.5e6,5e6,1e7].find(p=>maxY/p<=6)||1e7;
  let g='';
  for(let v=0; v<=maxY; v+=passo) g+=`<line x1="${pl}" x2="${W-pr}" y1="${y(v)}" y2="${y(v)}" stroke="#E6EDE9"/><text x="${pl-8}" y="${y(v)+4}" text-anchor="end" font-size="11" fill="#5E6B66">${fmtEixo(v)}</text>`;
  PDCA_MESES.forEach((m,i)=>{ g+=`<text x="${x(i)}" y="${H-10}" text-anchor="middle" font-size="11" fill="${i<F?'#1B2420':'#5E6B66'}" font-weight="${i<F?700:400}">${m}</text>`; });
  g+=`<line x1="${x(F-1)}" x2="${x(F-1)}" y1="${pt}" y2="${H-pb}" stroke="#9AA8A1" stroke-dasharray="3 4"/>`;
  const pts=(arr,ini=0)=>arr.map((v,i)=>`${x(i+ini)},${y(v)}`).join(' ');
  g+=`<polygon points="${x(0)},${y(0)} ${pts(rA)} ${x(F-1)},${y(0)}" fill="rgba(46,125,79,.12)"/>`;
  g+=`<polyline points="${pts(oA)}" fill="none" stroke="#5E6B66" stroke-width="2"/>`;
  g+=`<polyline points="${pts(pA.slice(F-1),F-1)}" fill="none" stroke="#2E7D4F" stroke-width="2" stroke-dasharray="6 5"/>`;
  g+=`<polyline points="${pts(rA)}" fill="none" stroke="#2E7D4F" stroke-width="2.5"/>`;
  const fimO=y(oA[n-1]), fimP=y(pA[n-1]); let lo=fimO-8, lp=fimP+16; if(Math.abs(lp-lo)<18){ if(fimP>=fimO){lp=lo+18;}else{lo=lp+18;} }
  g+=`<circle cx="${x(n-1)}" cy="${fimO}" r="4.5" fill="#5E6B66" stroke="#fff" stroke-width="2"/><circle cx="${x(n-1)}" cy="${fimP}" r="4.5" fill="#2E7D4F" stroke="#fff" stroke-width="2"/>`;
  g+=`<text x="${x(n-1)+10}" y="${lo}" font-size="12" font-weight="700" fill="#1B2420">Orçado ${fmtR(oA[n-1])}</text>`;
  g+=`<text x="${x(n-1)+10}" y="${lp}" font-size="12" font-weight="700" fill="#2E7D4F">Projeção ${fmtR(pA[n-1])}</text>`;
  g+=`<circle cx="${x(F-1)}" cy="${y(rA[F-1])}" r="5" fill="#2E7D4F" stroke="#fff" stroke-width="2"/><text x="${x(F-1)+10}" y="${y(rA[F-1])+18}" font-size="12" font-weight="700" fill="#1B2420">Realizado ${fmtR(rA[F-1])}</text>`;
  const cw=(W-pl-pr)/(n-1);
  PDCA_MESES.forEach((m,i)=>{
    const tip=`${m}|Orçado acumulado: ${fmtR(oA[i])}|${i<F?'Realizado acumulado: '+fmtR(rA[i]):'Projeção acumulada: '+fmtR(pA[i])}`;
    g+=`<g class="col"><line class="cross" x1="${x(i)}" x2="${x(i)}" y1="${pt}" y2="${H-pb}" stroke="#BB8940" stroke-width="1.5"/><rect x="${x(i)-cw/2}" y="${pt}" width="${cw}" height="${H-pt-pb}" fill="transparent" data-tip="${tip}"/></g>`;
  });
  el.innerHTML=`<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Curva acumulada de orçado, realizado e projeção">${g}</svg>`;
}

function desenharMeses(){
  const el=document.getElementById('gMesPdca'), W=el.clientWidth; if(!W) return;
  const H=280, pl=56, pr=12, pt=34, pb=34, n=PDCA_MESES.length, F=PDCA_FECHADOS;
  const sr=seriePdca(linhasPdca());
  const maxY=Math.max(...sr.orc, ...sr.real)*1.12||1;
  const gw=(W-pl-pr)/n, y=v=>pt+(H-pt-pb)*(1-v/maxY), bw=Math.max(6,Math.min(26,gw*0.3));
  const passo=[5e4,1e5,2e5,2.5e5,5e5,1e6,2e6].find(p=>maxY/p<=5)||2e6;
  let g='';
  for(let v=0; v<=maxY; v+=passo) g+=`<line x1="${pl}" x2="${W-pr}" y1="${y(v)}" y2="${y(v)}" stroke="#EEF3F0"/><text x="${pl-8}" y="${y(v)+4}" text-anchor="end" font-size="11" fill="#5E6B66">${fmtEixo(v)}</text>`;
  PDCA_MESES.forEach((m,i)=>{
    const cx=pl+gw*i+gw/2, sel=pdcaSel.meses.has(i);
    if(i<F){
      const o=sr.orc[i], r=sr.real[i], d=o?(r-o)/o*100:0, acima=r>o;
      g+=`<g class="mes-g" data-mes="${i}" data-tip="${m}|Orçado: ${fmtR(o)}|Realizado: ${fmtR(r)}|Desvio: ${d>0?'+':''}${fmt(d)}%">
        <rect class="fundo" x="${pl+gw*i+2}" y="${pt-26}" width="${gw-4}" height="${H-pt-pb+26}" rx="10" fill="${sel?'#FBF5DF':'transparent'}" ${sel?'stroke="#BB8940"':''}/>
        <rect x="${cx-bw-1}" y="${y(o)}" width="${bw}" height="${H-pb-y(o)}" rx="4" fill="#B9C5BF"/>
        <rect x="${cx+1}" y="${y(r)}" width="${bw}" height="${H-pb-y(r)}" rx="4" fill="${acima?'#B5502E':'#2E7D4F'}"/>
        <text x="${cx}" y="${Math.min(y(o),y(r))-8}" text-anchor="middle" font-size="11.5" font-weight="700" fill="${acima?'#A63A2B':'#1B2420'}">${d>0?'+':''}${fmt(d)}%</text></g>`;
    } else {
      g+=`<rect x="${cx-bw/2}" y="${y(sr.orc[i])}" width="${bw}" height="${H-pb-y(sr.orc[i])}" rx="4" fill="#E3E9E5" stroke="#C9D3CE" data-tip="${m}|Orçado: ${fmtR(sr.orc[i])}|Mês a realizar"/>`;
    }
    g+=`<text x="${cx}" y="${H-10}" text-anchor="middle" font-size="11" fill="${i<F?'#1B2420':'#5E6B66'}" font-weight="${i<F?700:400}">${m}</text>`;
  });
  const xd=pl+gw*F;
  g+=`<line x1="${xd}" x2="${xd}" y1="${pt-26}" y2="${H-pb}" stroke="#9AA8A1" stroke-dasharray="3 4"/><text x="${xd+8}" y="${pt-12}" font-size="11.5" font-weight="600" fill="#1B2420">Meses a realizar →</text>`;
  el.innerHTML=`<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Orçado e realizado por mês">${g}</svg>`;
  el.querySelectorAll('[data-mes]').forEach(gm=>gm.addEventListener('click',()=>alternarMesPdca(+gm.dataset.mes)));
}

function alternarMesPdca(i){
  if(i>=PDCA_FECHADOS) return;
  if(pdcaSel.meses.has(i)) pdcaSel.meses.delete(i); else pdcaSel.meses.add(i);
  desenharMeses(); renderTabelaContas();
}

function renderTabelaContas(){
  const F=PDCA_FECHADOS, sel=[...pdcaSel.meses].sort((a,b)=>a-b), meses=sel.length?sel:[...Array(F).keys()];
  const chips=document.getElementById('pdcaMeses');
  chips.innerHTML=`<button type="button" data-m="todos" class="${sel.length?'':'on'}">Acumulado (${PDCA_MESES[0]} a ${PDCA_MESES[F-1]})</button>`+
    PDCA_MESES.map((m,i)=>`<button type="button" data-m="${i}" class="${pdcaSel.meses.has(i)?'on':''}" ${i>=F?'disabled title="Mês a realizar"':''}>${m}</button>`).join('');
  chips.querySelectorAll('button:not([disabled])').forEach(b=>b.addEventListener('click',()=>{
    if(b.dataset.m==='todos'){ pdcaSel.meses.clear(); desenharMeses(); renderTabelaContas(); } else alternarMesPdca(+b.dataset.m);
  }));
  document.getElementById('pdcaPeriodo').textContent=`Período: ${meses.map(i=>PDCA_MESES[i]).join(' + ')} · ${pdcaSel.cc?'CC '+pdcaSel.cc:'Total'} · selecione um ou mais meses`;
  const porConta={};
  linhasPdca().forEach(l=>{
    const c=porConta[l.cod]||(porConta[l.cod]={cod:l.cod,conta:l.conta,tipo:l.tipo,o:0,r:0});
    meses.forEach(i=>{ c.o+=l.orc[i]; c.r+=l.real[i]||0; });
  });
  const lista=Object.values(porConta).sort((a,b)=>b.r-a.r), totR=somaArr(lista.map(c=>c.r)), totO=somaArr(lista.map(c=>c.o));
  const linha=(c,tot)=>{ const d=c.r-c.o, dp=c.o?d/c.o*100:0, part=totR?c.r/totR*100:0;
    return `<tr><td>${tot?'<b>Total</b>':`<span class="cod">${c.cod}</span>${c.conta}`}</td><td>${tot?'':`<span class="chip">${c.tipo==='pessoal'?'Pessoal':'Operacional'}</span>`}</td>
      <td class="r num">${fmtR(c.o)}</td><td class="r num">${fmtR(c.r)}</td>
      <td class="r num ${d>0.5?'delta-up':d<-0.5?'delta-down':''}">${d>0?'+':''}${fmtR(d)}</td><td class="r num ${d>0.5?'delta-up':d<-0.5?'delta-down':''}">${dp>0?'+':''}${fmt(dp)}%</td>
      <td>${tot?'':`<div class="part"><div class="trilha"><i style="width:${part}%"></i></div><span>${fmt(part)}%</span></div>`}</td></tr>`; };
  document.getElementById('tContas').innerHTML=lista.map(c=>linha(c,false)).join('')+linha({o:totO,r:totR},true);
}
const roPdca=new ResizeObserver(()=>desenharPdca());
roPdca.observe(document.getElementById('gCurva')); roPdca.observe(document.getElementById('gMesPdca'));

function fecharPainel(){document.getElementById('painel').classList.remove('aberto');document.getElementById('veu').classList.remove('on');}

/* ============ RENDER: TASKS ============ */
function renderTasks(){
  const col={A:'kA',B:'kB',C:'kC'};
  Object.entries(col).forEach(([k,el])=>{
    const ts=state.tarefas.filter(t=>t.col===k);
    document.getElementById('c'+k).textContent=ts.length;
    document.getElementById(el).innerHTML = ts.length? ts.map(t=>`
      <div class="tarefa ${t.nova?'nova':''}">
        <h5>${esc(t.tit)}</h5>
        <div class="meta"><span>👤 ${esc(t.resp)}</span><span>📅 ${esc(t.prazo)}</span></div>
        <div class="origem">↳ ${esc(t.origem)}${t.decisao?' · '+esc(t.decisao):''}</div>
        <div class="acoes">
          ${!podeEditar('tasks')?'':k!=='A'?`<button class="btn btn-linha btn-sm" data-acao="mover" data-id="${t.id}" data-dir="-1">←</button>`:''}
          ${!podeEditar('tasks')?'':k!=='C'?`<button class="btn btn-verde btn-sm" data-acao="mover" data-id="${t.id}" data-dir="1">${k==='A'?'Iniciar':'Concluir'} →</button>`:''}
        </div>
      </div>`).join('') : '<div class="vazio">Sem tarefas</div>';
  });
  state.tarefas.forEach(t=>delete t.nova);
}
async function mover(id,dir){
  const ord=['A','B','C'], t=state.tarefas.find(x=>x.id===id);
  const nomes={A:'A fazer',B:'Em andamento',C:'Concluído'};
  const destino=ord[ord.indexOf(t.col)+dir]; if(!destino) return;
  if(!await operar({modulo:'tasks',tipo:'operacao',descricao:`Status "${nomes[destino]}" · ${t.tit.slice(0,150)}`})) return;
  t.col=destino;
  registrar(`<b>Tasks</b> devolveu status "${nomes[t.col]}" · ${esc(t.tit)}`);
  renderTudo();
}

/* ============ RENDER: MAPA ============ */
const MACROS = [
  {n:1,t:'Compras e Pagamentos',r:'Gabriela Kulman · Bianca Polesello',s:['Power Apps','Microsoft Lists','SAP'],d:'Da solicitação da fazenda à entrega ou ao pagamento do fornecedor.',tag:['t-proposto','Oportunidade a validar']},
  {n:2,t:'Estoques e Expedição',r:'Guilherme Nunes · Gabriela Kulman',s:['Salesforce','SimpleFarm','SAP','Agrotis'],d:'Inventário de TSI, alocação de lotes e programação de tratamento.',tag:['t-proposto','Regras a validar']},
  {n:3,t:'Regulação e Suporte às Unidades',r:'Edilson Souza',s:['SEI · MAPA','RENASEM','GRUs'],d:'Peticionamentos, mapas de produção e inscrição de campos.',tag:['t-proposto','Levantamento pendente']},
  {n:4,t:'Orçamento, Custos e Investimentos',r:'Eduardo Reis · Valmir Neto',s:['SAC','SAP','BI CAPEX','Planilhas'],d:'PDCA, despesas, CAPEX, projeções, planejamento e CPV para a DRE.',tag:['t-validado','Escopo do piloto'],piloto:1},
  {n:5,t:'Parcerias e Contratos de Produção',r:'Gabriela Kulman · Bianca Polesello',s:['eLaw','E-mail'],d:'Contratos com cooperados e parceiros de beneficiamento.',tag:['t-proposto','Oportunidade a validar']},
  {n:6,t:'Indicadores e Automação',r:'Guilherme Nunes · Valmir Neto',s:['Power BI','HTML','IA'],d:'Indicadores, automações e ponto focal de IA (a alinhar).',tag:['t-proposto','Transversal']}
];
const CONEX = [
  ['Planejamento de Sementes','Coord. de Campo','Versão de cenário com volume por cultivar','Orçamento','Incorporar ou não a revisão','t-dev','Em desenvolvimento'],
  ['PDCA','Eduardo Reis','Desvio e projeção de fechamento por CC','Hub · Tasks','Ação corretiva com dono e prazo','t-dev','Em desenvolvimento'],
  ['CAPEX (BI/SAP)','Eduardo Reis','Cronograma e desembolsos por ordem','PDCA · Hub','Relacionar atrasos com despesas','t-existe','Existe hoje'],
  ['PDCA','Eduardo Reis','Projeção de despesas validada','DRE gerencial','Linha de despesas com origem e versão','t-proposto','Proposto'],
  ['Contratos de Produção','Gabriela Kulman','Volumes e vencimentos pactuados','Planejamento · Orçamento','Premissas de volume e pagamentos','t-proposto','A validar'],
  ['Compras e Pagamentos','Bianca Polesello','Status de requisições e OCs','PDCA','Explicar despesas comprometidas','t-proposto','A validar']
];
function renderMapa(){
  document.getElementById('macros').innerHTML = MACROS.map(m=>`
    <div class="card macro" style="cursor:pointer;${m.piloto?'border:1.5px solid var(--ouro);background:var(--creme)':''}" data-ir="${FRENTES[m.n-1].itens[0].id}">
      <div style="display:flex;justify-content:space-between;align-items:flex-start"><span class="n">0${m.n}</span><span class="tag ${m.tag[0]}">${m.tag[1]}</span></div>
      <h3>${m.t}</h3><div class="resp">${m.r}</div><p style="font-size:12.5px;color:var(--muted)">${m.d}</p>
      <div class="sist">${m.s.map(s=>`<span class="chip">${s}</span>`).join('')}</div>
    </div>`).join('');
  document.getElementById('conexoes').innerHTML = CONEX.map(c=>`<tr><td><b>${c[0]}</b></td><td>${c[1]}</td><td>${c[2]}</td><td>${c[3]}</td><td>${c[4]}</td><td><span class="tag ${c[5]}">${c[6]}</span></td></tr>`).join('');
}

/* ============ RENDER: GOVERNANÇA ============ */
const GOV = [
  ['Cenário de produção','App Planejamento de Sementes','Coord. de Campo e Administrativa','Coord. de Campo','Versão publicada (v1, v2, v3…)','t-dev','Em desenvolvimento'],
  ['Versão orçamentária','App Planejamento Orçamentário','Orçamento · Eduardo Reis','Coord. Administrativa','Versão incorporada ao Orçamento','t-dev','Em desenvolvimento'],
  ['Despesa realizada','SAP · extração SAC','Ninguém no Hub (somente leitura)','Conciliação com referência','Fechamento mensal conciliado','t-existe','Existe hoje'],
  ['Projeção de fechamento','App PDCA','Eduardo Reis · Valmir Neto','Eduardo Reis','Projeção validada do mês','t-dev','Em desenvolvimento'],
  ['Investimentos CAPEX','SAP · ordens de investimento','Área de investimentos','Controle de CAPEX','Cronograma vigente','t-existe','Existe hoje'],
  ['Decisão e ação','Hub · Tasks','Responsável pela ação','Pessoa que registrou a decisão','Status atual com histórico','t-proposto','Proposto'],
  ['CPV e DRE gerencial','Time de Custos e Orçamento da companhia','Custos e Orçamento','Custos e Orçamento','Consolidação oficial','t-existe','Existe hoje']
];
const PEND = [
  ['Autenticação e acesso único','SSO corporativo (Microsoft) e perfis por frente'],
  ['Abastecimento do PDCA','Arquivo controlado, integração SAC ou visão no Data Lake'],
  ['Hospedagem e publicação','Ambiente corporativo para os apps hoje no GitHub'],
  ['Credenciais e segredos','Gestão de chaves e acesso a dados reais'],
  ['Monitoramento e sustentação','Logs, alertas e responsável técnico'],
  ['Uso de IA em produção','Consumo de API, limites e dados autorizados ao agente']
];
function renderGov(){
  document.getElementById('gov').innerHTML = GOV.map(g=>`<tr><td><b>${g[0]}</b></td><td>${g[1]}</td><td>${g[2]}</td><td>${g[3]}</td><td>${g[4]}</td><td><span class="tag ${g[5]}">${g[6]}</span></td></tr>`).join('');
  document.getElementById('pendTI').innerHTML = PEND.map(p=>`<div style="padding:12px 14px;border-radius:12px;background:#FBF8F0;border:1px solid #EEDFC3"><span class="tag t-depende">Depende de TI</span><b style="display:block;font-size:13px;color:var(--verde-900);margin-top:8px">${p[0]}</b><span style="font-size:12px;color:var(--muted)">${p[1]}</span></div>`).join('');
}

/* ============ LINKS EXTERNOS ============ */
function configLinks(){
  const set=(id,url)=>{const a=document.getElementById(id); if(url){a.href=url;}else{a.removeAttribute('href');a.style.opacity=.5;a.title='URL a configurar';a.onclick=()=>toast('URL do app <b>a configurar</b> em APPS_URL');}};
  set('lnkPlanSem',APPS_URL.planejamento); set('lnkPlanOrc',APPS_URL.planejamento); set('lnkTasks',APPS_URL.tasks); set('lnkPdca',APPS_URL.pdca); set('lnkPdca2',APPS_URL.pdca);
}

/* ============ BUSCA ============ */
document.getElementById('busca').addEventListener('keydown',e=>{
  if(e.key!=='Enter')return; const q=e.target.value.toLowerCase();
  if(/pdca|despesa|desvio|0226|0540|cc/.test(q)){ if(/0226|0540/.test(q)){pdcaSel.cc=q.match(/0226|0540/)[0];} ir('pdca'); }
  else if(/capex|invest/.test(q)) ir('capex');
  else if(/dre/.test(q)) ir('m-dre');
  else if(/compra|requisi|fornecedor|pagamento/.test(q)) ir('m-solicitacoes');
  else if(/algod|soja|painel|tv|aloca/.test(q)) ir('paineis');
  else if(/estoque|invent|lote|expedi|tratamento|tsi/.test(q)) ir('m-alocacao');
  else if(/regula|sei|mapa |renasem|gru|campo/.test(q)) ir('m-sei');
  else if(/contrato|cooperad|parceir|elaw/.test(q)) ir('m-cooperados');
  else if(/indicador|power bi|automa/.test(q)) ir('m-relatorios');
  else if(/mercado|indexador/.test(q)) ir('m-mercado');
  else if(/orç|orc|custo/.test(q)) ir('planorc');
  else if(/plan|cen|versã|versa|cultivar|volume|fazenda|indústr|industr|saca|bg/.test(q)) ir('plansem');
  else if(/tarefa|task|aç|ac/.test(q)) ir('tasks');
  else if(/mapa|frente/.test(q)) ir('mapa');
  else if(/govern|ti|fonte/.test(q)) ir('governanca');
  else toast('Nada encontrado para <b>'+e.target.value+'</b>');
  renderPDCA();
});

/* ============ VISÃO EM REDE (bolhas) ============ */
let modoAtual='rede';
function modoApps(m){
  modoAtual=m;
  document.getElementById('mRede').classList.toggle('on',m==='rede');
  document.getElementById('mCards').classList.toggle('on',m==='cards');
  document.getElementById('redeWrap').style.display = m==='rede'?'block':'none';
  document.getElementById('apps').style.display = m==='cards'?'grid':'none';
  document.getElementById('legCards').style.display = m==='cards'?'flex':'none';
  if(m==='rede') REDE.redimensionar();
}

const STATUS_COR = {existe:'#4FB37A', dev:'#E9F2EC', proposto:'#BB8940', fonte:'#7E9189', hub:'#BB8940'};
const REDE_NOS = [
  {id:'hub',label:'Seeds Hub',sub:'Acesso único · governança · rastreabilidade',r:50,tipo:'hub',ic:'hub'},
  {id:'plansem',label:'Planejamento de Sementes',sub:'Cenários de produção por cultivar, área e produtividade. Hoje no mesmo app do Planejamento Orçamentário.',r:31,st:'dev',ic:'semente',view:'plansem',grupo:'plan'},
  {id:'planorc',label:'Planejamento Orçamentário',sub:'Versões orçamentárias com premissas e impactos registrados. Hoje no mesmo app do Planejamento de Sementes.',r:31,st:'dev',ic:'plan',view:'planorc',grupo:'plan'},
  {id:'pdca',app:'pdca',r:36,st:'dev',ic:'pdca'},
  {id:'tasks',app:'tasks',r:32,st:'dev',ic:'tasks'},
  {id:'capex',app:'capex',r:30,st:'existe',ic:'capex'},
  {id:'agente',app:'agente',r:27,st:'proposto',ic:'ia'},
  {id:'dre',app:'dre',r:25,st:'proposto',ic:'dre'},
  {id:'compras',app:'compras',r:24,st:'proposto',ic:'caixa'},
  {id:'estoques',app:'estoques',r:24,st:'proposto',ic:'caixa'},
  {id:'regulacao',app:'regulacao',r:23,st:'proposto',ic:'reg'},
  {id:'contratos',app:'contratos',r:24,st:'proposto',ic:'contrato'},
  {id:'indicadores',app:'indicadores',r:24,st:'proposto',ic:'bi'},
  {id:'tvalg',label:'Painel TV Algodão',sub:'Alocação de lotes, TSI, estoque e destino dos pedidos de algodão. Em uso hoje.',r:22,st:'existe',ic:'bi',view:'paineis'},
  {id:'tvsoja',label:'Painel TV Soja',sub:'Alocação de lotes, TSI, estoque e destino dos pedidos de soja. Em uso hoje.',r:22,st:'existe',ic:'bi',view:'paineis'},
  {id:'sap',label:'SAP',sub:'Ordens, requisições e investimentos',r:15,tipo:'fonte'},
  {id:'sac',label:'SAC',sub:'Extração do realizado para o PDCA',r:15,tipo:'fonte'},
  {id:'bi',label:'BI CAPEX',sub:'BI corporativo de investimentos',r:14,tipo:'fonte'},
  {id:'sf',label:'Salesforce',sub:'Pedidos de sementes',r:13,tipo:'fonte'},
  {id:'pa',label:'Power Apps',sub:'Solicitações das fazendas',r:13,tipo:'fonte'},
  {id:'sei',label:'SEI · MAPA',sub:'Peticionamentos e processos regulatórios',r:13,tipo:'fonte'},
  {id:'elaw',label:'eLaw',sub:'Tratativas de contratos',r:13,tipo:'fonte'}
];
// [origem, destino, informação entregue]
const REDE_LIG = [
  ['plansem','planorc','Versão de cenário selecionada, com volume por cultivar e premissas'],
  ['planorc','pdca','Versão orçamentária incorporada (referência do orçado)'],
  ['capex','planorc','Investimentos e cronograma de desembolsos previstos'],
  ['capex','pdca','Cronograma de investimentos e desembolsos'],
  ['pdca','tasks','Decisão sobre desvio vira ação com dono e prazo'],
  ['tasks','hub','Status da ação volta ao portal'],
  ['pdca','agente','Orçado, realizado e projeção'],
  ['capex','agente','Atrasos e desembolsos por ordem'],
  ['agente','hub','Hipótese a verificar, com registros consultados'],
  ['pdca','dre','Projeção de despesas validada, com versão e origem'],
  ['compras','pdca','Status de requisições e ordens de compra'],
  ['estoques','plansem','Disponibilidade de lotes por cultivar'],
  ['sac','pdca','Realizado do fechamento'],
  ['sap','capex','Ordens de investimento'],
  ['bi','capex','Visão corporativa de CAPEX'],
  ['sap','compras','Requisições e OCs'],
  ['pa','compras','Solicitações das fazendas'],
  ['sf','estoques','Pedidos de clientes'],
  ['contratos','plansem','Volumes pactuados com cooperados e parceiros'],
  ['contratos','pdca','Pagamentos e vencimentos de contratos'],
  ['regulacao','plansem','Campos inscritos e mapas de produção'],
  ['pdca','indicadores','Indicadores de despesas validados'],
  ['estoques','indicadores','Acurácia de estoque e expedição'],
  ['estoques','tvalg','Alocação de lotes e programação de TSI do algodão'],
  ['estoques','tvsoja','Alocação de lotes e programação de TSI da soja'],
  ['sf','tvalg','Pedidos vendidos e janelas de embarque'],
  ['sf','tvsoja','Pedidos vendidos e janelas de embarque'],
  ['tvalg','indicadores','Painel publicado e acessado pelo Hub'],
  ['tvsoja','indicadores','Painel publicado e acessado pelo Hub'],
  ['sei','regulacao','Situação dos processos no MAPA'],
  ['elaw','contratos','Tratativas e minutas']
];

const REDE = (()=>{
  const cv=document.getElementById('rede'), ctx=cv.getContext('2d'), wrap=document.getElementById('redeWrap'), tip=document.getElementById('redeTip');
  let W=0,H=0,dpr=1, hover=null, drag=null, movido=0, t0=performance.now();
  const nos = REDE_NOS.map(n=>{
    const a = APPS.find(x=>x.k===n.app)||{};
    return {...n, label:n.label||a.nome, sub:n.sub||a.d, view:n.view||a.view, futuro:a.futuro, tipo:n.tipo||'app',
            x:0,y:0,vx:0,vy:0,fase:Math.random()*Math.PI*2, hl:0};
  });
  const porId = Object.fromEntries(nos.map(n=>[n.id,n]));
  const ligs = [];
  nos.filter(n=>n.tipo==='app').forEach(n=>ligs.push({s:porId.hub,t:n,info:'Acesso e perfis pelo portal',hubLink:true}));
  REDE_LIG.forEach(([s,t,info])=>ligs.push({s:porId[s],t:porId[t],info}));
  const viz = n => ligs.filter(l=>l.s===n||l.t===n);
  document.getElementById('redeStats').innerHTML =
    `<div><b>${nos.filter(n=>n.tipo==='app').length}</b>módulos</div><div><b>${nos.filter(n=>n.tipo==='fonte').length}</b>fontes</div><div><b>${REDE_LIG.length}</b>fluxos</div>`;

  // ícones como imagens
  const imgs={};
  const svgIco = (k,cor)=>{ const s=(IC[k]||'').replace(/currentColor/g,cor).replace('<svg ','<svg xmlns="http://www.w3.org/2000/svg" ');
    const im=new Image(); im.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(s); return im; };
  IC.semente='<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><ellipse cx="12" cy="14" rx="5" ry="6.5"/><path d="M12 7.5V4"/><path d="M12 4c1.5-1.5 3.5-1.5 4.5-1"/><path d="M10 13c.5 1.8 1.5 3 3 3.5"/></svg>';
  IC.hub='<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 21V11"/><path d="M12 11c0-4 3-7 7-7 0 4-3 7-7 7Z"/><path d="M12 14c0-3-2.5-5.5-6-5.5 0 3.5 2.5 5.5 6 5.5Z"/></svg>';
  ['plan','semente','pdca','tasks','capex','ia','dre','caixa','hub','reg','contrato','bi','mercado'].forEach(k=>{imgs[k+'_e']=svgIco(k,'#01261E');imgs[k+'_c']=svgIco(k,'#FFFFFF');});

  // partículas de fundo
  const part = Array.from({length:70},()=>({x:Math.random(),y:Math.random(),r:Math.random()*1.4+.3,v:Math.random()*.00025+.00008,a:Math.random()*.5+.1}));
  const pulsos=[];

  function posicionar(){
    const cx=W/2, cy=H/2-6, R=Math.min(W,H)*.34;
    const apps=nos.filter(n=>n.tipo==='app');
    apps.forEach((n,i)=>{const a=-Math.PI/2+i/apps.length*Math.PI*2; n.x=cx+Math.cos(a)*R*1.6; n.y=cy+Math.sin(a)*R*.85;});
    nos.filter(n=>n.tipo==='fonte').forEach(n=>{
      const alvo = ligs.find(l=>l.s===n).t; const a=Math.atan2(alvo.y-cy,alvo.x-cx)+(Math.random()-.5)*.8;
      n.x=alvo.x+Math.cos(a)*90; n.y=alvo.y+Math.sin(a)*90;});
    porId.hub.x=cx; porId.hub.y=cy;
  }
  function redimensionar(){
    const r=wrap.getBoundingClientRect(); if(!r.width) return;
    const novo = !W; dpr=window.devicePixelRatio||1; W=r.width; H=r.height;
    cv.width=W*dpr; cv.height=H*dpr; ctx.setTransform(dpr,0,0,dpr,0,0);
    if(novo) posicionar();
  }
  window.addEventListener('resize',redimensionar);

  function fisica(){
    const cx=W/2, cy=H/2-6, esc=Math.min(W/1.6,H)/580;
    const hub=porId.hub; if(drag!==hub){hub.x+= (cx-hub.x)*.08; hub.y+=(cy-hub.y)*.08;}
    for(let i=0;i<nos.length;i++)for(let j=i+1;j<nos.length;j++){
      const a=nos[i],b=nos[j]; let dx=b.x-a.x,dy=b.y-a.y,d2=dx*dx+dy*dy||1, d=Math.sqrt(d2);
      const min=a.r+b.r+56; const f = d<min ? (min-d)*.06 : 4200/d2;
      dx/=d;dy/=d; a.vx-=dx*f;a.vy-=dy*f;b.vx+=dx*f;b.vy+=dy*f;
    }
    ligs.forEach(l=>{
      if(l.s.grupo && l.s.grupo===l.t.grupo){ let dx=l.t.x-l.s.x,dy=l.t.y-l.s.y,d=Math.hypot(dx,dy)||1, f=(d-150*esc)*.02; dx/=d;dy/=d; l.s.vx+=dx*f;l.s.vy+=dy*f;l.t.vx-=dx*f;l.t.vy-=dy*f; return; }
      const L = (l.hubLink ? (l.t.futuro||l.t.st==='proposto'?250:200) : (l.s.tipo==='fonte'||l.t.tipo==='fonte'?90:210))*esc;
      let dx=l.t.x-l.s.x,dy=l.t.y-l.s.y,d=Math.hypot(dx,dy)||1, f=(d-L)*(l.hubLink?.012:.004);
      dx/=d;dy/=d; l.s.vx+=dx*f;l.s.vy+=dy*f;l.t.vx-=dx*f;l.t.vy-=dy*f;
    });
    nos.forEach(n=>{
      if(n===drag||n===hub){n.vx=n.vy=0;return;}
      n.vx+=(cx-n.x)*.0004; n.vy+=(cy-n.y)*.0022;
      n.vx*=.82; n.vy*=.82; n.x+=n.vx; n.y+=n.vy;
      const m=n.r+14; n.x=Math.max(m,Math.min(W-m,n.x)); n.y=Math.max(m+44,Math.min(H-m-62,n.y));
    });
  }

  function corNo(n){ return n.tipo==='hub'?STATUS_COR.hub : n.tipo==='fonte'?STATUS_COR.fonte : STATUS_COR[n.st]; }
  function ativo(n){ if(!hover) return true; return n===hover || viz(hover).some(l=>l.s===n||l.t===n); }
  function ligAtiva(l){ return !hover || l.s===hover || l.t===hover; }

  function desenhar(t){
    ctx.clearRect(0,0,W,H);
    // partículas
    part.forEach(p=>{p.y-=p.v; if(p.y<0){p.y=1;p.x=Math.random();}
      ctx.fillStyle=`rgba(233,242,236,${p.a*.5})`; ctx.beginPath(); ctx.arc(p.x*W,p.y*H,p.r,0,7); ctx.fill();});
    // anéis do hub
    const hub=porId.hub;
    for(let k=0;k<3;k++){ const rr=hub.r+28+k*26+Math.sin(t/900+k)*4;
      ctx.strokeStyle=`rgba(187,137,64,${.16-k*.045})`; ctx.lineWidth=1; ctx.setLineDash([2,6]);
      ctx.beginPath(); ctx.arc(hub.x,hub.y,rr,0,7); ctx.stroke(); }
    ctx.setLineDash([]);
    // ligações
    ligs.forEach(l=>{
      const on=ligAtiva(l), forte = hover && on;
      const mx=(l.s.x+l.t.x)/2, my=(l.s.y+l.t.y)/2, dx=l.t.x-l.s.x, dy=l.t.y-l.s.y, curva=l.hubLink?0:.12;
      l.cx=mx-dy*curva; l.cy=my+dx*curva;
      const g=ctx.createLinearGradient(l.s.x,l.s.y,l.t.x,l.t.y);
      const a = on ? (forte?.85:(l.hubLink?.22:.38)) : .05;
      g.addColorStop(0,`rgba(233,242,236,${a})`); g.addColorStop(1,`rgba(242,199,123,${a})`);
      ctx.strokeStyle=g; ctx.lineWidth = forte?2.2:(l.hubLink?1:1.4);
      if(l.hubLink) ctx.setLineDash([3,5]);
      ctx.beginPath(); ctx.moveTo(l.s.x,l.s.y); ctx.quadraticCurveTo(l.cx,l.cy,l.t.x,l.t.y); ctx.stroke(); ctx.setLineDash([]);
      // gera pulsos
      const taxa = l.hubLink?.0025:.011;
      if(Math.random()<taxa*(forte?4:1)) pulsos.push({l,p:0,v:.004+Math.random()*.004});
    });
    // pulsos
    for(let i=pulsos.length-1;i>=0;i--){
      const q=pulsos[i]; q.p+=q.v; if(q.p>=1){pulsos.splice(i,1);continue;}
      const l=q.l, u=1-q.p, x=u*u*l.s.x+2*u*q.p*l.cx+q.p*q.p*l.t.x, y=u*u*l.s.y+2*u*q.p*l.cy+q.p*q.p*l.t.y;
      const on=ligAtiva(l); const al = on?1:.12;
      const gr=ctx.createRadialGradient(x,y,0,x,y,9); gr.addColorStop(0,`rgba(242,199,123,${.9*al})`); gr.addColorStop(1,'rgba(242,199,123,0)');
      ctx.fillStyle=gr; ctx.beginPath(); ctx.arc(x,y,9,0,7); ctx.fill();
      ctx.fillStyle=`rgba(255,240,210,${al})`; ctx.beginPath(); ctx.arc(x,y,2,0,7); ctx.fill();
    }
    // grupo: módulos no mesmo app hoje
    desenharGrupo(porId.plansem, porId.planorc, 'Mesmo app hoje', t);
    // nós
    nos.forEach(n=>{
      const on=ativo(n); n.hl += ((hover===n?1:0)-n.hl)*.15;
      const resp = n.tipo==='hub'?Math.sin(t/700)*2: Math.sin(t/1100+n.fase)*1.6;
      const r = n.r + resp + n.hl*6, x=n.x, y=n.y, cor=corNo(n);
      ctx.globalAlpha = on?1:.22;
      // halo
      const h=ctx.createRadialGradient(x,y,r*.6,x,y,r*2.1);
      h.addColorStop(0, hexA(cor, n.tipo==='fonte'?.18:.35+n.hl*.25)); h.addColorStop(1,hexA(cor,0));
      ctx.fillStyle=h; ctx.beginPath(); ctx.arc(x,y,r*2.1,0,7); ctx.fill();
      // corpo
      if(n.tipo==='hub'){
        const g=ctx.createRadialGradient(x-r*.35,y-r*.4,r*.1,x,y,r);
        g.addColorStop(0,'#F2C77B'); g.addColorStop(.7,'#BB8940'); g.addColorStop(1,'#8A6330'); ctx.fillStyle=g;
      } else if(n.st==='proposto'){
        ctx.fillStyle='rgba(187,137,64,.14)';
      } else if(n.tipo==='fonte'){
        ctx.fillStyle='rgba(126,145,137,.55)';
      } else {
        const g=ctx.createRadialGradient(x-r*.35,y-r*.4,r*.1,x,y,r);
        g.addColorStop(0,'#FFFFFF'); g.addColorStop(1, n.st==='existe'?'#BFE3CC':'#D6E4DB'); ctx.fillStyle=g;
      }
      ctx.beginPath(); ctx.arc(x,y,r,0,7); ctx.fill();
      // anel
      ctx.lineWidth = n.tipo==='fonte'?1:2;
      ctx.strokeStyle = n.st==='existe'?'#4FB37A' : n.st==='proposto'?'#BB8940' : n.tipo==='hub'?'rgba(255,255,255,.65)':'rgba(255,255,255,.55)';
      if(n.st==='proposto') ctx.setLineDash([4,4]);
      ctx.beginPath(); ctx.arc(x,y,r+3,0,7); ctx.stroke(); ctx.setLineDash([]);
      // ícone
      if(n.ic){ const claro = n.st==='proposto'; const im=imgs[n.ic+(claro?'_c':'_e')];
        const s = n.tipo==='hub'? r*.95 : r*.85; if(im&&im.complete) ctx.drawImage(im,x-s/2,y-s/2,s,s); }
      // rótulo
      ctx.textAlign='center';
      if(n.tipo==='fonte'){
        ctx.fillStyle='rgba(255,255,255,.75)'; ctx.font='500 10.5px Montserrat, Helvetica, sans-serif'; ctx.fillText(n.label,x,y+r+16);
      } else {
        ctx.fillStyle='#fff'; ctx.font=`${n.tipo==='hub'?700:600} ${n.tipo==='hub'?14:12.5}px Montserrat, Helvetica, sans-serif`;
        quebra(n.label, n.tipo==='hub'?200:150).forEach((ln,i)=>ctx.fillText(ln,x,y+r+20+i*15));
      }
      ctx.globalAlpha=1;
    });
  }
  function desenharGrupo(a,b,txt,t){
    const on = !hover || hover===a || hover===b; const R=Math.max(a.r,b.r)+20;
    const mx=(a.x+b.x)/2, my=(a.y+b.y)/2, ang=Math.atan2(b.y-a.y,b.x-a.x), d=Math.hypot(b.x-a.x,b.y-a.y)/2;
    ctx.save(); ctx.translate(mx,my); ctx.rotate(ang);
    ctx.beginPath(); ctx.arc(-d,0,R,Math.PI/2,Math.PI*1.5); ctx.lineTo(d,-R); ctx.arc(d,0,R,-Math.PI/2,Math.PI/2); ctx.closePath();
    ctx.fillStyle=`rgba(233,242,236,${on?.05:.015})`; ctx.fill();
    ctx.setLineDash([6,6]); ctx.lineDashOffset=-t/60; ctx.lineWidth=1.3;
    ctx.strokeStyle=`rgba(233,242,236,${on?(hover?.7:.4):.1})`; ctx.stroke(); ctx.setLineDash([]);
    ctx.restore();
    // rótulo no ponto mais alto da cápsula
    const px=-Math.sin(ang), py=Math.cos(ang), sgn = py>0?-1:1;
    const lx=mx+px*R*sgn, ly=my+py*R*sgn;
    ctx.font='600 10px Montserrat, Helvetica, sans-serif'; const w=ctx.measureText(txt.toUpperCase()).width+18;
    ctx.globalAlpha=on?1:.25; ctx.fillStyle='#0B3329'; ctx.strokeStyle='rgba(233,242,236,.45)'; ctx.lineWidth=1;
    ctx.beginPath(); ctx.arc(lx-w/2+9,ly,9,Math.PI/2,Math.PI*1.5); ctx.lineTo(lx+w/2-9,ly-9); ctx.arc(lx+w/2-9,ly,9,-Math.PI/2,Math.PI/2); ctx.closePath(); ctx.fill(); ctx.stroke();
    ctx.fillStyle='rgba(255,255,255,.85)'; ctx.textAlign='center'; ctx.fillText(txt.toUpperCase(),lx,ly+3.5); ctx.globalAlpha=1;
  }
  function quebra(txt,max){ctx.save();const ps=txt.split(' '),ls=[];let c='';ps.forEach(p=>{const t=c?c+' '+p:p; if(ctx.measureText(t).width>max&&c){ls.push(c);c=p;}else c=t;}); if(c)ls.push(c); ctx.restore(); return ls;}
  function hexA(h,a){const n=parseInt(h.slice(1),16);return `rgba(${n>>16},${(n>>8)&255},${n&255},${a})`;}

  function noEm(x,y){ for(let i=nos.length-1;i>=0;i--){const n=nos[i]; if(Math.hypot(n.x-x,n.y-y)<n.r+6) return n;} return null; }
  function pos(e){const r=cv.getBoundingClientRect();return {x:e.clientX-r.left,y:e.clientY-r.top};}
  function mostrarTip(n){
    if(!n){tip.classList.remove('on');return;}
    const st = n.tipo==='hub'?['t-validado','Portal']: n.tipo==='fonte'?['t-existe','Sistema de registro']:
      n.st==='existe'?['t-existe','Existe hoje']: n.st==='dev'?['t-dev','Em desenvolvimento']:['t-proposto','Proposto'];
    const cx = viz(n).filter(l=>!l.hubLink).map(l=>{ const out=l.s===n; return `<div><em>${out?'→ '+l.t.label:'← '+l.s.label}</em><span>${l.info}</span></div>`; }).join('');
    const acao = n.view?'Clique para abrir o app': n.tipo==='fonte'?'Somente leitura no Hub': n.tipo==='hub'?'Centro da rede':'Próxima frente · a mapear com os responsáveis';
    tip.innerHTML=`<span class="tag ${st[0]}">${st[1]}</span><h4>${n.label}</h4><p>${n.sub||''}</p>${cx?`<div class="cx">${cx}</div>`:''}<div class="acao">${acao}</div>`;
    let tx=n.x+n.r+24, ty=n.y-40; if(tx+300>W) tx=n.x-n.r-24-290; ty=Math.max(12,Math.min(H-tip.offsetHeight-12,ty));
    tip.style.left=tx+'px'; tip.style.top=ty+'px'; tip.classList.add('on');
  }
  cv.addEventListener('pointerdown',e=>{const p=pos(e); const n=noEm(p.x,p.y); if(n){drag=n;movido=0;cv.setPointerCapture(e.pointerId);cv.classList.add('arrastando');}});
  cv.addEventListener('pointermove',e=>{
    const p=pos(e);
    if(drag){movido+=Math.abs(e.movementX)+Math.abs(e.movementY); drag.x=p.x; drag.y=p.y; mostrarTip(drag); return;}
    const n=noEm(p.x,p.y); if(n!==hover){hover=n; mostrarTip(n);} cv.style.cursor=n?'pointer':'grab';
  });
  cv.addEventListener('pointerup',()=>{
    if(drag && movido<5){ const n=drag;
      if(n.view){ registrar(`<b>Hub</b> abriu ${n.label} pela rede`); ir(n.view); }
      else if(n.tipo==='fonte') toast(`<b>${n.label}</b> é sistema de registro · somente leitura no Hub`);
      else if(n.tipo!=='hub') toast(`<b>${n.label}</b> · próxima frente, a mapear com os responsáveis`);
    }
    drag=null; cv.classList.remove('arrastando');
  });
  cv.addEventListener('pointerleave',()=>{ if(!drag){hover=null;mostrarTip(null);} });

  function loop(t){
    const visivel = modoAtual==='rede' && document.getElementById('v-inicio').classList.contains('ativa');
    if(visivel){ if(!W) redimensionar(); if(W){ fisica(); desenhar(t-t0); } }
    requestAnimationFrame(loop);
  }
  requestAnimationFrame(loop);
  return {redimensionar};
})();

function renderTudo(){
  renderHeroCiclo(); renderAcoesHome(); renderLog(); renderPlanSem(); renderPlanOrc(); renderPDCA(); renderTasks(); renderCapex();
}
renderSidebar();
iniciar();
