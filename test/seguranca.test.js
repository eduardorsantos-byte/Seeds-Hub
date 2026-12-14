'use strict';
// Testes de segurança e homologação: autenticação, sessão, CSRF, autorização, escopo, MFA,
// recuperação de senha, gestão de usuários, cabeçalhos, validação de entradas e limites.
// Executar: npm test
process.env.NODE_ENV = 'test';
const { test, describe, before } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { config } = require('../src/config');
const { criarApp } = require('../src/app');
const { hashSenha } = require('../src/auth/cripto');
const totp = require('../src/auth/totp');

const SENHA = 'Frase de teste bem longa 42';

function novoApp(extra = {}) {
  const cfg = {
    ...config, ambiente: 'desenvolvimento', ehProducao: false, cookieSeguro: false, forcarHttps: false,
    sessaoSegredo: 's'.repeat(48), mfaChave: 'm'.repeat(48), dbArquivo: ':memory:',
    limiteAuth: 10000, limiteGeral: 100000, loginMaxTentativas: 5, loginBloqueioMin: 15, mfaAdmin: true, ...extra,
  };
  const { app, ctx } = criarApp(cfg);
  const criar = (email, perfil = 'analista', { escopo = ['*'], metodo = 'local', senha = SENHA, ativo = 1 } = {}) => {
    const agora = Date.now();
    return ctx.db.prepare(`INSERT INTO usuarios (nome, email, perfil, escopo_cc, metodo, senha_hash, ativo, criado_em, atualizado_em)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(`Pessoa ${perfil}`, email, perfil, JSON.stringify(escopo), metodo, senha ? hashSenha(senha) : null, ativo, agora, agora).lastInsertRowid;
  };
  return { app, ctx, criar };
}

async function csrfPre(agente) { return (await agente.get('/auth/csrf')).body.csrf; }
// O token é obtido antes de montar o POST: o agente anexa os cookies no momento em que a requisição é criada.
async function postPre(agente, url, corpo) { const c = await csrfPre(agente); return agente.post(url).set('X-CSRF-Token', c).send(corpo); }
async function login(agente, email, senha = SENHA) {
  return postPre(agente, '/auth/login', { email, senha });
}
async function entrar(app, email, senha = SENHA) {
  const ag = request.agent(app);
  const r = await login(ag, email, senha);
  assert.equal(r.status, 200, `login de ${email} falhou: ${JSON.stringify(r.body)}`);
  const eu = await ag.get('/auth/eu');
  return { ag, csrf: eu.body.csrf };
}
const ultimoEvento = (ctx, evento) => ctx.db.prepare('SELECT * FROM auditoria WHERE evento = ? ORDER BY id DESC LIMIT 1').get(evento);

describe('Autenticação local', () => {
  let t; before(() => { t = novoApp(); t.criar('ana@exemplo.com'); t.criar('sso@exemplo.com', 'analista', { metodo: 'sso', senha: null }); t.criar('off@exemplo.com', 'analista', { ativo: 0 }); });

  test('rotas privadas exigem sessão: API 401 e página redireciona ao login', async () => {
    assert.equal((await request(t.app).get('/api/pdca')).status, 401);
    const r = await request(t.app).get('/');
    assert.equal(r.status, 303); assert.equal(r.headers.location, '/login.html');
    assert.equal((await request(t.app).get('/app/js/portal.js')).status, 303);
  });

  test('login exige token CSRF pré-sessão', async () => {
    const r = await request(t.app).post('/auth/login').send({ email: 'ana@exemplo.com', senha: SENHA });
    assert.equal(r.status, 403); assert.equal(r.body.codigo, 'csrf');
  });

  test('mensagem de erro idêntica para usuário inexistente, senha errada, conta SSO e conta desativada', async () => {
    const msgs = new Set();
    for (const [email, senha] of [['ninguem@exemplo.com', SENHA], ['ana@exemplo.com', 'senha errada qualquer'], ['sso@exemplo.com', SENHA], ['off@exemplo.com', SENHA]]) {
      const r = await login(request.agent(t.app), email, senha);
      assert.equal(r.status, 401); msgs.add(r.body.erro);
    }
    assert.equal(msgs.size, 1);
  });

  test('login válido cria cookie HttpOnly e SameSite, sem expor o token no corpo', async () => {
    const ag = request.agent(t.app);
    const r = await login(ag, 'ana@exemplo.com');
    assert.equal(r.status, 200);
    const cookie = r.headers['set-cookie'].find(c => c.startsWith('sh_sessao='));
    assert.match(cookie, /HttpOnly/); assert.match(cookie, /SameSite=Lax/); assert.match(cookie, /Max-Age=/);
    assert.ok(!JSON.stringify(r.body).includes(cookie.split(';')[0].split('=')[1]));
    assert.equal((await ag.get('/auth/eu')).body.email, 'ana@exemplo.com');
    assert.equal(ultimoEvento(t.ctx, 'login').resultado, 'ok');
  });

  test('sessão é renovada no login: o cookie anterior deixa de valer', async () => {
    const ag = request.agent(t.app);
    const r1 = await login(ag, 'ana@exemplo.com');
    const antigo = r1.headers['set-cookie'].find(c => c.startsWith('sh_sessao=')).split(';')[0];
    await login(ag, 'ana@exemplo.com');
    assert.equal((await request(t.app).get('/auth/eu').set('Cookie', antigo)).status, 401);
  });

  test('redirecionamento após login aceita só caminhos internos', async () => {
    const ag = request.agent(t.app);
    const r = await postPre(ag, '/auth/login?proximo=//site-malicioso.com', { email: 'ana@exemplo.com', senha: SENHA });
    assert.equal(r.body.proximo, '/');
  });

  test('entrada inválida e corpo grande são rejeitados sem detalhes internos', async () => {
    const ag = request.agent(t.app); const c = await csrfPre(ag);
    const r1 = await ag.post('/auth/login').set('X-CSRF-Token', c).send({ email: 'não é e-mail', senha: 'x' });
    assert.equal(r1.status, 400);
    const r2 = await ag.post('/auth/login').set('X-CSRF-Token', c).send({ email: 'a@exemplo.com', senha: SENHA, extra: 1 });
    assert.equal(r2.status, 400);
    const r3 = await ag.post('/auth/login').set('X-CSRF-Token', c).set('Content-Type', 'application/json').send(JSON.stringify({ email: 'x'.repeat(30000) }));
    assert.equal(r3.status, 413); assert.ok(!JSON.stringify(r3.body).includes('stack'));
  });
});

describe('Bloqueio por tentativas', () => {
  test('após 5 senhas erradas a conta é bloqueada, inclusive para a senha correta, e o admin pode desbloquear', async () => {
    const t = novoApp(); const id = t.criar('bia@exemplo.com');
    for (let i = 0; i < 5; i++) assert.equal((await login(request.agent(t.app), 'bia@exemplo.com', 'senha errada ' + i)).status, 401);
    assert.equal((await login(request.agent(t.app), 'bia@exemplo.com')).status, 401);
    assert.equal(ultimoEvento(t.ctx, 'conta_bloqueada').resultado, 'bloqueado');
    t.ctx.db.prepare('UPDATE usuarios SET bloqueado_ate = NULL WHERE id = ?').run(id);
    assert.equal((await login(request.agent(t.app), 'bia@exemplo.com')).status, 200);
  });
});

describe('Sessão', () => {
  test('logout exige CSRF e invalida a sessão no servidor', async () => {
    const t = novoApp(); t.criar('caio@exemplo.com');
    const { ag, csrf } = await entrar(t.app, 'caio@exemplo.com');
    assert.equal((await ag.post('/auth/logout').send({})).status, 403);
    assert.equal((await ag.post('/auth/logout').set('X-CSRF-Token', csrf).send({})).status, 200);
    assert.equal((await ag.get('/auth/eu')).status, 401);
  });

  test('expira por inatividade e por duração máxima', async () => {
    const t = novoApp(); t.criar('dani@exemplo.com');
    const { ag } = await entrar(t.app, 'dani@exemplo.com');
    t.ctx.db.prepare('UPDATE sessoes SET ultimo_acesso = ?').run(Date.now() - 31 * 60000);
    const r = await ag.get('/api/pdca');
    assert.equal(r.status, 401); assert.equal(r.body.codigo, 'sessao_expirada');
    const s2 = await entrar(t.app, 'dani@exemplo.com');
    t.ctx.db.prepare('UPDATE sessoes SET expira_em = ?').run(Date.now() - 1);
    assert.equal((await s2.ag.get('/api/pdca')).status, 401);
  });
});

describe('CSRF e origem', () => {
  test('operações exigem o token CSRF da sessão e recusam origem externa', async () => {
    const t = novoApp(); t.criar('eva@exemplo.com');
    const { ag, csrf } = await entrar(t.app, 'eva@exemplo.com');
    const ev = { modulo: 'pdca', tipo: 'operacao', descricao: 'Decisão de teste', cc: '0226' };
    assert.equal((await ag.post('/api/eventos').send(ev)).status, 403);
    assert.equal((await ag.post('/api/eventos').set('X-CSRF-Token', 'token-falso').send(ev)).status, 403);
    assert.equal((await ag.post('/api/eventos').set('X-CSRF-Token', csrf).set('Origin', 'https://site-malicioso.com').send(ev)).status, 403);
    assert.equal((await ag.post('/api/eventos').set('X-CSRF-Token', csrf).send(ev)).status, 200);
    assert.equal(ultimoEvento(t.ctx, 'csrf_rejeitado').resultado, 'negado');
  });
});

describe('Autorização e escopo', () => {
  let t; before(() => {
    t = novoApp();
    t.criar('leitura@exemplo.com', 'leitura', { escopo: ['0540'] });
    t.criar('analista@exemplo.com', 'analista', { escopo: ['0226'] });
  });

  test('perfil leitura consulta, mas não altera nem administra', async () => {
    const { ag, csrf } = await entrar(t.app, 'leitura@exemplo.com');
    assert.equal((await ag.get('/api/pdca')).status, 200);
    const r = await ag.post('/api/eventos').set('X-CSRF-Token', csrf).send({ modulo: 'pdca', tipo: 'operacao', descricao: 'Tentativa', cc: '0540' });
    assert.equal(r.status, 403);
    assert.equal((await ag.get('/api/admin/usuarios')).status, 403);
    assert.equal((await ag.get('/admin')).status, 303);
    assert.equal(ultimoEvento(t.ctx, 'acesso_negado').resultado, 'negado');
  });

  test('dados e operações respeitam o escopo de centros de custo', async () => {
    const l = await entrar(t.app, 'leitura@exemplo.com');
    assert.deepEqual([...new Set((await l.ag.get('/api/pdca')).body.linhas.map(x => x.cc))], ['0540']);
    const a = await entrar(t.app, 'analista@exemplo.com');
    assert.deepEqual([...new Set((await a.ag.get('/api/pdca')).body.linhas.map(x => x.cc))], ['0226']);
    const fora = await a.ag.post('/api/eventos').set('X-CSRF-Token', a.csrf).send({ modulo: 'pdca', tipo: 'operacao', descricao: 'Fora do escopo', cc: '0540' });
    assert.equal(fora.status, 403);
  });
});

describe('MFA administrativo e gestão de usuários', () => {
  async function adminComMfa(t) {
    t.criar('admin@exemplo.com', 'admin');
    const ag = request.agent(t.app);
    const r = await login(ag, 'admin@exemplo.com');
    assert.equal(r.body.proximo, '/mfa.html');
    assert.equal((await ag.get('/api/admin/usuarios')).status, 401); // sessão parcial não acessa nada
    const estado = (await ag.get('/auth/mfa/estado')).body;
    assert.equal(estado.estagio, 'mfa_cadastro');
    const ini = await ag.post('/auth/mfa/cadastro/iniciar').set('X-CSRF-Token', estado.csrf).send({});
    assert.equal((await ag.post('/auth/mfa/cadastro/confirmar').set('X-CSRF-Token', estado.csrf).send({ codigo: '000000' })).status, 401);
    const ok = await ag.post('/auth/mfa/cadastro/confirmar').set('X-CSRF-Token', estado.csrf).send({ codigo: totp.codigo(ini.body.segredo, totp.passoAtual()) });
    assert.equal(ok.status, 200);
    const csrf = (await ag.get('/auth/eu')).body.csrf;
    return { ag, csrf, segredo: ini.body.segredo };
  }

  test('admin precisa cadastrar MFA; segredo fica cifrado no banco; código não pode ser reutilizado', async () => {
    const t = novoApp();
    const { segredo } = await adminComMfa(t);
    const guardado = t.ctx.db.prepare("SELECT mfa_segredo FROM usuarios WHERE email = 'admin@exemplo.com'").get().mfa_segredo;
    assert.ok(guardado.startsWith('v1.') && !guardado.includes(segredo));
    const ag = request.agent(t.app);
    await login(ag, 'admin@exemplo.com');
    const est = (await ag.get('/auth/mfa/estado')).body;
    assert.equal(est.estagio, 'mfa_pendente');
    const mesmo = totp.codigo(segredo, totp.passoAtual());
    assert.equal((await ag.post('/auth/mfa/verificar').set('X-CSRF-Token', est.csrf).send({ codigo: mesmo })).status, 401);
  });

  test('criar usuário gera link de uso único; desativar e mudar perfil encerram sessões; não remove o último admin', async () => {
    const t = novoApp();
    const { ag, csrf } = await adminComMfa(t);
    const novo = await ag.post('/api/admin/usuarios').set('X-CSRF-Token', csrf)
      .send({ nome: 'Fulano Silva', email: 'fulano@exemplo.com', perfil: 'analista', escopo: ['0226'], metodo: 'local' });
    assert.equal(novo.status, 201);
    const token = new URL(novo.body.linkDefinicaoSenha).hash.replace('#token=', '');
    const ag2 = request.agent(t.app);
    assert.equal((await postPre(ag2, '/auth/redefinir', { token, senha: 'curta' })).status, 400);
    assert.equal((await postPre(ag2, '/auth/redefinir', { token, senha: SENHA })).status, 200);
    assert.equal((await postPre(ag2, '/auth/redefinir', { token, senha: SENHA })).status, 400); // uso único
    const f = await entrar(t.app, 'fulano@exemplo.com');
    const id = novo.body.usuario.id;
    const r = await ag.patch(`/api/admin/usuarios/${id}`).set('X-CSRF-Token', csrf).send({ perfil: 'leitura' });
    assert.equal(r.body.sessoesRevogadas, 1);
    assert.equal((await f.ag.get('/auth/eu')).status, 401);
    const f2 = await entrar(t.app, 'fulano@exemplo.com');
    await ag.patch(`/api/admin/usuarios/${id}`).set('X-CSRF-Token', csrf).send({ ativo: false });
    assert.equal((await f2.ag.get('/auth/eu')).status, 401);
    assert.equal((await login(request.agent(t.app), 'fulano@exemplo.com')).status, 401);
    const adminId = t.ctx.db.prepare("SELECT id FROM usuarios WHERE email = 'admin@exemplo.com'").get().id;
    assert.equal((await ag.patch(`/api/admin/usuarios/${adminId}`).set('X-CSRF-Token', csrf).send({ ativo: false })).status, 400);
    assert.ok(t.ctx.db.prepare("SELECT COUNT(*) n FROM auditoria WHERE evento = 'usuario_alterado'").get().n >= 2);
  });

  test('admin sem MFA não acessa a área administrativa', async () => {
    const t = novoApp({ mfaAdmin: false }); t.criar('adm2@exemplo.com', 'admin');
    const { ag } = await entrar(t.app, 'adm2@exemplo.com');
    assert.equal((await ag.get('/api/admin/usuarios')).status, 200); // MFA desligado por configuração
    const t2 = novoApp(); const id = t2.criar('adm3@exemplo.com', 'admin');
    const ag2 = request.agent(t2.app); await login(ag2, 'adm3@exemplo.com');
    t2.ctx.db.prepare("UPDATE sessoes SET estagio = 'completa' WHERE usuario_id = ?").run(id); // simula sessão sem MFA
    assert.equal((await ag2.get('/api/admin/usuarios')).status, 403);
  });
});

describe('Recuperação de senha', () => {
  test('resposta é a mesma para e-mail existente e inexistente; token expira; redefinir encerra sessões', async () => {
    const t = novoApp(); t.criar('gil@exemplo.com');
    const ag = request.agent(t.app);
    const a = await postPre(ag, '/auth/esqueci', { email: 'gil@exemplo.com' });
    const b = await postPre(ag, '/auth/esqueci', { email: 'nao-existe@exemplo.com' });
    assert.equal(a.status, 200); assert.deepEqual(a.body, b.body);
    const sessao = await entrar(t.app, 'gil@exemplo.com');
    const token = t.ctx.criarTokenSenha(t.ctx.db.prepare("SELECT id FROM usuarios WHERE email='gil@exemplo.com'").get().id, 30);
    const ag2 = request.agent(t.app);
    assert.equal((await postPre(ag2, '/auth/redefinir', { token, senha: 'Nova frase de teste 2026' })).status, 200);
    assert.equal((await sessao.ag.get('/auth/eu')).status, 401);
    const expirado = t.ctx.criarTokenSenha(1, 30);
    t.ctx.db.prepare('UPDATE tokens_senha SET expira_em = 0 WHERE usado_em IS NULL').run();
    assert.equal((await postPre(ag2, '/auth/redefinir', { token: expirado, senha: 'Outra frase de teste 2026' })).status, 400);
  });

  test('tokens e senhas não aparecem em texto puro no banco', async () => {
    const t = novoApp(); const id = t.criar('hugo@exemplo.com');
    const token = t.ctx.criarTokenSenha(id, 30);
    const dump = JSON.stringify(t.ctx.db.prepare('SELECT * FROM tokens_senha').all()) + JSON.stringify(t.ctx.db.prepare('SELECT * FROM usuarios').all());
    assert.ok(!dump.includes(token)); assert.ok(!dump.includes(SENHA));
    assert.ok(!JSON.stringify(t.ctx.db.prepare('SELECT * FROM auditoria').all()).includes(SENHA));
  });
});

describe('Cabeçalhos, CORS, limites e erros', () => {
  test('cabeçalhos de segurança presentes e sem identificação do servidor', async () => {
    const r = await request(novoApp().app).get('/login.html');
    const csp = r.headers['content-security-policy'];
    assert.match(csp, /script-src 'self'/); assert.match(csp, /frame-ancestors 'none'/); assert.match(csp, /object-src 'none'/);
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
    assert.equal(r.headers['referrer-policy'], 'no-referrer');
    assert.ok(r.headers['permissions-policy']);
    assert.equal(r.headers['x-powered-by'], undefined);
  });

  test('HSTS e redirecionamento para HTTPS quando configurado', async () => {
    const { app } = novoApp({ forcarHttps: true });
    const r = await request(app).get('/login.html');
    assert.equal(r.status, 308); assert.match(r.headers.location, /^https:/);
  });

  test('CORS não autoriza origens fora da lista', async () => {
    const { app } = novoApp({ origensPermitidas: ['https://permitida.exemplo.com'] });
    assert.equal((await request(app).get('/auth/config').set('Origin', 'https://outra.com')).headers['access-control-allow-origin'], undefined);
    assert.equal((await request(app).get('/auth/config').set('Origin', 'https://permitida.exemplo.com')).headers['access-control-allow-origin'], 'https://permitida.exemplo.com');
  });

  test('limite de tentativas por IP nas rotas de autenticação', async () => {
    const t = novoApp({ limiteAuth: 3 }); t.criar('ivo@exemplo.com');
    const ag = request.agent(t.app); const c = await csrfPre(ag);
    const st = [];
    for (let i = 0; i < 4; i++) st.push((await ag.post('/auth/login').set('X-CSRF-Token', c).send({ email: 'ivo@exemplo.com', senha: 'errada errada' })).status);
    assert.deepEqual(st, [401, 401, 401, 429]);
  });

  test('rotas inexistentes respondem 404 sem detalhes internos', async () => {
    const r = await request(novoApp().app).get('/api/nao-existe');
    assert.equal(r.status, 401); // privada: primeiro exige sessão
    const r2 = await request(novoApp().app).get('/auth/nao-existe');
    assert.equal(r2.status, 404); assert.deepEqual(Object.keys(r2.body).sort(), ['codigo', 'erro']);
  });
});

describe('Política de senha', () => {
  const { validarSenha } = require('../src/auth/politica-senha');
  test('rejeita curtas, comuns e com nome ou e-mail; aceita frases longas', () => {
    assert.ok(validarSenha('curta').length);
    assert.ok(validarSenha('senha1234567').length);
    assert.ok(validarSenha('eduardo.reis2026!', { email: 'eduardo.reis@exemplo.com' }).length);
    assert.ok(validarSenha('Minha senha do Valmir 1', { nome: 'Valmir Neto' }).length);
    assert.deepEqual(validarSenha('Colheita de soja em março 2027'), []);
  });
});
