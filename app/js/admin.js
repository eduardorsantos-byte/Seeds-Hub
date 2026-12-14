'use strict';
// Área administrativa. Todo conteúdo vindo do servidor é escapado antes de ir para a tela.
(function () {
  let SESSAO = null, USUARIOS = [], MATRIZ = null;
  const $ = id => document.getElementById(id);
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const data = ms => ms ? new Date(ms).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' }) : '—';

  async function api(url, { method = 'GET', corpo } = {}) {
    let r;
    try {
      r = await fetch(url, { method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': SESSAO ? SESSAO.csrf : '' }, body: corpo ? JSON.stringify(corpo) : undefined });
    } catch { throw new Error('Sem conexão com o servidor.'); }
    if (r.status === 401) { location.replace('/login.html?expirou=1'); throw new Error('Sessão expirada.'); }
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(d.erro || 'Não foi possível concluir.'), { status: r.status });
    return d;
  }
  function aviso(tipo, texto) {
    const el = $('aviso'); el.className = `aviso on ${tipo}`; el.textContent = texto; el.focus();
    clearTimeout(el._t); el._t = setTimeout(() => { el.className = 'aviso'; }, 7000);
  }
  function modal(titulo, html, { confirmar = 'Confirmar', soFechar = false } = {}) {
    return new Promise(res => {
      $('mTitulo').textContent = titulo; $('mCorpo').innerHTML = html;
      $('mOk').textContent = soFechar ? 'Fechar' : confirmar; $('mCancelar').hidden = soFechar;
      $('modal').classList.remove('oculto'); $('mOk').focus();
      const fim = v => { $('modal').classList.add('oculto'); $('mOk').onclick = $('mCancelar').onclick = null; res(v); };
      $('mOk').onclick = () => fim(true); $('mCancelar').onclick = () => fim(false);
    });
  }
  const mostrarLink = (link, nome) => modal('Link de definição de senha',
    `<p style="font-size:13px">Envie a <b>${esc(nome)}</b> por um canal seguro (ex.: Teams corporativo). O link é de uso único, vale por 24 horas e <b>não será exibido de novo</b>.</p><span class="link">${esc(link)}</span>`,
    { soFechar: true });

  // ---------- Usuários ----------
  function renderUsuarios() {
    const f = $('filtro').value.trim().toLowerCase();
    const lista = USUARIOS.filter(u => !f || u.nome.toLowerCase().includes(f) || u.email.toLowerCase().includes(f));
    $('tUsuarios').innerHTML = lista.map(u => `
      <tr>
        <td><b>${esc(u.nome)}</b><small>${esc(u.email)}</small></td>
        <td>${esc(MATRIZ.perfis.find(p => p.perfil === u.perfil)?.nome || u.perfil)}</td>
        <td>${u.escopo.includes('*') ? 'Todos' : esc(u.escopo.join(', '))}</td>
        <td>${u.metodo === 'sso' ? '<span class="tag t-info">SSO</span>' : '<span class="tag t-neutro">Local</span>'}${u.perfil === 'admin' ? (u.mfa ? '<span class="tag t-ok">MFA</span>' : '<span class="tag t-alerta">MFA pendente</span>') : ''}${u.metodo === 'local' && !u.senhaDefinida ? '<span class="tag t-alerta">Senha não definida</span>' : ''}</td>
        <td>${u.ativo ? '<span class="tag t-ok">Ativa</span>' : '<span class="tag t-erro">Desativada</span>'}${u.bloqueado ? '<span class="tag t-erro">Bloqueada</span>' : ''}<small>${u.sessoesAtivas} sessão(ões)</small></td>
        <td>${data(u.ultimoLogin)}</td>
        <td><button class="btn-mini" data-editar="${u.id}">Editar</button></td>
      </tr>`).join('') || '<tr><td colspan="7">Nenhum usuário.</td></tr>';
  }
  async function carregarUsuarios() { USUARIOS = (await api('/api/admin/usuarios')).usuarios; renderUsuarios(); }

  function limparForm() {
    $('formUsuario').reset(); $('uId').value = ''; $('uEscopo').value = '*'; $('uEmail').disabled = false;
    $('formTitulo').textContent = 'Novo usuário'; $('salvar').textContent = 'Criar usuário';
    ['cancelarEdicao', 'acoesConta', 'linhaAtivo'].forEach(i => $(i).classList.add('oculto'));
  }
  function editar(id) {
    const u = USUARIOS.find(x => x.id === id); if (!u) return;
    $('uId').value = u.id; $('uNome').value = u.nome; $('uEmail').value = u.email; $('uEmail').disabled = true;
    $('uPerfil').value = u.perfil; $('uMetodo').value = u.metodo; $('uEscopo').value = u.escopo.join(', '); $('uAtivo').checked = u.ativo;
    $('formTitulo').textContent = `Editar · ${u.nome}`; $('salvar').textContent = 'Salvar alterações';
    ['cancelarEdicao', 'acoesConta', 'linhaAtivo'].forEach(i => $(i).classList.remove('oculto'));
    document.querySelector('[data-op="link-senha"]').hidden = u.metodo !== 'local';
    $('uNome').focus();
  }
  const lerEscopo = () => $('uEscopo').value.split(',').map(s => s.trim()).filter(Boolean);

  $('formUsuario').addEventListener('submit', async e => {
    e.preventDefault();
    const id = Number($('uId').value);
    const corpo = { nome: $('uNome').value.trim(), perfil: $('uPerfil').value, metodo: $('uMetodo').value, escopo: lerEscopo() };
    if (corpo.escopo.some(c => !/^(\*|\d{4})$/.test(c))) return aviso('erro', 'Escopo inválido. Use * ou códigos de 4 dígitos.');
    try {
      if (id) {
        const u = USUARIOS.find(x => x.id === id);
        if (u.ativo && !$('uAtivo').checked && !await modal('Desativar conta', `<p>${esc(u.nome)} perderá o acesso imediatamente e as sessões abertas serão encerradas.</p>`, { confirmar: 'Desativar' })) return;
        const r = await api(`/api/admin/usuarios/${id}`, { method: 'PATCH', corpo: { ...corpo, ativo: $('uAtivo').checked } });
        aviso('ok', 'Usuário atualizado.' + (r.sessoesRevogadas ? ` ${r.sessoesRevogadas} sessão(ões) encerrada(s).` : ''));
      } else {
        const r = await api('/api/admin/usuarios', { method: 'POST', corpo: { ...corpo, email: $('uEmail').value.trim() } });
        aviso('ok', 'Usuário criado.');
        if (r.linkDefinicaoSenha) await mostrarLink(r.linkDefinicaoSenha, r.usuario.nome);
      }
      limparForm(); await carregarUsuarios();
    } catch (err) { aviso('erro', err.message); }
  });
  $('cancelarEdicao').addEventListener('click', limparForm);
  $('filtro').addEventListener('input', renderUsuarios);
  $('tUsuarios').addEventListener('click', e => { const b = e.target.closest('[data-editar]'); if (b) editar(Number(b.dataset.editar)); });

  const TEXTOS_OP = {
    'link-senha': ['Gerar link de senha', 'Um novo link de uso único será gerado e o anterior deixará de valer.'],
    desbloquear: ['Desbloquear conta', 'As tentativas de login falhas serão zeradas.'],
    'revogar-sessoes': ['Encerrar sessões', 'A pessoa precisará entrar novamente em todos os dispositivos.'],
    'resetar-mfa': ['Redefinir MFA', 'O app autenticador atual deixará de valer. No próximo login, a pessoa cadastrará um novo.'],
  };
  $('acoesConta').addEventListener('click', async e => {
    const b = e.target.closest('[data-op]'); if (!b) return;
    const id = Number($('uId').value), u = USUARIOS.find(x => x.id === id), [t, txt] = TEXTOS_OP[b.dataset.op];
    if (!await modal(t, `<p>${esc(txt)}</p><p style="margin-top:8px"><b>${esc(u.nome)}</b> · ${esc(u.email)}</p>`)) return;
    try {
      const r = await api(`/api/admin/usuarios/${id}/${b.dataset.op}`, { method: 'POST', corpo: {} });
      if (r.linkDefinicaoSenha) await mostrarLink(r.linkDefinicaoSenha, u.nome);
      else aviso('ok', `${t}: concluído.`);
      await carregarUsuarios(); editar(id);
    } catch (err) { aviso('erro', err.message); }
  });

  // ---------- Matriz ----------
  function renderMatriz() {
    const mods = Object.entries(MATRIZ.modulos);
    $('tMatriz').innerHTML = `<thead><tr><th>Perfil</th>${mods.map(([, n]) => `<th>${esc(n)}</th>`).join('')}</tr></thead><tbody>` +
      MATRIZ.perfis.map(p => `<tr><td><b>${esc(p.nome)}</b><small>${esc(p.descricao)}</small></td>${mods.map(([m]) =>
        `<td>${(p.modulos[m] || []).map(a => `<span class="tag ${a === 'consultar' ? 't-neutro' : a === 'administrar' ? 't-erro' : 't-ok'}">${esc(a)}</span>`).join('') || '<span class="ajuda">—</span>'}</td>`).join('')}</tr>`).join('') + '</tbody>';
  }

  // ---------- Auditoria ----------
  const COR = { ok: 't-ok', falha: 't-erro', negado: 't-erro', bloqueado: 't-erro', parcial: 't-alerta', ignorado: 't-neutro' };
  async function carregarAuditoria() {
    const ev = $('fEvento').value;
    const { eventos } = await api('/api/admin/auditoria?limite=300' + (ev ? '&evento=' + encodeURIComponent(ev) : ''));
    $('tAud').innerHTML = eventos.map(a => `<tr><td>${data(a.quando)}</td><td>${esc(a.email || '—')}</td><td>${esc(a.evento)}</td>
      <td><span class="tag ${COR[a.resultado] || 't-neutro'}">${esc(a.resultado)}</span></td><td>${esc(a.detalhe || '')}</td><td>${esc(a.ip || '')}</td></tr>`).join('')
      || '<tr><td colspan="6">Sem eventos.</td></tr>';
  }
  ['login', 'login_sso', 'logout', 'mfa', 'mfa_cadastrado', 'conta_bloqueada', 'acesso_negado', 'csrf_rejeitado', 'limite_excedido',
    'senha_redefinida', 'senha_redefinicao_solicitada', 'usuario_criado', 'usuario_alterado', 'sessoes_revogadas', 'operacao', 'consulta']
    .forEach(e => $('fEvento').insertAdjacentHTML('beforeend', `<option value="${e}">${e}</option>`));
  $('fEvento').addEventListener('change', () => carregarAuditoria().catch(err => aviso('erro', err.message)));
  $('atualizarAud').addEventListener('click', () => carregarAuditoria().catch(err => aviso('erro', err.message)));

  // ---------- Abas e sessão ----------
  document.querySelectorAll('[data-aba]').forEach(b => b.addEventListener('click', () => {
    document.querySelectorAll('[data-aba]').forEach(x => x.classList.toggle('on', x === b));
    document.querySelectorAll('[data-painel]').forEach(p => p.classList.toggle('oculto', p.dataset.painel !== b.dataset.aba));
    if (b.dataset.aba === 'auditoria') carregarAuditoria().catch(err => aviso('erro', err.message));
  }));
  $('sair').addEventListener('click', async () => { try { await api('/auth/logout', { method: 'POST', corpo: {} }); } catch { /* segue */ } location.replace('/login.html?saiu=1'); });

  (async () => {
    try {
      SESSAO = await api('/auth/eu');
      $('quem').textContent = SESSAO.nome;
      MATRIZ = await api('/api/admin/matriz');
      $('uPerfil').innerHTML = MATRIZ.perfis.map(p => `<option value="${esc(p.perfil)}">${esc(p.nome)}</option>`).join('');
      renderMatriz(); await carregarUsuarios();
    } catch (err) { aviso('erro', err.message); }
  })();
})();
