(async function () {
  const aviso = document.getElementById('aviso');
  const form = document.getElementById('form');
  const btn = document.getElementById('confirmar');
  let estado;
  try {
    const r = await fetch('/auth/mfa/estado', { credentials: 'same-origin' });
    if (r.status === 401) return location.replace('/login.html?expirou=1');
    estado = await r.json();
  } catch { return SH.aviso(aviso, 'erro', 'Sem conexão com o servidor.'); }

  if (estado.estagio === 'mfa_cadastro') {
    document.getElementById('cadastro').classList.remove('oculto');
    document.getElementById('sub').textContent = 'Cadastre o aplicativo autenticador para concluir o acesso.';
    try {
      const c = await SH.enviar('/auth/mfa/cadastro/iniciar', {}, { csrf: estado.csrf });
      document.getElementById('qr').src = c.qr;
      document.getElementById('chave').textContent = c.segredo;
    } catch (e) { SH.aviso(aviso, 'erro', e.message); }
  }
  document.getElementById('codigo').focus();

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const codigo = form.codigo.value.replace(/\D/g, '');
    if (codigo.length !== 6) return SH.aviso(aviso, 'erro', 'O código tem 6 dígitos.');
    SH.ocupado(btn, true, 'Verificando…');
    const rota = estado.estagio === 'mfa_cadastro' ? '/auth/mfa/cadastro/confirmar' : '/auth/mfa/verificar';
    try {
      const r = await SH.enviar(rota, { codigo }, { csrf: estado.csrf });
      location.assign(r.proximo || '/');
    } catch (err) {
      form.codigo.value = '';
      if (err.codigo === 'conta_bloqueada' || err.status === 401 && err.codigo !== 'mfa_invalido') return location.replace('/login.html');
      SH.aviso(aviso, 'erro', err.message);
      SH.ocupado(btn, false);
    }
  });
  document.getElementById('cancelar').addEventListener('click', async () => {
    try { await SH.enviar('/auth/logout', {}, { csrf: estado.csrf }); } catch { /* segue para o login */ }
    location.replace('/login.html?saiu=1');
  });
})();
