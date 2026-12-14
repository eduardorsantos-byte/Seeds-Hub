(function () {
  const q = new URLSearchParams(location.search);
  const aviso = document.getElementById('aviso');
  const msgs = {
    expirou: ['info', 'Sua sessão expirou por inatividade. Entre novamente.'],
    saiu: ['ok', 'Você saiu do Seeds Hub.'],
    redefinida: ['ok', 'Senha definida. Entre com a nova senha.'],
  };
  for (const k of Object.keys(msgs)) if (q.has(k)) SH.aviso(aviso, ...msgs[k]);
  if (q.get('erro') === 'sso') SH.aviso(aviso, 'erro', 'Não foi possível entrar com a conta Microsoft. Verifique se seu acesso ao Hub foi liberado.');
  if (q.get('erro') === 'sso_indisponivel') SH.aviso(aviso, 'info', 'O acesso com Microsoft ainda não está configurado neste ambiente.');

  fetch('/auth/config').then(r => r.json()).then(c => {
    if (c.sso) document.getElementById('blocoSso').classList.remove('oculto');
    const nomes = { desenvolvimento: 'Desenvolvimento', homologacao: 'Homologação', producao: 'Produção' };
    document.getElementById('ambiente').textContent = nomes[c.ambiente] || c.ambiente;
  }).catch(() => {});

  const form = document.getElementById('form');
  const btn = document.getElementById('entrar');
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const email = form.email.value.trim(), senha = form.senha.value;
    form.email.setAttribute('aria-invalid', String(!email)); form.senha.setAttribute('aria-invalid', String(!senha));
    if (!email || !senha) return SH.aviso(aviso, 'erro', 'Informe o e-mail e a senha.');
    SH.ocupado(btn, true, 'Entrando…');
    try {
      const r = await SH.enviar('/auth/login' + (q.get('proximo') ? '?proximo=' + encodeURIComponent(q.get('proximo')) : ''), { email, senha });
      location.assign(r.proximo || '/');
    } catch (err) {
      form.senha.value = '';
      SH.aviso(aviso, 'erro', err.message);
      SH.ocupado(btn, false);
    }
  });
})();
