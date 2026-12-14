(function () {
  const form = document.getElementById('form'), aviso = document.getElementById('aviso'), btn = document.getElementById('enviar');
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const email = form.email.value.trim();
    if (!email) return SH.aviso(aviso, 'erro', 'Informe o e-mail.');
    if (!SH_DOMINIO.permitido(email)) return SH.aviso(aviso, 'erro', SH_DOMINIO.mensagem());
    SH.ocupado(btn, true, 'Enviando…');
    try {
      const r = await SH.enviar('/auth/esqueci', { email });
      SH.aviso(aviso, 'ok', r.mensagem);
      form.reset();
    } catch (err) { SH.aviso(aviso, 'erro', err.message); }
    SH.ocupado(btn, false);
  });
})();
