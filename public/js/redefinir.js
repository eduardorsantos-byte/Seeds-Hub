(function () {
  // O token vem no fragmento (#token=...), que o navegador não envia ao servidor nem a logs de proxy.
  const token = new URLSearchParams(location.hash.slice(1)).get('token');
  history.replaceState(null, '', location.pathname);
  const form = document.getElementById('form'), aviso = document.getElementById('aviso'), btn = document.getElementById('salvar');
  const forca = document.getElementById('forca');
  if (!token) { SH.aviso(aviso, 'erro', 'Link inválido. Solicite um novo em "Esqueci minha senha".'); form.classList.add('oculto'); return; }
  form.senha.addEventListener('input', () => {
    const n = form.senha.value.length;
    forca.textContent = n < 12 ? `Faltam ${12 - n} caracteres.` : 'Comprimento adequado.';
    forca.style.color = n < 12 ? 'var(--muted)' : 'var(--ok)';
  });
  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (form.senha.value !== form.confirma.value) return SH.aviso(aviso, 'erro', 'As senhas não conferem.');
    if (form.senha.value.length < 12) return SH.aviso(aviso, 'erro', 'A senha deve ter ao menos 12 caracteres.');
    SH.ocupado(btn, true, 'Salvando…');
    try {
      const r = await SH.enviar('/auth/redefinir', { token, senha: form.senha.value });
      location.replace(r.proximo || '/login.html?redefinida=1');
    } catch (err) { SH.aviso(aviso, 'erro', err.message, err.erros); SH.ocupado(btn, false); }
  });
})();
