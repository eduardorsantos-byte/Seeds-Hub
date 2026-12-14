(function () {
  // O token vem no fragmento (#token=...), que o navegador não envia ao servidor nem a logs de proxy.
  const token = new URLSearchParams(location.hash.slice(1)).get('token');
  history.replaceState(null, '', location.pathname);
  const form = document.getElementById('form'), aviso = document.getElementById('aviso'), btn = document.getElementById('salvar');
  const lista = document.getElementById('requisitos');
  if (!token) { SH.aviso(aviso, 'erro', 'Link inválido. Solicite um novo em "Esqueci minha senha".'); form.classList.add('oculto'); return; }

  // Mesmas regras do servidor, exibidas enquanto a pessoa digita.
  const REGRAS = {
    tamanho: s => s.length >= 12, maiuscula: s => /\p{Lu}/u.test(s), minuscula: s => /\p{Ll}/u.test(s),
    numero: s => /\d/.test(s), simbolo: s => /[^\p{L}\d\s]/u.test(s),
  };
  let requisitos = [];
  function atualizar() {
    const s = form.senha.value;
    lista.innerHTML = '';
    requisitos.forEach(r => {
      const ok = REGRAS[r.id] ? REGRAS[r.id](s) : true;
      const li = document.createElement('li');
      li.className = ok ? 'ok' : '';
      li.textContent = (ok ? '✓ ' : '○ ') + r.texto;
      lista.appendChild(li);
    });
    return requisitos.every(r => !REGRAS[r.id] || REGRAS[r.id](s));
  }
  SH_DOMINIO.pronto.then(c => { requisitos = c.requisitosSenha || []; atualizar(); });
  form.senha.addEventListener('input', atualizar);

  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (!atualizar()) return SH.aviso(aviso, 'erro', 'A senha ainda não atende a todos os requisitos.');
    if (form.senha.value !== form.confirma.value) return SH.aviso(aviso, 'erro', 'As senhas não conferem.');
    SH.ocupado(btn, true, 'Salvando…');
    try {
      const r = await SH.enviar('/auth/redefinir', { token, senha: form.senha.value });
      location.replace(r.proximo || '/login.html?redefinida=1');
    } catch (err) { SH.aviso(aviso, 'erro', err.message, err.erros); SH.ocupado(btn, false); }
  });
})();
