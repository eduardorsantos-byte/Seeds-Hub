// Cliente HTTP das páginas públicas: obtém o token CSRF pré-sessão e trata erros de forma uniforme.
(function () {
  let csrfPre = null;
  async function obterCsrf() {
    if (!csrfPre) csrfPre = (await (await fetch('/auth/csrf', { credentials: 'same-origin' })).json()).csrf;
    return csrfPre;
  }
  async function enviar(url, corpo, { csrf } = {}) {
    let r;
    try {
      r = await fetch(url, {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf || await obterCsrf() },
        body: JSON.stringify(corpo),
      });
    } catch {
      throw Object.assign(new Error('Sem conexão com o servidor. Verifique a rede e tente novamente.'), { codigo: 'rede' });
    }
    const dados = await r.json().catch(() => ({}));
    if (r.status === 403 && dados.codigo === 'csrf') csrfPre = null;
    if (!r.ok) throw Object.assign(new Error(dados.erro || 'Não foi possível concluir. Tente novamente.'), { codigo: dados.codigo, status: r.status, erros: dados.erros });
    return dados;
  }
  function aviso(el, tipo, texto, lista) {
    el.className = `aviso on ${tipo}`;
    el.textContent = texto;
    if (lista && lista.length > 1) {
      const ul = document.createElement('ul');
      lista.forEach(t => { const li = document.createElement('li'); li.textContent = t; ul.appendChild(li); });
      el.textContent = 'Revise a senha:'; el.appendChild(ul);
    }
    el.focus();
  }
  function ocupado(btn, sim, texto) {
    if (sim) { btn.dataset.txt = btn.textContent; btn.textContent = texto || 'Aguarde…'; btn.disabled = true; }
    else { btn.textContent = btn.dataset.txt || btn.textContent; btn.disabled = false; }
  }
  document.querySelectorAll('[data-alternar-senha]').forEach(b => b.addEventListener('click', () => {
    const i = document.getElementById(b.dataset.alternarSenha);
    const mostrar = i.type === 'password';
    i.type = mostrar ? 'text' : 'password';
    b.textContent = mostrar ? 'Ocultar' : 'Mostrar';
    b.setAttribute('aria-pressed', String(mostrar));
  }));
  window.SH = { enviar, aviso, ocupado };
})();
