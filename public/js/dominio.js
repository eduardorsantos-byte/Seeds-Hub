// Regra de e-mail corporativo no navegador (o servidor confere de novo).
(function () {
  let cfg = { dominios: ['slcagricola.com.br'], tentativas: 3, bloqueioMin: 15, requisitosSenha: [] };
  const pronto = fetch('/auth/config', { credentials: 'same-origin' }).then(r => r.json()).then(c => { cfg = c; return c; }).catch(() => cfg);
  const permitido = email => cfg.dominios.includes(String(email).split('@').pop().toLowerCase());
  const mensagem = () => `Use seu e-mail corporativo ${cfg.dominios.map(d => '@' + d).join(' ou ')}.`;
  window.SH_DOMINIO = { pronto, permitido, mensagem, cfg: () => cfg };
})();
