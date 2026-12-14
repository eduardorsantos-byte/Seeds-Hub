(function () {
  const c = new URLSearchParams(location.search).get('c');
  const t = {
    403: ['Acesso não permitido', 'Seu perfil não tem acesso a esta área. Se precisar, fale com o administrador do Hub.'],
    500: ['Algo deu errado', 'Tivemos um erro interno. Tente novamente em instantes.'],
  }[c];
  if (t) {
    document.getElementById('codigo').textContent = c;
    document.getElementById('titulo').textContent = t[0];
    document.getElementById('texto').textContent = t[1];
  }
})();
