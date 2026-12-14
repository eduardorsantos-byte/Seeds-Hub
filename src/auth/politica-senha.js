'use strict';
// Política de senha: comprimento mínimo, lista de senhas comuns e proibição de conter nome ou e-mail.
// Segue a linha do NIST SP 800-63B: comprimento e bloqueio de senhas conhecidas, sem regras de composição forçada.
const COMUNS = new Set([
  '123456789012', 'senha1234567', 'senhasenha12', 'qwertyuiop12', 'password1234', 'administrador',
  'slcsementes1', 'slcagricola1', 'seedshub1234', 'sementes2026', 'sementes2027', 'mudar@123456',
  'trocar123456', 'abcdefghijkl', '000000000000', '111111111111', 'aaaaaaaaaaaa', 'welcome12345',
]);

function validarSenha(senha, { email = '', nome = '' } = {}) {
  const erros = [];
  const s = String(senha || '');
  if (s.length < 12) erros.push('A senha deve ter ao menos 12 caracteres.');
  if (s.length > 128) erros.push('A senha deve ter no máximo 128 caracteres.');
  const baixa = s.toLowerCase();
  if (COMUNS.has(baixa)) erros.push('Essa senha é muito comum. Escolha outra.');
  if (/^(.)\1+$/.test(s)) erros.push('A senha não pode repetir um único caractere.');
  const usuarioEmail = String(email).split('@')[0].toLowerCase();
  if (usuarioEmail.length >= 3 && baixa.includes(usuarioEmail)) erros.push('A senha não pode conter seu e-mail.');
  String(nome).toLowerCase().split(/\s+/).filter(p => p.length >= 4)
    .forEach(p => { if (baixa.includes(p)) erros.push('A senha não pode conter seu nome.'); });
  return [...new Set(erros)];
}

module.exports = { validarSenha };
