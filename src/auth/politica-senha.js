'use strict';
// Política de senha forte: ao menos 12 caracteres com letra maiúscula, letra minúscula, número e símbolo;
// sem senhas comuns, sem repetir um só caractere e sem conter o nome ou o e-mail da pessoa.
const REQUISITOS = [
  { id: 'tamanho', texto: 'Ao menos 12 caracteres', ok: s => s.length >= 12 },
  { id: 'maiuscula', texto: 'Uma letra maiúscula', ok: s => /\p{Lu}/u.test(s) },
  { id: 'minuscula', texto: 'Uma letra minúscula', ok: s => /\p{Ll}/u.test(s) },
  { id: 'numero', texto: 'Um número', ok: s => /\d/.test(s) },
  { id: 'simbolo', texto: 'Um símbolo (ex.: ! @ # $ % & *)', ok: s => /[^\p{L}\d\s]/u.test(s) },
];
const COMUNS = new Set([
  '123456789012', 'senha1234567', 'senhasenha12', 'qwertyuiop12', 'password1234', 'administrador',
  'slcsementes1', 'slcagricola1', 'seedshub1234', 'sementes2026', 'sementes2027', 'mudar@123456',
  'trocar123456', 'abcdefghijkl', '000000000000', '111111111111', 'aaaaaaaaaaaa', 'welcome12345',
]);

function validarSenha(senha, { email = '', nome = '' } = {}) {
  const erros = [];
  const s = String(senha || '');
  for (const r of REQUISITOS) if (!r.ok(s)) erros.push(`Falta: ${r.texto.toLowerCase()}.`);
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

module.exports = { validarSenha, REQUISITOS };
