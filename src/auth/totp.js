'use strict';
// TOTP (RFC 6238) para MFA administrativo. Compatível com Microsoft Authenticator e Google Authenticator.
const crypto = require('crypto');

const ALFABETO = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32(buf) {
  let bits = 0, valor = 0, saida = '';
  for (const byte of buf) {
    valor = (valor << 8) | byte; bits += 8;
    while (bits >= 5) { saida += ALFABETO[(valor >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) saida += ALFABETO[(valor << (5 - bits)) & 31];
  return saida;
}
function deBase32(txt) {
  let bits = 0, valor = 0; const out = [];
  for (const c of txt.replace(/=+$/, '').toUpperCase()) {
    const i = ALFABETO.indexOf(c); if (i < 0) continue;
    valor = (valor << 5) | i; bits += 5;
    if (bits >= 8) { out.push((valor >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

const gerarSegredo = () => base32(crypto.randomBytes(20));
const passoAtual = (agora = Date.now()) => Math.floor(agora / 30000);

function codigo(segredo, passo) {
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(passo));
  const h = crypto.createHmac('sha1', deBase32(segredo)).update(msg).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1e6).padStart(6, '0');
}

// Retorna o passo válido (para impedir reutilização do mesmo código) ou null.
function verificar(segredo, informado, { janela = 1, ultimoPasso = null, agora = Date.now() } = {}) {
  if (!/^\d{6}$/.test(String(informado))) return null;
  const atual = passoAtual(agora);
  for (let d = -janela; d <= janela; d++) {
    const p = atual + d;
    if (ultimoPasso !== null && p <= ultimoPasso) continue;
    const esperado = Buffer.from(codigo(segredo, p));
    if (crypto.timingSafeEqual(esperado, Buffer.from(String(informado)))) return p;
  }
  return null;
}

const urlOtpauth = (segredo, conta) =>
  `otpauth://totp/${encodeURIComponent('Seeds Hub:' + conta)}?secret=${segredo}&issuer=${encodeURIComponent('Seeds Hub')}&algorithm=SHA1&digits=6&period=30`;

module.exports = { gerarSegredo, codigo, verificar, passoAtual, urlOtpauth };
