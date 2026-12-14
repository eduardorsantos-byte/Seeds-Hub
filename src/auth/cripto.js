'use strict';
// Primitivas criptográficas: hash de senha (scrypt com salt), tokens aleatórios,
// e comparação em tempo constante.
const crypto = require('crypto');

const SCRYPT = { N: 32768, r: 8, p: 1, keylen: 64, maxmem: 96 * 1024 * 1024 };

function hashSenha(senha) {
  const salt = crypto.randomBytes(16);
  const h = crypto.scryptSync(senha.normalize('NFKC'), salt, SCRYPT.keylen, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${h.toString('base64')}`;
}

function verificarSenha(senha, armazenado) {
  try {
    const [alg, N, r, p, salt, hash] = String(armazenado).split('$');
    if (alg !== 'scrypt') return false;
    const esperado = Buffer.from(hash, 'base64');
    const h = crypto.scryptSync(senha.normalize('NFKC'), Buffer.from(salt, 'base64'), esperado.length,
      { N: Number(N), r: Number(r), p: Number(p), maxmem: SCRYPT.maxmem });
    return crypto.timingSafeEqual(h, esperado);
  } catch {
    return false;
  }
}

// Hash fictício usado quando o usuário não existe: iguala o tempo de resposta (contra enumeração).
const HASH_FICTICIO = hashSenha(crypto.randomBytes(18).toString('base64'));

const tokenAleatorio = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
const sha256 = v => crypto.createHash('sha256').update(String(v)).digest('hex');
const hmac = (chave, v) => crypto.createHmac('sha256', chave).update(String(v)).digest('base64url');

function iguais(a, b) {
  const ba = Buffer.from(String(a ?? ''));
  const bb = Buffer.from(String(b ?? ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

module.exports = { hashSenha, verificarSenha, HASH_FICTICIO, tokenAleatorio, sha256, hmac, iguais };
