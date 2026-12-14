'use strict';
// Primitivas criptográficas: hash de senha (scrypt com salt), tokens aleatórios,
// comparação em tempo constante e cifragem AES-256-GCM para segredos de MFA em repouso.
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

function chaveDe(segredo) {
  return crypto.createHash('sha256').update(segredo).digest();
}
function cifrar(texto, segredo) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', chaveDe(segredo), iv);
  const enc = Buffer.concat([c.update(texto, 'utf8'), c.final()]);
  return `v1.${iv.toString('base64url')}.${c.getAuthTag().toString('base64url')}.${enc.toString('base64url')}`;
}
function decifrar(pacote, segredo) {
  const [v, iv, tag, enc] = String(pacote).split('.');
  if (v !== 'v1') throw new Error('formato de segredo desconhecido');
  const d = crypto.createDecipheriv('aes-256-gcm', chaveDe(segredo), Buffer.from(iv, 'base64url'));
  d.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([d.update(Buffer.from(enc, 'base64url')), d.final()]).toString('utf8');
}

module.exports = { hashSenha, verificarSenha, HASH_FICTICIO, tokenAleatorio, sha256, hmac, iguais, cifrar, decifrar };
