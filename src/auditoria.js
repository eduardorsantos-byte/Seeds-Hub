'use strict';
// Trilha de auditoria: autenticação, mudanças de acesso, falhas de autorização e operações críticas.
// Nunca registra senhas, tokens, códigos de MFA ou segredos.

function criarAuditoria({ db }) {
  const ins = db.prepare(`INSERT INTO auditoria (quando, usuario_id, email, evento, resultado, detalhe, ip, requisicao)
                          VALUES (?, ?, ?, ?, ?, ?, ?, ?)`);
  return function auditar(req, { evento, resultado = 'ok', detalhe = null, usuario = null, email = null }) {
    const u = usuario || req?.usuario || null;
    const linha = [Date.now(), u?.id ?? null, (email || u?.email || null)?.slice(0, 254) ?? null, evento, resultado,
      detalhe ? String(detalhe).slice(0, 500) : null, req?.ip ?? null, req?.idReq ?? null];
    ins.run(...linha);
    if (process.env.NODE_ENV !== 'test') {
      console.log(JSON.stringify({ tipo: 'auditoria', quando: new Date(linha[0]).toISOString(), usuario: linha[2], evento, resultado, detalhe: linha[5], ip: linha[6], req: linha[7] }));
    }
  };
}

module.exports = { criarAuditoria };
