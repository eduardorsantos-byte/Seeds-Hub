'use strict';
// Envio de e-mails transacionais (link de redefinição de senha).
// Em desenvolvimento e homologação, o link é exibido no console do servidor.
// Em produção, o envio precisa ser configurado com a TI (SMTP corporativo); até lá, nada sensível vai para o log.

function criarEmail({ cfg }) {
  return async function enviar({ para, assunto, texto }) {
    if (cfg.envioEmail === 'console' && !cfg.ehProducao) {
      console.log(`\n[e-mail · ${cfg.ambiente}] Para: ${para}\nAssunto: ${assunto}\n${texto}\n`);
      return { enviado: true, canal: 'console' };
    }
    if (cfg.envioEmail === 'smtp') {
      // Ponto de integração: SMTP corporativo a definir com a TI (host, porta, TLS, remetente, credencial).
      throw new Error('Envio SMTP ainda não configurado. Defina com a TI antes de produção.');
    }
    console.warn(`[e-mail] Envio não configurado no ambiente ${cfg.ambiente}. Mensagem para ${para} não enviada.`);
    return { enviado: false };
  };
}

module.exports = { criarEmail };
