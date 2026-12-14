'use strict';
const { config, validar } = require('./config');
const { criarApp } = require('./app');

const erros = validar(config);
if (erros.length) {
  console.error('Configuração inválida:\n- ' + erros.join('\n- ') + '\nVeja o arquivo .env.example.');
  process.exit(1);
}

const { app } = criarApp(config);
app.listen(config.porta, () => {
  console.log(`Seeds Hub · ambiente ${config.ambiente} · ${config.urlBase} (porta ${config.porta})`);
  if (!config.ssoHabilitado) console.log('SSO Microsoft Entra ID desabilitado: parâmetros ENTRA_* não configurados.');
});
