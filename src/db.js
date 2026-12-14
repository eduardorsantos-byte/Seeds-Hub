'use strict';
// Banco SQLite com migrações versionadas (PRAGMA user_version). Consultas sempre parametrizadas.
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

const MIGRACOES = [
  // v1 · estrutura inicial
  `
  CREATE TABLE usuarios (
    id INTEGER PRIMARY KEY,
    nome TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    perfil TEXT NOT NULL CHECK (perfil IN ('admin','gestor','analista','leitura')),
    escopo_cc TEXT NOT NULL DEFAULT '["*"]',
    senha_hash TEXT,
    ativo INTEGER NOT NULL DEFAULT 1,
    tentativas_falhas INTEGER NOT NULL DEFAULT 0,
    bloqueado_ate INTEGER,
    ultimo_login INTEGER,
    criado_em INTEGER NOT NULL,
    atualizado_em INTEGER NOT NULL
  );
  CREATE TABLE sessoes (
    id TEXT PRIMARY KEY,               -- SHA-256 do token; o token em si só existe no cookie
    usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    criado_em INTEGER NOT NULL,
    ultimo_acesso INTEGER NOT NULL,
    expira_em INTEGER NOT NULL,
    ip TEXT,
    agente TEXT
  );
  CREATE INDEX idx_sessoes_usuario ON sessoes(usuario_id);
  CREATE TABLE tokens_senha (
    id INTEGER PRIMARY KEY,
    usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expira_em INTEGER NOT NULL,
    usado_em INTEGER,
    criado_em INTEGER NOT NULL
  );
  CREATE TABLE auditoria (
    id INTEGER PRIMARY KEY,
    quando INTEGER NOT NULL,
    usuario_id INTEGER,
    email TEXT,
    evento TEXT NOT NULL,
    resultado TEXT NOT NULL,
    detalhe TEXT,
    ip TEXT,
    requisicao TEXT
  );
  CREATE INDEX idx_auditoria_quando ON auditoria(quando);
  `,
];

function abrir(arquivo) {
  if (arquivo !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(arquivo)), { recursive: true });
  const db = new Database(arquivo);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  const versao = db.pragma('user_version', { simple: true });
  for (let v = versao; v < MIGRACOES.length; v++) {
    db.transaction(() => {
      db.exec(MIGRACOES[v]);
      db.pragma(`user_version = ${v + 1}`);
    })();
  }
  return db;
}

module.exports = { abrir };
