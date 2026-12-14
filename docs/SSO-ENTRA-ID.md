# SSO com Microsoft Entra ID · parâmetros para a TI

O Seeds Hub usa OpenID Connect com fluxo *authorization code* + PKCE, `state` e `nonce`. O SSO fica desabilitado até que os quatro parâmetros obrigatórios existam no ambiente.

## O que a TI precisa criar (por ambiente)

| Item | Valor |
|---|---|
| Registro de aplicativo | "Seeds Hub · <ambiente>" no tenant corporativo, contas apenas deste diretório (single tenant) |
| URI de redirecionamento (Web) | `https://<domínio-do-ambiente>/auth/sso/retorno` |
| Credencial | Client secret (ou certificado, se a política exigir) guardado no cofre de segredos |
| Permissões | `openid`, `profile`, `email` (delegadas, sem consentimento de admin adicional) |
| Atribuição | "Atribuição de usuário obrigatória" ligada; grupo de segurança com quem pode acessar |
| Acesso condicional | MFA obrigatório para o aplicativo, ao menos para administradores do Hub |

## Variáveis de ambiente

```
ENTRA_TENANT_ID=<ID do diretório>
ENTRA_CLIENT_ID=<ID do aplicativo>
ENTRA_CLIENT_SECRET=<segredo, vindo do cofre>
ENTRA_REDIRECT_URI=https://<domínio>/auth/sso/retorno
ENTRA_EXIGIR_MFA_ADMIN=true
```

Se o MFA for garantido pelo acesso condicional e o token não trouxer o claim `amr`, defina `ENTRA_EXIGIR_MFA_ADMIN=false` e registre a decisão.

## Como a aplicação valida a identidade

1. Confere `state` (uso único, 10 min) e `nonce`; troca o código com PKCE.
2. Valida assinatura e emissor do token pela descoberta OIDC do tenant.
3. Confere que `tid` é o tenant configurado.
4. Localiza o usuário pelo `oid`; no primeiro acesso, pelo e-mail, e vincula o `oid`.
5. Exige que o usuário exista no Hub, esteja **ativo** e com método **SSO**. Identidade válida no Entra, mas sem habilitação no Hub, não entra.
6. Cria a sessão do Hub e registra `login_sso` na auditoria.

## Homologação sugerida

- Usuário habilitado entra e vê só os módulos do perfil.
- Usuário do tenant sem cadastro no Hub é recusado.
- Usuário desativado no Hub é recusado mesmo com sessão Microsoft ativa.
- Administrador sem MFA é recusado (se `ENTRA_EXIGIR_MFA_ADMIN=true`).
- Logout do Hub encerra a sessão do Hub.
