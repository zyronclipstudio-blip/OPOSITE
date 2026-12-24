# OPOSITE remote MCP deployment gates

Remote MCP is optional and must remain disabled until all provider credentials and production schema changes are ready.

## Required production configuration

- `OPOSITE_MCP_ENABLED=true`
- `OPOSITE_PUBLIC_ORIGIN=https://oposite-production.up.railway.app`
- `OPOSITE_MCP_ISSUER_URL` and `OPOSITE_MCP_RESOURCE_URL`
- `OPOSITE_MCP_ALLOWED_HOSTS` containing only the exact public OPOSITE host
- `OPOSITE_EMAIL_FROM` and `RESEND_API_KEY` for verified-email delivery
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and the exact Google callback URI

Do not enable the server with missing issuer, resource, or Host allowlist values. Startup must fail closed.

## Release checklist

1. Apply the MCP identity, approval, execution, and foreign-key-index migrations to the intended production Supabase project.
2. Confirm browser roles have no access to backend-managed MCP tables and service_role retains required access.
3. Verify email registration, verification, resend, login, logout, CSRF protection, Google OIDC, OAuth discovery, PKCE, consent, refresh rotation, expiry, and revocation.
4. Verify read-only discovery works without execution scope.
5. Verify action requests only queue approvals, and that a one-time execution still requires account approval, target authorization, Guardian checks, and the existing run pipeline.
6. Confirm a disconnected or revoked client cannot reuse old access or refresh tokens.
7. Keep MCP disabled until every item above passes.

Provider secrets must be entered in Railway's secret-variable UI. Never commit them to Git.
