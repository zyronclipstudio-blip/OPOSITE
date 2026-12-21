# OPOSITE account identity and MCP connection

## Intended user experience

1. Create an OPOSITE account using email/password or Google sign-in.
2. Open **Integrations → Connect an AI client**.
3. Choose ChatGPT, Claude, Cursor, or another compatible MCP client.
4. Connect to the single remote endpoint: `https://oposite-production.up.railway.app/mcp/`.
5. The client discovers OPOSITE OAuth metadata, redirects the user to OPOSITE authorization, and asks for consent.
6. OPOSITE issues a short-lived per-user/per-client grant using Authorization Code + PKCE (S256).
7. The user can inspect and revoke individual client connections in OPOSITE.

Client setup differs. The dashboard must show client-specific instructions and must not imply every ChatGPT account or workspace supports custom remote MCP servers. The current MCP Python SDK provides the protected-resource side (token verification and RFC 9728 metadata); OPOSITE must separately implement its OAuth authorization-server endpoints for account login, consent, code exchange, refresh, and revocation. Do not rely on the SDK's embedded legacy authorization-server provider for a new deployment.

## Identity choices

- Email/password: OPOSITE-owned credentials, scrypt password hashes, verified email before MCP authorization, rate limits, secure sessions, password reset and account recovery.
- Google: Google OpenID Connect Authorization Code flow. Validate issuer, audience, signature, nonce, expiry, and verified email server-side. Link identities only after proving control of both accounts; never auto-link solely because email strings match.
- No Supabase Auth. Railway remains the application host. Existing backend-only database REST persistence is retained unless a separately approved database migration changes it.

## OAuth and token requirements

- Authorization Code + PKCE S256; exact redirect URI matching.
- OAuth discovery and protected-resource metadata required by MCP clients.
- Dynamic Client Registration only where needed and with strict validation.
- Keep OAuth authorization-server responsibilities separate from the MCP resource server. The MCP SDK's current recommended model is a resource server with a token verifier; it does not supply OPOSITE's login page, consent UI, or token issuer.
- Short-lived opaque access tokens; hashed at rest; refresh-token rotation and reuse detection.
- Narrow scopes; separate read-only discovery from tool execution.
- Revocation per client; account-wide session revocation; audit events.
- CSRF/state protection, secure HttpOnly/SameSite cookies, HTTPS-only cookies, Origin/Host checks, rate limits, and generic login errors.
- Never accept a client-supplied browser session ID as identity.
- No execution tool until the OAuth subject maps to an OPOSITE account and an authorized target context. Every action must reuse parser, Guardian, authorization attestation, per-run confirmation, rate limits, and audit logging. Never call `registry.run()` directly from MCP.

## Current implementation status

This branch stages the identity/OAuth persistence schema and cryptographic primitives with unit tests added (not yet observed passing in CI). It does **not** yet provide registration/login routes, Google callback handling, OAuth authorization/token/revocation endpoints, account UI, MCP execution, or a working external-client connection. The MCP endpoint remains disabled by default. The migration is not applied to production.

## Before production

- Add and test email verification, password reset, Google OIDC callback, secure cookie sessions, and account recovery.
- Implement MCP OAuth discovery, authorization, token, refresh, revocation, and dynamic registration as required by supported clients.
- Add consent and integrations/revocation UI.
- Add MCP tools for safe workflow preview, tool status, execution, and job monitoring through shared guarded services.
- Test cross-account isolation, token expiry/revocation, PKCE, CSRF, replay, rate limiting, and Guardian enforcement with at least two test accounts and MCP Inspector.
- Apply database migration only after review and explicit approval.
- Enable the endpoint on Railway only after staging tests and explicit deployment approval.
