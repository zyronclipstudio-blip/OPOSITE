# OPOSITE account identity and MCP connection

## Intended user experience

1. Create an OPOSITE account using email/password or Google sign-in.
2. Open **Integrations → Connect an AI client**.
3. Choose ChatGPT, Claude, Cursor, or another compatible MCP client.
4. Connect to the single remote endpoint: `https://oposite-backend-production.up.railway.app/mcp/`.
5. The client discovers OPOSITE OAuth metadata, redirects the user to OPOSITE authorization, and asks for consent.
6. OPOSITE issues a short-lived per-user/per-client grant using Authorization Code + PKCE (S256).
7. The user can inspect and revoke individual client connections in OPOSITE.

Client setup differs. The dashboard must show client-specific instructions and must not imply every ChatGPT account or workspace supports custom remote MCP servers. The current MCP Python SDK provides the protected-resource side (token verification and RFC 9728 metadata); OPOSITE must separately implement its OAuth authorization-server endpoints for account login, consent, code exchange, refresh, and revocation. Do not rely on the SDK's embedded legacy authorization-server provider for a new deployment.

## Identity choices

- Email/password: OPOSITE-owned credentials, scrypt password hashes, verified email before MCP authorization, rate limits, secure sessions, password reset and account recovery.
- Google: Google OpenID Connect Authorization Code flow is implemented with server-side JWKS signature, issuer, audience, nonce, expiry, and verified-email checks. It has not yet been exercised with real Google credentials. Link identities only after proving control of both accounts; never auto-link solely because email strings match.
- No Supabase Auth. Railway remains the application host. Existing backend-only database REST persistence is retained unless a separately approved database migration changes it.

## OAuth and token requirements

- Authorization Code + PKCE S256; exact redirect URI matching.
- OAuth discovery and protected-resource metadata required by MCP clients.
- Dynamic Client Registration only where needed and with strict validation.
- Keep OAuth authorization-server responsibilities separate from the MCP resource server. The MCP SDK's current recommended model is a resource server with a token verifier; it does not supply OPOSITE's login page, consent UI, or token issuer.
- Short-lived opaque access tokens; hashed at rest; refresh-token rotation and reuse detection.
- Narrow scopes; separate read-only discovery from action-request permission. Action requests must be explicitly consented to and never execute a tool.
- Revocation per client; account-wide session revocation; audit events.
- CSRF/state protection, secure HttpOnly/SameSite cookies, HTTPS-only cookies, Origin/Host checks, rate limits, and generic login errors.
- Never accept a client-supplied browser session ID as identity.
- No execution tool until the OAuth subject maps to an OPOSITE account and an authorized target context. Every action must reuse parser, Guardian, authorization attestation, per-run confirmation, rate limits, and audit logging. Never call `registry.run()` directly from MCP.

## Current implementation status

Implemented on the feature branch (not yet run or deployed):
- OPOSITE-owned email/password registration and login routes with scrypt password hashing.
- Email verification token persistence and Resend delivery integration. Registration remains unavailable until `RESEND_API_KEY` and `OPOSITE_EMAIL_FROM` are configured.
- Secure HttpOnly session cookie plus CSRF cookie; login, logout, current-account, connection-list, and per-client disconnect routes.
- OAuth authorization-server metadata and MCP protected-resource metadata.
- Dynamic public-client registration with HTTPS redirect URI validation (localhost HTTP allowed for development).
- Authorization Code + PKCE S256, exact registered redirect matching, explicit consent, resource binding, short-lived access tokens, rotating refresh tokens, revocation, and per-client grants.
- Database-backed MCP access-token verification and fail-closed remote MCP startup configuration.
- Rate-limit calls use the existing atomic `rate_limit_hit` database RPC.

Still not implemented or not fully verified:
- Authenticated linking of a Google identity to an existing email/password account. Google sign-in can create a new account, but matching email strings are never auto-linked.
- Password reset and account recovery.
- Durable background job execution/monitoring for long-running scans. The current MCP execution call is synchronous.
- MCP file upload support. Tools that require local files or a repository upload must still be run through the OPOSITE workspace.
- Full end-to-end validation with MCP Inspector, ChatGPT, Claude, Cursor, and real provider credentials.
- Runtime availability verification for every one of the 106 registered adapters. Registry presence does not prove the required binary is installed or that the adapter works.

The feature branch now includes a guarded execution tool. It requires a separate `oposite:actions:execute` OAuth scope, consumes a user/client-bound approved action exactly once, checks that the original request still resolves to the approved tool/target/risk, and routes it through the existing guarded `/api/run` pipeline. Active/intrusive requests require an explicit account-owner authorization attestation and a backend-created session-bound target record. Tool output is bounded, credential-redacted, and marked as untrusted.

Migration `202612220001_mcp_approved_action_execution.sql` extends the approval record with a session binding and single-use execution states. Migrations 002, 003, and 004 remain unapplied to the live database. The MCP endpoint remains disabled by default. These changes are not a claim of production readiness: CI and staging validation must pass before enabling the endpoint.

### Required Railway configuration before staging validation

- `OPOSITE_PUBLIC_ORIGIN`: canonical public HTTPS origin for OPOSITE.
- `OPOSITE_EMAIL_FROM`: verified sender address for email verification.
- `RESEND_API_KEY`: secret API key stored only in Railway variables.
- `GOOGLE_CLIENT_ID`
- `GOOGLE_CLIENT_SECRET` (Railway secret only)
- `OPOSITE_GOOGLE_REDIRECT_URI` (must match the Google OAuth console callback)
- `OPOSITE_MCP_ISSUER_URL`: same canonical origin as the OAuth issuer.
- `OPOSITE_MCP_RESOURCE_URL`: exact MCP resource URL, normally the canonical origin plus `/mcp/`; it must exactly match the endpoint URL copied in the dashboard.
- `OPOSITE_MCP_ALLOWED_HOSTS`: exact public Host value accepted by the MCP transport.
- `OPOSITE_MCP_ENABLED`: keep false until all staging checks pass.

Never paste credentials into GitHub or chat. Do not set production variables until the owner explicitly approves.

## Pending action requests (new milestone)

The MCP server exposes `request_oposite_action_approval` behind `oposite:actions:request`, plus typed per-tool functions for parser-supported target-based registry tools (for example, `port_scan(target)`). Typed functions generate a parser-verified request and reuse the same approval route; they do not call scanners. Local file/workspace-only tools remain on the upload path in the OPOSITE workspace, and paused tools are not exposed as executable approval requests. The generic request function remains available for natural-language requests. Requests reject paused/protected/non-public targets, apply a per-user/per-client limit of five requests per minute, and store a 15-minute approval bound to the OAuth user/client. The signed-in browser approval UI shows the exact target; active/intrusive requests require an explicit authorization attestation and a fresh server-created workspace session. Approval alone still does not execute a tool. The connected client must separately have `oposite:actions:execute` and call `execute_approved_oposite_action`; the backend atomically consumes the approval once and uses the existing guarded `/api/run` pipeline. Never mark a request approved by editing its database status directly.

## Browser approval review

The signed-in integrations dashboard exposes `GET /auth/approvals` and `POST /auth/approvals/{approval_id}/decision`. Both resolve the account from the HttpOnly OPOSITE auth cookie; the browser cannot choose a user ID. Decisions require the CSRF cookie/header pair to match the hash stored against the current authenticated session, and update only a still-pending, unexpired row belonging to that account. The API records an audit event. The dashboard limits the displayed history to the latest 25 requests and derives expired status for overdue pending requests. On approval, the server creates a dedicated workspace session and, for active/intrusive actions, a session-bound authorization attestation. This is not a general authorization grant; it is tied to that one target and that one approval.

## Before production
- Add explicit authenticated Google-account linking and password reset/account recovery; email/password and Google sign-in routes still need staging integration tests.
- Validate the implemented MCP OAuth discovery, authorization, token, refresh, revocation, and dynamic registration against supported clients.
- Validate Google OIDC with real provider credentials; add password reset/account recovery and test the dashboard on the Railway-served static export.
- Validate the feature-branch guarded execution bridge, including single-use replay protection, account/client isolation, target authorization, Guardian blocking, rate limits, and run logging.
- Test cross-account isolation, token expiry/revocation, PKCE, CSRF, replay, rate limiting, and Guardian enforcement with at least two test accounts and MCP Inspector.
- Apply database migration only after review and explicit approval.
- Enable the endpoint on Railway only after staging tests and explicit deployment approval.
