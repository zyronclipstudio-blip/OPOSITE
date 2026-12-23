# Railway deployment notes for OPOSITE MCP

## Hosting decision

The MCP endpoint is part of the existing OPOSITE FastAPI service. Railway remains the compute and deployment platform:

- Railway project: efficient-youth
- Existing service: OPOSITE
- Existing service domain: oposite-production.up.railway.app
- Application port: 8080
- MCP path after a reviewed and enabled deployment: /mcp/

Do not create a second Railway service just for MCP. The existing service can serve the website API and MCP endpoint from the same FastAPI process.

## Identity and persistence

OPOSITE does not currently have end-user accounts. The existing API creates anonymous sessions and stores session/target records through the database REST API. CORS is not authentication.

Do not introduce Supabase Auth as an identity provider. Railway hosts the application; OPOSITE must own its user identity and OAuth authorization flow. The existing database can be used as persistence until a deliberate database migration is approved. Do not assume Railway itself supplies end-user OAuth or account management.

Before exposing execution tools, implement and review:

1. OPOSITE-owned account registration/login or another explicitly selected identity system.
2. OAuth 2.1 authorization server endpoints compatible with MCP clients, including dynamic client registration where required.
3. Per-user, per-client grants with narrow scopes, hashed/revocable tokens, expiry, CSRF/state protection, and audit events.
4. A secure mapping from OAuth subject to OPOSITE user and authorized session.
5. Guardian checks and the existing /api/run execution workflow for every requested action.

A client-supplied session_id is not proof of identity and must never be accepted as an MCP bearer credential.

## Railway environment configuration

The current implementation is intentionally disabled by default. Do not set these variables on production until authentication and MCP Inspector testing are complete:

- OPOSITE_MCP_ENABLED=true
- OPOSITE_MCP_ALLOWED_HOSTS=oposite-production.up.railway.app

When ready, set them on the existing OPOSITE service in the intended Railway environment. Do not add secrets to GitHub or expose the database service key. No production variables were changed as part of this PR.

## Rollout checklist

- [ ] PR reviewed and merged to the intended Railway deployment branch.
- [ ] Authentication/OAuth implementation reviewed.
- [ ] Unit and integration tests pass.
- [ ] MCP Inspector connects to the Railway staging endpoint.
- [ ] Unauthorized requests are rejected.
- [ ] Token expiry and revocation are verified.
- [ ] Per-user isolation is verified across two separate test accounts.
- [ ] Guardian and per-run confirmation are verified.
- [ ] Only then enable the endpoint in production.
