# OPOSITE MCP integration

## Endpoint and account connection

OPOSITE hosts one remote MCP Streamable HTTP endpoint on the existing FastAPI service:

`https://oposite-production.up.railway.app/mcp/`

Users connect from **OPOSITE → Integrations → Connect an AI client**. The server uses OPOSITE-owned OAuth authorization with Authorization Code + PKCE, explicit consent, short-lived tokens, refresh rotation, and per-client revocation. The MCP endpoint is disabled by default and requires all of:

- `OPOSITE_MCP_ENABLED=true`
- `OPOSITE_MCP_ALLOWED_HOSTS` with the exact public Host allowlist
- `OPOSITE_MCP_ISSUER_URL`
- `OPOSITE_MCP_RESOURCE_URL`
- Database and email-provider configuration for account/OAuth storage and email verification

No second Railway service is required. Do not enable this endpoint until staging migration and end-to-end OAuth tests pass.

## Available MCP tools

- `list_oposite_tools`: lists authoritative registry entries and declared tier/paused/binary metadata. Runtime availability is reported as `not_checked`.
- `check_oposite_tool`: inspects one registered tool without installing or executing it.
- `get_oposite_connection_status`: reports the authenticated OAuth client and granted scopes without exposing account credentials.
- `preview_oposite_action`: parses a plain-English request and returns the selected tool, target, and risk metadata. This is preview-only and never runs a tool.

## Execution boundary

MCP execution is intentionally not exposed yet. The next milestone must create a user-visible approval request in OPOSITE, then execute only after explicit approval. It must reuse the existing parser, Guardian, session-bound authorized-target checks, per-run confirmation, rate limits, and audit logging. Never accept a client-supplied session ID as identity and never call `registry.run()` directly from an MCP handler.

## Validation before production

- Apply the identity/OAuth migration only in a staging database first.
- Test account registration, email verification, login, Google OIDC, OAuth discovery, PKCE, consent, token refresh, expiry, and revocation.
- Verify two separate accounts cannot read each other's grants or data.
- Connect with MCP Inspector and at least one supported client.
- Verify preview tools are authenticated and that no scan executes from a preview request.
- Add Guardian-protected approval and execution before enabling any execution scope.
- Keep `OPOSITE_MCP_ENABLED=false` until staging checks pass and production rollout is explicitly approved.
