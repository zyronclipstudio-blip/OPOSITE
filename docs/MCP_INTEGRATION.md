# OPOSITE MCP integration

## Endpoint and account connection

OPOSITE hosts one remote MCP Streamable HTTP endpoint on the existing FastAPI service:

`https://oposite-backend-production.up.railway.app/mcp/`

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
- `request_oposite_action_approval`: creates a pending, account/client-bound approval request; it does not run a tool.
- `execute_approved_oposite_action`: requires the separate `oposite:actions:execute` scope and consumes one unexpired approval exactly once.
- Typed, per-tool approval request functions are also registered for parser-supported target-based tools (for example, `port_scan(target)`). Each typed function only creates a pending approval; it never calls the scanner. The account owner must review and approve it in OPOSITE before the separate execution function can run it.
- The current registry contains 106 tools, but not all can use a simple target argument. Tools requiring local file/workspace uploads are marked `file_upload_required` and remain on the OPOSITE workspace upload path. Paused tools remain unavailable. Registry presence does not prove runtime availability.

## Execution boundary

The execution flow is implemented on the feature branch: the client requests approval, the account owner reviews the exact target in OPOSITE, active/intrusive requests require an explicit ownership/authorization attestation, and the server creates a fresh workspace session. The MCP execution tool requires a separate OAuth scope, atomically claims the approved record once, verifies that the request still parses to the stored tool/target/risk, and calls the same guarded `/api/run` pipeline used by the OPOSITE workspace. That path retains Guardian checks, target authorization, per-run confirmation, runtime availability checks, rate limits, and run logging. Tool output is returned as untrusted data with credential redaction. The individual typed MCP tools are approval-request entrypoints, not direct execution entrypoints. File-upload tools still require the OPOSITE workspace upload flow and are not made executable through this text-only MCP request path. Never accept a client-supplied session ID as identity and never call `registry.run()` directly from an MCP handler.

The implementation is not production-ready until the new migrations and end-to-end account/OAuth/client tests are completed. Execution is synchronous; durable background job monitoring is not implemented.

## Validation before production

- Apply the identity/OAuth migration only in a staging database first.
- Test account registration, email verification, login, Google OIDC, OAuth discovery, PKCE, consent, token refresh, expiry, and revocation.
- Verify two separate accounts cannot read each other's grants or data.
- Connect with MCP Inspector and at least one supported client.
- Verify preview tools are authenticated and that no scan executes from a preview request.
- Apply and validate the approval/session-binding/execution migration in staging, then exercise the full guarded execution flow.
- Keep `OPOSITE_MCP_ENABLED=false` until staging checks pass and production rollout is explicitly approved.
