# OPOSITE MCP integration

## Current state

The first MCP milestone adds a read-only Streamable HTTP server to the existing
FastAPI backend. It is deliberately disabled unless both environment variables
below are configured:

- `OPOSITE_MCP_ENABLED=true`
- `OPOSITE_MCP_ALLOWED_HOSTS` with a comma-separated, exact Host allowlist
  (include the hostname and, if required by the proxy, its port pattern).

The endpoint path is `/mcp/`. It is mounted in the existing backend service;
no second Railway service is required.

## Available MCP tools

- `list_oposite_tools`: lists entries from the authoritative engine registry,
  including declared tier, paused state, and binary metadata.
- `check_oposite_tool`: inspects one registered tool without installing or
  executing it.

Both tools report runtime availability as `not_checked`. Registered does not
mean installed, available, tested, or working.

## Why execution is not exposed yet

The current web backend creates anonymous browser sessions. It does not have
authenticated OPOSITE user accounts or a secure OAuth grant that maps an MCP
client to one person's OPOSITE identity. Accepting a caller-supplied session ID
or one shared bearer token would not solve that identity problem.

Do not add scan execution to this public MCP surface until account linking and
per-user authorization exist. The future execution tool must call the same
validated execution path as `POST /api/run` (or a shared service extracted from
it), preserving Guardian checks, session-bound target authorization, explicit
per-run confirmation, rate limits, and audit logging. It must not call
`registry.run()` directly.

## Planned next milestone: user account linking

1. Add or integrate real OPOSITE user authentication.
2. Implement OAuth authorization and per-client grants with explicit scopes.
3. Map each grant to one OPOSITE user and that user's authorized target/session
   context. Store only hashed/revocable credentials.
4. Add revocation in the OPOSITE dashboard.
5. Add execution and job tools through the existing guarded backend workflow.
6. Test with the MCP Inspector and at least one real client before enabling
   the endpoint publicly.

MCP access is intended to be free at launch. This does not mean unrestricted
execution; Guardian and the user's existing permissions remain mandatory.

## Local checks

Install the pinned backend requirements, then run:

```bash
python -m unittest discover -s tests
```

For a local endpoint test, set the two enablement variables with a local Host
allowlist (for example `localhost:8080,127.0.0.1:8080`), start the existing
backend, and connect the MCP Inspector to `http://localhost:8080/mcp/`.
Do not enable the endpoint on production until authentication is implemented
and reviewed.
