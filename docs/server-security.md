# Hosted server security boundary

## Architecture

The hosted OPOSITE service is deliberately small. Railway serves the static
product/download website and the FastAPI health/licence API. It is not a
security-scanning platform.

~~~text
Windows desktop app
  ├─ WSL2 / Kali setup and APT package management (local)
  ├─ user launches installed security tools in Kali (local)
  └─ optional local MCP over stdio (local, read-only)
             |
             | HTTPS only for website / licence verification
             v
Railway website + FastAPI API
  └─ Supabase service-role access for server-side licence verification
~~~

The hosted backend has no scanner binaries, shell execution endpoint, remote
worker, remote MCP endpoint, or tool-execution route. Legacy API paths
/catalog, /parse, /run, /session, /authorize, and /verify return HTTP 410.
Actual package discovery and installation use local Kali APT metadata.

## Controls implemented in the repository

- The public health response reports liveness and the local-only scanner
  boundary; it does not disclose whether server secrets are configured.
- API responses are marked Cache-Control: no-store.
- Browser headers include X-Content-Type-Options, X-Frame-Options,
  Referrer-Policy, Permissions-Policy, Cross-Origin-Resource-Policy, HSTS,
  and a Content Security Policy. The CSP blocks plugins and framing, limits
  resources and connections to the same origin, and allows inline scripts and
  styles because the static Next.js export emits them. It does not use
  nonces/hashes, so it is a baseline policy rather than a strict CSP.
- CORS is restricted to the local development origin. The production site and
  API are intended to use one Railway origin.
- Licence keys are accepted in a POST body, never in a URL. The API accepts
  only URL-safe key characters before placing the value in a PostgREST filter.
  It selects only tier and active and returns no user or payment fields.
- Licence verification is rate-limited through an atomic Supabase RPC. The
  endpoint fails closed with HTTP 503 if the service-role secret or limiter is
  unavailable. On Railway, the client IP is taken from the platform-written
  X-Real-IP header only when the request Host matches RAILWAY_PUBLIC_DOMAIN;
  invalid or mismatched values fall back to the socket peer. Railway documents
  that public ingress overwrites X-Real-IP, but private-network callers bypass
  that edge and can spoof it. Keep this service isolated from untrusted
  services in the same Railway environment and do not add a TCP proxy.
  The RPC and its private table are defined in the versioned
  migration 20270102000100_oposite_api_rate_limits.sql.
- Supabase service-role credentials are read only by the backend process.
  Browser roles have had direct grants revoked in the tracked hardening
  migrations. Never place the service-role key in the desktop app or website.
- The backend container runs as a non-root user, excludes scanner packages,
  and has a CI image build, non-root smoke check, and Trivy vulnerability scan.
- The website and desktop consent dialog render the same versioned JSON terms.
  Desktop acceptance records include the terms version, canonical SHA-256,
  UTC timestamp and accepted status, written through an atomic file replacement.
  A changed terms version or content hash requires a new acceptance. This is
  local evidence, not a tamper-proof or remotely witnessed signature.
- The saved Authorized Scope list is a personal reference and audit aid. It
  does not intercept or technically restrict commands launched directly in
  Kali, and it does not independently verify permission or bug-bounty scope.

## Local integration security

The optional MCP server runs on the Windows PC over stdio. Pairing codes are
short-lived and single-use; client tokens are random and only their hashes are
stored. Clients have separate, revocable read scopes. The server exposes only
Kali status, local package metadata, and optionally read-only saved scope. No
MCP scope can install packages, alter authorization, execute commands, or
launch scanners.

## What is not live or not yet verified

- OPOSITE account registration, password login, Google login, browser sessions,
  remote OAuth, and remote MCP are not part of the live product. The identity
  and OAuth SQL migrations are marked staged and are not an implemented login
  system. The local-first desktop app does not require an OPOSITE account.
- The hosted licence endpoint remains in the code, but the current public beta
  does not require a licence or payment for released Standard and Pro tools.
- A repository migration adds the rate-limit RPC, but it has not been applied
  to the live Supabase project by this change.
- The shared authorized-use terms are a product-policy draft; qualified legal
  review is still needed before treating them as final legal advice or
  publication-ready contractual terms.
- The repository does not include the original create migrations for every
  pre-existing Supabase table referenced by the backend and hardening
  migrations. A clean new database therefore cannot yet be provisioned from
  this migrations folder alone.
- The actual Railway environment has not been inspected or changed here.
  Production secret values, database grants/RLS state, backup policy, platform
  TLS configuration, log retention, and alerting still need verification in
  the owning accounts. HSTS in the app is not a substitute for confirming
  HTTPS redirects at the Railway edge.

Do not treat this document or a successful CI build as proof that production
infrastructure is configured securely. Apply migrations through a reviewed
database change process and verify the live Railway and Supabase settings
before enabling paid access or any hosted identity feature.
