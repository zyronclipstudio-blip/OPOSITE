# OPOSITE

**Plain-English security tooling for learning, authorized testing, and bug-bounty workflows.**

OPOSITE lets you describe a security task in ordinary English. Its parser maps supported requests to structured tool intents, Guardian applies scope and safety checks, and the tool registry connects approved intents to real security-tool adapters. Before an operation runs, the user must review and confirm it. Results are returned with explanations rather than requiring users to memorize every tool's command-line syntax.

> **Important:** OPOSITE is a security tool, not permission to test anything you can reach. Use it only on systems you own or have explicit authorization to assess.

## What OPOSITE is

OPOSITE is an interface and execution layer around established security tools. It is designed to make security workflows easier to understand and operate without hiding what is being run.

The project currently contains:

- A deterministic English-command parser. It uses OPOSITE's supported phrase dictionary; it does not send every request to an LLM to invent commands.
- Guardian checks for protected targets, declared authorization scope, and execution confirmation.
- A central registry mapping supported tool intents to adapter functions.
- Tool installation and availability checks for supported execution environments.
- A FastAPI backend used by the website and hosted execution flow.
- A desktop/CLI code path for local execution.
- Result formatting, explanations, and run-history support.

The exact capabilities available depend on the execution environment, installed binaries, tool tier, and whether a tool is paused or local-only.

## How a request works

1. **You describe the task.** Enter a supported request in plain English.
2. **OPOSITE parses it.** The phrase dictionary maps the request to a structured intent, including the selected tool and target.
3. **You review the preview.** Parsing is separate from execution. A preview does not run a scan.
4. **Guardian checks the request.** The backend checks the session, declared target authorization, protected-target rules, and the required per-run confirmation.
5. **The adapter runs.** The registry dispatches the approved intent to its adapter in the relevant execution environment.
6. **You receive the result.** OPOSITE returns tool output, findings, errors, and a formatted explanation where available.

A parser match or a registry entry does **not** prove that a tool is installed, reachable, correctly configured, or working. Availability and successful execution are separate checks.

## Architecture

```text
Website / Desktop UI / CLI
          |
          v
      OPOSITE API
          |
          +---- English parser
          |
          +---- Session and authorization checks
          |
          +---- Guardian / protected-target checks
          |
          +---- Per-run confirmation
          |
          v
    Authoritative tool registry
          |
          v
      Tool adapters
          |
          v
 Installed tools / hosted runner
          |
          v
 Results, explanations, and run history
```

### Website and hosted execution

The website communicates with the FastAPI backend. The backend reuses OPOSITE's parser, Guardian checks, registry, adapters, and result formatter rather than maintaining a separate set of tool definitions.

The hosted deployment uses separate application and tool-worker services. Which tools can execute depends on the binaries and dependencies available in the selected runner. A tool that is local-only is not automatically available to the hosted website.

The backend exposes these API routes in the current code:

| Route | Purpose |
|---|---|
| `GET /api/health` | Health check |
| `POST /api/session` | Create/register a browser session |
| `POST /api/authorize` | Record a target authorization attestation |
| `POST /api/verify` | Verify session/authorization state |
| `POST /api/parse` | Parse a request and return a preview |
| `POST /api/run` | Execute after the required checks and confirmation |
| `POST /api/jobs` | Queue a durable job when that feature is enabled |
| `GET /api/jobs/{job_id}` | Read a job belonging to the session |
| `POST /api/jobs/{job_id}/cancel` | Request cancellation of a job |

Durable jobs are feature-gated and require their database/worker setup. The presence of these routes in source code does not by itself mean that durable jobs are enabled in every deployment.

### Desktop and local execution

The repository also contains desktop and command-line entry points. Local execution uses the tools and dependencies installed on that machine. It is a separate execution environment from the hosted website, so tool availability can differ.

## Tool availability and tiers

OPOSITE's registry is the source of truth for which tool intents have adapters. The registry also assigns tool tiers and maps intents to executable names where applicable.

Keep these terms distinct:

- **Registered:** an intent is mapped to an adapter in the code.
- **Installed:** the required executable or dependency is present in a particular environment.
- **Available:** the tool can be selected in that environment and is not paused or blocked by its configuration.
- **Tested:** a test has exercised the relevant behavior. A mocked contract test is not a live tool execution.
- **Working:** a real execution completed successfully in the stated environment and under the tested conditions.

Some tools may be paused, local-only, dependent on external services, or unavailable in a particular runner. OPOSITE must report those states honestly rather than treating every registry entry as ready to run.

Tool tiers currently include **Standard**, **Pro**, and **Pro Max**. Access to paid tiers is controlled separately from whether an adapter exists or a binary is installed. Exact plan entitlements are determined by the active licensing configuration.

## Safety and authorization

OPOSITE is intended for authorized security work only.

- Declare the target and the authorization basis before active testing.
- The backend binds authorization attestations to a browser session and target.
- A separate per-run confirmation is required before execution.
- Protected targets are blocked by Guardian checks.
- The backend applies request limits and rate limiting where configured.
- Sensitive values are redacted from relevant persisted text.
- CORS is a browser policy, **not** authentication.
- A user-declared bug-bounty scope is an attestation by the user; OPOSITE does not independently verify every program's rules or prove that the user owns a target.

The current web backend uses anonymous browser sessions; it does not yet provide a complete user-account and multi-tenant identity system. Rate limiting and session-bound attestations are useful controls, but they are not a substitute for full identity, abuse prevention, or a security review.

Never place production secrets, service-role keys, or private tokens in source control or in client-side code.

## MCP integration roadmap

OPOSITE plans to expose its existing capabilities through an official **Model Context Protocol (MCP) server** so compatible AI clients can discover and use OPOSITE through a standard interface.

The intended design is to reuse OPOSITE's existing parser, registry, backend authorization, Guardian checks, and execution routes. The MCP server must not create a second tool registry or bypass OPOSITE's safety controls.

The planned integration includes read/preview operations such as listing tools, checking availability, parsing commands, and retrieving job status. Any execution capability must continue to require a valid OPOSITE user/session context, target authorization, and explicit per-run confirmation.

**MCP availability:** planned; not available from this repository version yet.

**Launch pricing intention:** MCP access is planned to be free during the initial launch. The longer-term plan is to include MCP access in eligible paid OPOSITE plans. This is a product intention, not a currently enforced billing feature. Hosting and third-party infrastructure may still have operating costs.

## Development

The hosted backend is a Python 3.11 FastAPI application. Its current Python dependencies are listed in `requirements.txt`.

To run the backend locally from the repository root:

```bash
python -m pip install -r requirements.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8080
```

The backend needs its required environment configuration to use Supabase-backed sessions, authorization, and rate limiting. Do not use production credentials in local development. Without the required configuration, protected backend flows may fail closed.

The production container also builds the website and installs a defined set of hosted tools. Running the API locally does not reproduce the complete hosted tool-worker environment.

## Project status

OPOSITE is under active development. The repository contains a growing tool registry and multiple execution paths, but individual tools and features have different readiness levels.

Build success, a registered adapter, a passing mocked contract test, and a successful live scan are different kinds of evidence. Check the relevant tests and deployment configuration before describing a capability as production-ready.

## Contributing and responsible use

When reporting a bug or proposing a tool:

1. Include the exact command or workflow that failed.
2. State the execution environment (local desktop, website backend, or hosted worker).
3. Include sanitized logs and the expected versus actual result.
4. Never include passwords, API keys, private tokens, or data from systems you are not authorized to test.

By using OPOSITE, you are responsible for ensuring that your testing is within the target owner's authorization and any applicable program rules.
