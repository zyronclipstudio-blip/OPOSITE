# Local Agent Command Center

OPOSITE's Agent Command Center is a local orchestration layer. It does not need
an external AI API, hosted agent service, or network connection.

## Initial specialist roles

- Runtime: tool and runtime-lab checks
- Build: build and installer checks
- MCP: local MCP integration checks
- Desktop: GUI and desktop startup checks
- Security: local security audits
- Verification: independent review of task evidence

A central controller dispatches registered tasks to these specialists. The
SQLite task registry records queued, running, succeeded, failed, and cancelled
states. The default worker limit is three, configurable from one to eight.

## Safety and execution model

Workers are ordinary, trusted Python functions registered by the application.
Each agent can only accept its declared task types. The controller does not
interpret free-form text as a command, execute arbitrary shell strings, download
code, or invoke a remote model. Existing OPOSITE authorization and Guardian
checks remain responsible for approving security-tool execution.

Task payloads and results are stored locally in SQLite. Do not put passwords,
API keys, tokens, or other secrets in task payloads. Keep evidence concise and
structured so the verification worker can inspect it.

## Desktop integration

The desktop workspace includes an Agent command center with six specialist
cards and a "Run all local checks" action. The runtime, build, MCP, desktop,
and security specialists run deterministic local diagnostics concurrently;
the verification specialist checks that each worker returned a complete,
structured result. The default concurrency is three workers.

These are health and wiring checks, not substitutes for functional scanner
tests, real Windows builds, MCP connection tests, or independent security
reviews. The runtime diagnostic explicitly distinguishes executable presence
from a tool passing a real runtime test. No diagnostic calls an external
service, runs a scanner, installs software, or changes authorization scope.
