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

## Current implementation boundary

This is the orchestration foundation: registration, bounded parallel execution,
persistent task history, per-agent status, failure reporting, and cancellation
of queued work. Application-specific build, MCP, desktop, and tool-test handlers
must be connected to their existing check functions in a later integration
step. A registered worker is not considered operational until its real handler
has been wired and tested.
