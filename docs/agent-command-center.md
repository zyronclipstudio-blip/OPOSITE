
# Local Agent Command Center

OPOSITE's Agent Command Center is a local orchestration layer. It does not need an external AI API, hosted agent service or network connection.

## Local diagnostics

- Runtime: checks WSL2 and Kali readiness.
- Build: checks local Python, PyInstaller, Docker and build prerequisites.
- MCP: checks the local MCP package and server files.
- Desktop: checks the Tkinter runtime and desktop assets.
- Security: checks local Guardian and package-catalogue wiring.
- Verification: checks that diagnostic results are complete and structured.

The SQLite task store records queued, running, succeeded, failed and cancelled states. The default worker limit is three.

## Safety

Workers are fixed, trusted Python functions registered by the application. The controller does not interpret free-form text as shell commands, download code, call a remote model or execute security tools. Local MCP is separately paired and read-only. It can inspect Kali status, package metadata and explicitly granted saved scope; it cannot install packages, change scope or launch tools.

Task payloads and results are stored locally. Do not put passwords, API keys, tokens or other secrets in task payloads.

## Limits

These are prerequisite and wiring checks, not a penetration test, a package installation test or proof that a security tool works. Actual package installation is handled by Kali APT. Users run installed tools themselves in Kali.
