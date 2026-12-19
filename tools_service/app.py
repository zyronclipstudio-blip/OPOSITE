"""
OPOSITE tools-service: a thin, internal-only command runner.

This exists purely because the full ~100-tool catalog is too heavy
(as a Docker image) to live in the same Railway service as the public
backend API - see the commit history around this file's addition for
why. It carries no scan logic, no parsing, no plain-English anything;
it just executes a command list and hands back stdout/stderr/exit
code, so the public backend (which still owns all the actual
adapters/parsing/registry logic) can run any tool baked into THIS
image exactly as if it were local.

Security: this is an arbitrary-command-execution endpoint by design,
so it must never be reachable except from the backend service itself.
It's locked behind a shared-secret header (TOOLS_SERVICE_TOKEN) that
only the backend also knows, set via Railway service variables on
both services - never hardcode it, never log it.
"""

from __future__ import annotations

import os
import shutil
import subprocess

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="OPOSITE tools-service (internal)")

_TOKEN = os.environ.get("TOOLS_SERVICE_TOKEN", "")

# Hard ceiling regardless of what a caller asks for - this service has
# no human watching it, so a runaway/hung tool must not tie it up
# forever. Individual adapters already pass their own (usually lower)
# timeout through; this is just the outer safety limit.
_MAX_TIMEOUT = 280


class ExecuteIn(BaseModel):
    cmd: list[str]
    timeout: int = 120
    input_text: str | None = None


@app.get("/health")
def health():
    return {"ok": True, "configured": bool(_TOKEN)}


@app.get("/has-tool")
def has_tool(name: str, x_internal_token: str = Header(default="")):
    """Check whether one named executable is actually installed.

    The backend uses this before presenting a tool as available. Keep
    this endpoint behind the same internal token as /execute, and only
    accept a bare executable name (never a caller-supplied filesystem
    path).
    """
    if not _TOKEN:
        raise HTTPException(503, "This service has no TOOLS_SERVICE_TOKEN configured yet.")
    if x_internal_token != _TOKEN:
        raise HTTPException(401, "Invalid or missing internal token.")
    if not name or name in {".", ".."} or os.path.basename(name) != name:
        raise HTTPException(400, "Provide a bare executable name, not a path.")

    return {"name": name, "available": shutil.which(name) is not None}


@app.post("/execute")
def execute(body: ExecuteIn, x_internal_token: str = Header(default="")):
    if not _TOKEN:
        raise HTTPException(503, "This service has no TOOLS_SERVICE_TOKEN configured yet.")
    if x_internal_token != _TOKEN:
        raise HTTPException(401, "Invalid or missing internal token.")
    if not body.cmd:
        raise HTTPException(400, "Empty command.")

    timeout = min(body.timeout, _MAX_TIMEOUT)

    try:
        result = subprocess.run(
            body.cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            input=body.input_text,
        )
    except FileNotFoundError:
        return {
            "ok": False,
            "returncode": 127,
            "stdout": "",
            "stderr": f"'{body.cmd[0]}' isn't installed on the tools-service either.",
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"Timed out after {timeout}s.",
        }

    return {
        "ok": True,
        "returncode": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }
