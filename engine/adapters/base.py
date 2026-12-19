"""Common result shape + subprocess runner used by every adapter."""

import os
import shutil
import subprocess
from dataclasses import dataclass, field

import httpx

# Set only on the public backend service, pointing at the internal
# tools-service that carries the ~90 heavier tools which don't fit in
# this service's own image (see tools_service/ for why). When a tool
# isn't installed locally and this is set, run() forwards the exact
# same command list to that service instead of failing.
_TOOLS_SERVICE_URL = os.environ.get("TOOLS_SERVICE_URL", "").rstrip("/")
_TOOLS_SERVICE_TOKEN = os.environ.get("TOOLS_SERVICE_TOKEN", "")


class _RemoteCompletedProcess:
    """Stands in for subprocess.CompletedProcess so every existing
    adapter (which only ever reads .stdout/.stderr/.returncode) keeps
    working unchanged whether a tool ran locally or on the remote
    tools-service."""

    def __init__(self, returncode: int, stdout: str, stderr: str):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


@dataclass
class ToolResult:
    tool: str
    target: str
    ok: bool
    raw_output: str
    findings: list = field(default_factory=list)
    error: str = ""


def _resolved_commands() -> dict:
    # Imported lazily (not at module load time) to avoid any import-order
    # issues - installer.py fills this in only when a tool had no usable
    # console-script file but was runnable as "<python> -m <tool>" instead.
    from engine.installer import RESOLVED_COMMANDS
    return RESOLVED_COMMANDS


def _remote_binary_available(name: str) -> bool:
    """Ask the internal tools-service whether this exact executable exists.

    A configured URL alone is not proof that a particular tool was
    installed in the remote image. Network/auth failures fail closed so
    adapters do not advertise a tool that cannot currently be reached.
    """
    if not _TOOLS_SERVICE_URL or not _TOOLS_SERVICE_TOKEN:
        return False
    if not name or name in {".", ".."} or os.path.basename(name) != name:
        return False

    try:
        resp = httpx.get(
            f"{_TOOLS_SERVICE_URL}/has-tool",
            params={"name": name},
            headers={"x-internal-token": _TOOLS_SERVICE_TOKEN},
            timeout=5,
        )
        resp.raise_for_status()
        body = resp.json()
    except (httpx.HTTPError, ValueError):
        return False

    return body.get("available") is True


def check_binary(name: str) -> bool:
    """True only when the executable is available locally or remotely.

    A configured tools-service URL is not sufficient: ask that service
    whether this exact command exists before claiming the adapter is ready.
    """
    if shutil.which(name) is not None or name in _resolved_commands():
        return True
    return _remote_binary_available(name)


def _run_remote(cmd: list[str], timeout: int, input_text: str | None) -> _RemoteCompletedProcess:
    try:
        resp = httpx.post(
            f"{_TOOLS_SERVICE_URL}/execute",
            json={"cmd": cmd, "timeout": timeout, "input_text": input_text},
            headers={"x-internal-token": _TOOLS_SERVICE_TOKEN},
            timeout=timeout + 10,
        )
        resp.raise_for_status()
        body = resp.json()
    except httpx.HTTPError as e:
        return _RemoteCompletedProcess(
            returncode=-1, stdout="",
            stderr=f"Couldn't reach the tools-service: {e}",
        )
    return _RemoteCompletedProcess(
        returncode=body.get("returncode", -1),
        stdout=body.get("stdout", ""),
        stderr=body.get("stderr", ""),
    )


def run(cmd: list[str], timeout: int = 120, input_text: str | None = None):
    """
    Run a tool as a subprocess. cmd is always a list (never a shell
    string), so there is no shell injection surface from the target
    string or any other argument. input_text is for the handful of
    tools (like ppmap) that take their target on stdin instead of as
    a command-line argument.

    If the binary isn't installed locally but a tools-service is
    configured (TOOLS_SERVICE_URL), the exact same command list is
    sent there instead - this backend's own image only carries a lean
    core tool set; the rest live on that separate, heavier service.
    """
    if cmd and shutil.which(cmd[0]) is None:
        resolved = _resolved_commands().get(cmd[0])
        if resolved:
            cmd = resolved + cmd[1:]
        elif _TOOLS_SERVICE_URL:
            return _run_remote(cmd, timeout, input_text)
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input_text,
    )
