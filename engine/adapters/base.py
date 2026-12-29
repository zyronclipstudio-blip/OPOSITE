"""Common result shape + subprocess runner used by every adapter."""

import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field

import httpx

from .remote_workspace import prepare_workspace, restore_workspace
from guardian.protected_assets import ACTIVE_TARGET

# Set only on the public backend service, pointing at the internal
# tools-service that carries the ~90 heavier tools which don't fit in
# this service's own image (see tools_service/ for why). When a tool
# isn't installed locally and this is set, run() forwards the exact
# same command list to that service instead of failing.
_TOOLS_SERVICE_TOKEN = os.environ.get("TOOLS_SERVICE_TOKEN", "")
_TOOLS_SERVICE_URLS = {
    "standard": os.environ.get("TOOLS_SERVICE_STANDARD_URL", "").rstrip("/"),
    "pro": os.environ.get("TOOLS_SERVICE_PRO_URL", "").rstrip("/"),
    "pro_max": os.environ.get("TOOLS_SERVICE_PRO_MAX_URL", "").rstrip("/"),
}
# Backward compatibility during the staged migration: a single existing
# worker remains usable until all three tier workers are deployed.
_LEGACY_TOOLS_SERVICE_URL = os.environ.get("TOOLS_SERVICE_URL", "").rstrip("/")
_ZAP_TOOLS_SERVICE_URL = os.environ.get("TOOLS_SERVICE_ZAP_URL", "").rstrip("/")
_LOCAL_ONLY_MODE = os.environ.get("OPOSITE_LOCAL_ONLY", "").strip().lower() in {"1", "true", "yes"}

# These tools must execute on the user's own machine. Their runtime needs
# access to a local Docker daemon or user-controlled cloud credentials; a
# shared OPOSITE cloud worker must never borrow host credentials or sockets.
LOCAL_ONLY_BINARIES = frozenset({
    "docker-bench-security.sh",
    "prowler",
    "scout",
    "changeme",
    "cloudsplaining",
    "kube-bench",
    "ldapdomaindump",
    "secretsdump.py",
    "bloodhound-python",
    "GetUserSPNs.py",
    # These tools consume local Kerberos/AWS identity state; never forward
    # credentials or identity-bound enumeration to a shared worker.
    "certipy",
    "bloodyAD",
    "cloudfox",
    "SharpHound.exe",
    "winPEASany_ofs.exe",
    "Snaffler.exe",
    # Crassus reads user-selected local ProcMon traces and writes reports locally.
    "Crassus.exe",
    # ConfigManBearPig runs through OpenHound locally; it queries only the
    # explicitly authorized AD domain and keeps graph output on this machine.
    "openhound",
    "findDelegation.py",
    "SQLRecon.exe",
    "objection",
})
_ZAP_BINARIES = frozenset({"zap-baseline.py", "zap-full-scan.py"})
# The Python package dependency also installs an executable named "httpx"
# on the API image. OPOSITE's probe adapter needs ProjectDiscovery httpx,
# which lives on the tools worker, so prefer that worker when configured.
_REMOTE_FIRST_BINARIES = frozenset({"httpx"})
# The hosted tools image exposes an isolated wrapper around the underlying
# ParamSpider executable; route that wrapper through ParamSpider's Pro tier.
_BINARY_ALIASES = {"paramspider-isolated": "paramspider"}


def _service_url_for_binary(name: str) -> str:
    """Route a binary to its dedicated or tier worker, when cloud execution is valid."""
    if _LOCAL_ONLY_MODE or name in LOCAL_ONLY_BINARIES:
        return ""

    name = _BINARY_ALIASES.get(name, name)
    tier_url = ""
    try:
        from engine import registry
        for tool_name, binary_name in registry._BINARY_NAMES.items():
            if binary_name == name:
                tier = registry.worker_tier_for(tool_name)
                tier_url = _TOOLS_SERVICE_URLS.get(tier, "")
                break
    except Exception:
        pass

    if name in _ZAP_BINARIES:
        return _ZAP_TOOLS_SERVICE_URL or tier_url or _LEGACY_TOOLS_SERVICE_URL
    return tier_url or _LEGACY_TOOLS_SERVICE_URL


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
    service_url = _service_url_for_binary(name)
    if not service_url or not _TOOLS_SERVICE_TOKEN:
        return False
    if not name or name in {".", ".."} or os.path.basename(name) != name:
        return False

    # Railway Serverless can return a transient 502 on the first request
    # while a sleeping private service cold-starts. Retry once before failing
    # closed; the request itself wakes the worker.
    for attempt in range(2):
        try:
            resp = httpx.get(
                f"{service_url}/has-tool",
                params={"name": name},
                headers={"x-internal-token": _TOOLS_SERVICE_TOKEN},
                timeout=20,
            )
            if resp.status_code in {502, 503, 504} and attempt == 0:
                time.sleep(1.5)
                continue
            resp.raise_for_status()
            body = resp.json()
            return isinstance(body, dict) and body.get("available") is True
        except (httpx.HTTPError, ValueError):
            if attempt == 0:
                time.sleep(1.5)
                continue
            return False

    return False


def check_binary(name: str) -> bool:
    """True only when the executable is available locally or remotely.

    A configured tools-service URL is not sufficient: ask that service
    whether this exact command exists before claiming the adapter is ready.
    """
    if _LOCAL_ONLY_MODE or name in LOCAL_ONLY_BINARIES:
        # Desktop and MCP entrypoints set local-only mode so dependency
        # checks never advertise a remote worker as a substitute for a
        # missing executable on the user's own machine.
        return shutil.which(name) is not None or name in _resolved_commands()
    service_url = _service_url_for_binary(name)
    if name in _REMOTE_FIRST_BINARIES and service_url and _TOOLS_SERVICE_TOKEN:
        return _remote_binary_available(name)
    if shutil.which(name) is not None or name in _resolved_commands():
        return True
    return _remote_binary_available(name)


def _run_remote(
    cmd: list[str],
    timeout: int,
    input_text: str | None,
    workspace_zip_b64: str | None = None,
    service_url: str | None = None,
) -> _RemoteCompletedProcess:
    payload = {"cmd": cmd, "timeout": timeout, "input_text": input_text, "target": ACTIVE_TARGET.get()}
    if workspace_zip_b64 is not None:
        payload["workspace_zip_b64"] = workspace_zip_b64

    endpoint = f"{(service_url or _LEGACY_TOOLS_SERVICE_URL)}/execute"
    # A 429 is an explicit refusal before the worker starts a process, so
    # retrying it is safe. Never replay a request after an ambiguous 5xx or
    # connection failure: the remote process may already have started.
    for attempt in range(3):
        try:
            resp = httpx.post(
                endpoint,
                json=payload,
                headers={"x-internal-token": _TOOLS_SERVICE_TOKEN},
                timeout=timeout + 20,
            )
            if getattr(resp, "status_code", None) == 429 and attempt < 2:
                retry_after = resp.headers.get("Retry-After", "")
                try:
                    delay = min(max(float(retry_after), 1.0), 10.0)
                except (TypeError, ValueError):
                    delay = 2.0 * (attempt + 1)
                time.sleep(delay)
                continue
            resp.raise_for_status()
            body = resp.json()
            break
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if status == 401 or status == 403:
                detail = f"Tools-service rejected the request (HTTP {status}). Check its internal authorization and target-scope configuration."
            elif status == 429:
                detail = "Tools-service is busy and its execution queue is full. Retry shortly."
            else:
                detail = f"Tools-service returned HTTP {status}. Check worker health and deployment logs."
            return _RemoteCompletedProcess(returncode=-1, stdout="", stderr=detail)
        except (httpx.HTTPError, ValueError):
            return _RemoteCompletedProcess(
                returncode=-1, stdout="", stderr="Tools-service connection or response failed. Check worker health and network routing."
            )

    # Treat the remote service as an untrusted boundary: malformed JSON
    # must become a controlled tool failure, never an exception in an adapter.
    if not isinstance(body, dict):
        return _RemoteCompletedProcess(
            returncode=-1, stdout="", stderr="The tools-service returned an invalid response."
        )

    returncode = body.get("returncode", -1)
    stdout = body.get("stdout", "")
    stderr = body.get("stderr", "")
    returned_workspace = body.get("workspace_zip_b64")
    workspace_error = body.get("workspace_error", "")
    if (
        isinstance(returncode, bool) or not isinstance(returncode, int)
        or not isinstance(stdout, str) or not isinstance(stderr, str)
        or (returned_workspace is not None and not isinstance(returned_workspace, str))
        or not isinstance(workspace_error, str)
    ):
        return _RemoteCompletedProcess(
            returncode=-1, stdout="", stderr="The tools-service returned an invalid response."
        )

    if returned_workspace:
        try:
            restore_workspace(returned_workspace)
        except Exception as exc:
            returncode = -1
            stderr = (stderr + "\n" if stderr else "") + f"Could not restore tool files: {exc}"
    elif workspace_zip_b64 is not None:
        returncode = -1
        stderr = (stderr + "\n" if stderr else "") + (
            workspace_error or "Tools-service did not return the staged workspace."
        )

    return _RemoteCompletedProcess(
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def run(cmd: list[str], timeout: int = 120, input_text: str | None = None):
    """
    Run a tool as a subprocess. cmd is always a list (never a shell
    string), so there is no shell injection surface from the target
    string or any other argument. input_text is for the handful of
    tools (like ppmap) that take their target on stdin instead of as
    a command-line argument.

    Hosted backend processes may route a missing binary to a configured
    tier worker. The Windows desktop, CLI, and local MCP entrypoints set
    OPOSITE_LOCAL_ONLY=1, which disables every remote route and workspace
    transfer so a missing local dependency fails locally.
    """
    if not _LOCAL_ONLY_MODE and cmd and cmd[0] in _REMOTE_FIRST_BINARIES:
        service_url = _service_url_for_binary(cmd[0])
        if service_url and _TOOLS_SERVICE_TOKEN:
            remote_cmd, workspace_zip_b64, workspace_error = prepare_workspace(cmd)
            if workspace_error:
                return _RemoteCompletedProcess(returncode=-1, stdout="", stderr=workspace_error)
            return _run_remote(
                remote_cmd, timeout, input_text, workspace_zip_b64,
                service_url=service_url,
            )

    if cmd and shutil.which(cmd[0]) is None:
        resolved = _resolved_commands().get(cmd[0])
        if resolved:
            cmd = resolved + cmd[1:]
        elif not _LOCAL_ONLY_MODE and cmd[0] not in LOCAL_ONLY_BINARIES:
            service_url = _service_url_for_binary(cmd[0])
            if service_url and _TOOLS_SERVICE_TOKEN:
                remote_cmd, workspace_zip_b64, workspace_error = prepare_workspace(cmd)
                if workspace_error:
                    return _RemoteCompletedProcess(returncode=-1, stdout="", stderr=workspace_error)
                return _run_remote(
                    remote_cmd, timeout, input_text, workspace_zip_b64,
                    service_url=service_url,
                )
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            input=input_text,
        )
    except FileNotFoundError:
        executable = cmd[0] if cmd else "unknown executable"
        return _RemoteCompletedProcess(
            returncode=127,
            stdout="",
            stderr=(
                f"Required executable '{executable}' could not be started. "
                "Install or repair this tool and try again."
            ),
        )
