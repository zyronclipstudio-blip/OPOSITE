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

import base64
import io
import hmac
import json
import os
import signal
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import zipfile
from pathlib import PurePosixPath

from fastapi import FastAPI, Header, HTTPException

from guardian.protected_assets import (
    command_targets_protected_asset, is_protected_target,
    protected_target_message, record_blocked_attempt,
    text_targets_protected_asset, is_non_public_ip_target,
    command_targets_non_public_ip, text_targets_non_public_ip,
    non_public_target_message,
)
from pydantic import BaseModel, Field, field_validator

app = FastAPI(title="OPOSITE tools-service (internal)")

_TOKEN = os.environ.get("TOOLS_SERVICE_TOKEN", "")

def _configured_remote_egress_filter_verified() -> bool:
    """Read the operator acknowledgement for an independently enforced egress filter."""
    value = os.environ.get("OPOSITE_REMOTE_EGRESS_FILTER_VERIFIED", "")
    return value.strip().lower() in {"1", "true", "yes"}


# Railway does not provide service-level destination egress filtering. Keep the
# hosted command runner disabled unless the operator has verified an external
# filter that covers every child process and blocks non-public IPv4/IPv6 targets.
_REMOTE_EGRESS_FILTER_VERIFIED = _configured_remote_egress_filter_verified()
_REMOTE_EGRESS_DISABLED_MESSAGE = (
    "Remote execution is disabled until this runtime has an independently "
    "enforced outbound filter for private, loopback, link-local, metadata, "
    "reserved, and other non-public IPv4/IPv6 destinations."
)

# A leaked internal token must not turn this worker into a general-purpose shell.
# Only executable names declared by OPOSITE's tool registry are accepted.
try:
    with open(os.path.join(os.path.dirname(__file__), "allowed_commands.json"), encoding="utf-8") as manifest_file:
        _allowed_commands = json.load(manifest_file)
except (OSError, ValueError, TypeError) as exc:
    raise RuntimeError("The OPOSITE executable allowlist is missing or invalid.") from exc

if (
    not isinstance(_allowed_commands, list)
    or not _allowed_commands
    or any(
        not isinstance(name, str)
        or not name
        or "/" in name
        or chr(92) in name
        for name in _allowed_commands
    )
):
    raise RuntimeError("The OPOSITE executable allowlist is malformed.")

_ALLOWED_EXECUTABLES = frozenset(_allowed_commands)


def _require_allowed_executable(name: str) -> None:
    """Reject shell, interpreter, and non-catalog executables at the worker boundary."""
    if (
        not isinstance(name, str)
        or "/" in name
        or chr(92) in name
        or name not in _ALLOWED_EXECUTABLES
    ):
        raise HTTPException(403, "This executable is not part of the OPOSITE tool catalogue.")


# Hard ceiling regardless of what a caller asks for - this service has
# no human watching it, so a runaway/hung tool must not tie it up
# forever. Individual adapters already pass their own (usually lower)
# timeout through; this is just the outer safety limit.
def _configured_max_timeout(raw_value: str | None = None) -> int:
    """Keep the default worker cap while allowing a dedicated scan worker a bounded increase."""
    value = os.environ.get("OPOSITE_MAX_TIMEOUT", "280") if raw_value is None else raw_value
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = 280
    return max(1, min(parsed, 380))


_MAX_TIMEOUT = _configured_max_timeout()
_MAX_WORKSPACE_BYTES = 20 * 1024 * 1024
_MAX_WORKSPACE_FILES = 500
_WORKSPACE_MARKER = "__OPOSITE_TMP__/"
_MAX_COMMAND_ARGS = 128
_MAX_ARGUMENT_CHARS = 8192
_MAX_COMMAND_CHARS = 64 * 1024
_MAX_INPUT_CHARS = 1_000_000
_MAX_ARCHIVE_BASE64_CHARS = 28_000_000
_MAX_OUTPUT_CHARS = 1_000_000


def _configured_max_concurrent_executions(raw_value: str | None = None) -> int:
    """Parse the worker concurrency cap safely, even with bad deployment config."""
    value = os.environ.get("OPOSITE_MAX_CONCURRENT_EXECUTIONS", "3") if raw_value is None else raw_value
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = 3
    return max(1, min(parsed, 8))


_MAX_CONCURRENT_EXECUTIONS = _configured_max_concurrent_executions()
# Give short passive checks time to queue rather than failing immediately
# when a small batch arrives together. The process itself still has its own timeout.
_QUEUE_WAIT_SECONDS = 15
_EXECUTION_SLOTS = threading.BoundedSemaphore(_MAX_CONCURRENT_EXECUTIONS)
_CHILD_ENV_ALLOWLIST = {
    "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "SYSTEMROOT", "WINDIR", "PATHEXT", "COMSPEC",
}


def _tokens_match(provided: str, expected: str) -> bool:
    """Compare worker credentials without data-dependent string comparison."""
    return bool(expected) and hmac.compare_digest(str(provided), str(expected))


def _child_environment() -> dict[str, str]:
    """Give scanner processes runtime essentials and explicit tool-scoped secrets."""
    return {
        key: value for key, value in os.environ.items()
        if key in _CHILD_ENV_ALLOWLIST or key.startswith("OPOSITE_TOOL_")
    }


def _terminate_process_tree(process: subprocess.Popen) -> None:
    """Terminate the spawned process and its descendants on supported platforms."""
    if os.name == "nt":
        taskkill = os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"),
            "System32",
            "taskkill.exe",
        )
        try:
            subprocess.run(
                [taskkill, "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, OSError):
            pass

    try:
        process.kill()
    except (ProcessLookupError, OSError):
        pass


def _run_process(command: list[str], timeout: int, input_text: str | None,
                 workspace: str | None, child_env: dict[str, str]):
    """Run a tool with bounded output capture and process-group timeout handling."""
    options = {
        "stdin": subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "cwd": workspace,
        "env": child_env,
    }

    if os.name == "nt":
        options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        options["start_new_session"] = True

    process = subprocess.Popen(command, **options)
    captured: dict[str, str] = {}

    def drain_output(name: str, stream) -> None:
        chunks = []
        retained = 0
        # Keep one character over the response limit so _bounded_output can
        # add its truncation notice, while continuing to drain the full pipe.
        limit = _MAX_OUTPUT_CHARS + 1
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                remaining = limit - retained
                if remaining > 0:
                    piece = chunk[:remaining]
                    chunks.append(piece)
                    retained += len(piece)
        finally:
            try:
                stream.close()
            except OSError:
                pass
        captured[name] = "".join(chunks)

    readers = [
        threading.Thread(target=drain_output, args=("stdout", process.stdout), daemon=True),
        threading.Thread(target=drain_output, args=("stderr", process.stderr), daemon=True),
    ]
    for reader in readers:
        reader.start()

    writer = None
    if process.stdin is not None:
        def send_input() -> None:
            try:
                if input_text:
                    process.stdin.write(input_text)
            except (BrokenPipeError, OSError, UnicodeError, ValueError):
                pass
            finally:
                try:
                    process.stdin.close()
                except OSError:
                    pass

        writer = threading.Thread(target=send_input, daemon=True)
        writer.start()

    deadline = time.monotonic() + timeout
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True

    if not timed_out:
        for reader in readers:
            reader.join(timeout=max(0.0, deadline - time.monotonic()))
        if any(reader.is_alive() for reader in readers) or (writer and writer.is_alive()):
            timed_out = True

    if timed_out:
        _terminate_process_tree(process)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                process.kill()
            except (ProcessLookupError, OSError):
                pass
            process.wait()

    if writer is not None:
        writer.join(timeout=5)
    for reader in readers:
        reader.join(timeout=5)

    if timed_out:
        raise subprocess.TimeoutExpired(command, timeout)

    return process.returncode, captured.get("stdout", ""), captured.get("stderr", "")


class ExecuteIn(BaseModel):
    cmd: list[str] = Field(min_length=1, max_length=_MAX_COMMAND_ARGS)
    timeout: int = Field(default=120, ge=1, le=_MAX_TIMEOUT)
    input_text: str | None = Field(default=None, max_length=_MAX_INPUT_CHARS)
    workspace_zip_b64: str | None = Field(default=None, max_length=_MAX_ARCHIVE_BASE64_CHARS)
    target: str | None = Field(..., max_length=2048)

    @field_validator("cmd")
    @classmethod
    def validate_command(cls, command: list[str]) -> list[str]:
        if not command or not command[0].strip():
            raise ValueError("Command must start with a non-empty executable name.")
        if any("\x00" in arg or len(arg) > _MAX_ARGUMENT_CHARS for arg in command):
            raise ValueError("Command arguments contain invalid or oversized values.")
        if sum(len(arg) for arg in command) > _MAX_COMMAND_CHARS:
            raise ValueError("Command arguments exceed the total size limit.")
        return command


def _bounded_output(value: str) -> str:
    if len(value) <= _MAX_OUTPUT_CHARS:
        return value
    return value[:_MAX_OUTPUT_CHARS] + "\\n[output truncated by OPOSITE: 1 MB limit]"


def _safe_relative_path(value: str) -> PurePosixPath:
    normalized = value.replace(chr(92), "/")
    # ZIP directory entries end in one slash; discard only that marker.
    if normalized.endswith("/"):
        normalized = normalized[:-1]
    relative = PurePosixPath(normalized)
    if (
        relative.is_absolute()
        or not relative.parts
        or ":" in relative.parts[0]
        or any(part in ("", ".", "..") for part in normalized.split("/"))
    ):
        raise ValueError("Unsafe path in remote workspace archive.")
    return relative


def _extract_workspace(archive_b64: str, destination: str) -> None:
    try:
        payload = base64.b64decode(archive_b64, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Invalid workspace archive encoding.") from exc
    if len(payload) > _MAX_WORKSPACE_BYTES:
        raise ValueError("Workspace archive exceeds the 20 MB transfer limit.")

    total_bytes = 0
    entry_count = 0
    with zipfile.ZipFile(io.BytesIO(payload), "r") as archive:
        for info in archive.infolist():
            entry_count += 1
            if entry_count > _MAX_WORKSPACE_FILES:
                raise ValueError("Workspace exceeds the 500-entry transfer limit.")
            relative = _safe_relative_path(info.filename)
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ValueError("Symbolic links are not allowed in remote workspaces.")
            target = os.path.abspath(os.path.join(destination, *relative.parts))
            if os.path.commonpath((destination, target)) != destination:
                raise ValueError("Workspace archive path escaped its job directory.")
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue

            total_bytes += info.file_size
            if total_bytes > _MAX_WORKSPACE_BYTES:
                raise ValueError("Uncompressed workspace exceeds the 20 MB limit.")

            os.makedirs(os.path.dirname(target), exist_ok=True)
            with archive.open(info, "r") as source, open(target, "wb") as output:
                shutil.copyfileobj(source, output)


def _resolve_workspace_arg(argument: str, workspace: str) -> str:
    prefix = ""
    candidate = argument
    if argument.startswith("--") and "=" in argument:
        prefix, candidate = argument.split("=", 1)
        prefix += "="

    if not candidate.startswith(_WORKSPACE_MARKER):
        return argument

    relative = _safe_relative_path(candidate[len(_WORKSPACE_MARKER):])
    resolved = os.path.abspath(os.path.join(workspace, *relative.parts))
    if os.path.commonpath((workspace, resolved)) != workspace:
        raise ValueError("Command path escaped the remote workspace.")
    return prefix + resolved


def _archive_workspace(workspace: str) -> str:
    buffer = io.BytesIO()
    total_bytes = 0
    file_count = 0
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for root, directories, filenames in os.walk(workspace, followlinks=False):
            for name in list(directories):
                directory_path = os.path.join(root, name)
                if os.path.islink(directory_path):
                    directories.remove(name)
                    continue
                directory_name = os.path.relpath(directory_path, workspace).replace(os.sep, "/").rstrip("/") + "/"
                archive.writestr(directory_name, b"")
                file_count += 1
                if file_count > _MAX_WORKSPACE_FILES:
                    raise ValueError("Returned workspace exceeds the 500-entry transfer limit.")
            for name in filenames:
                path = os.path.join(root, name)
                if os.path.islink(path):
                    continue
                size = os.path.getsize(path)
                total_bytes += size
                file_count += 1
                if total_bytes > _MAX_WORKSPACE_BYTES or file_count > _MAX_WORKSPACE_FILES:
                    raise ValueError("Returned workspace exceeds the size or 500-file transfer limit.")
                archive.write(path, arcname=os.path.relpath(path, workspace).replace(os.sep, "/"))

    payload = buffer.getvalue()
    if len(payload) > _MAX_WORKSPACE_BYTES:
        raise ValueError("Compressed returned workspace exceeds the 20 MB transfer limit.")
    return base64.b64encode(payload).decode("ascii")


@app.get("/health")
def health():
    return {
        "ok": True,
        "configured": bool(_TOKEN),
        "execution_enabled": _REMOTE_EGRESS_FILTER_VERIFIED,
    }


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
    if not _tokens_match(x_internal_token, _TOKEN):
        raise HTTPException(401, "Invalid or missing internal token.")
    if not name or name in {".", ".."} or os.path.basename(name) != name:
        raise HTTPException(400, "Provide a bare executable name, not a path.")
    _require_allowed_executable(name)
    if not _REMOTE_EGRESS_FILTER_VERIFIED:
        return {"name": name, "available": False, "execution_disabled": True}

    return {"name": name, "available": shutil.which(name) is not None}


@app.post("/execute")
def execute(body: ExecuteIn, x_internal_token: str = Header(default="")):
    if not _TOKEN:
        raise HTTPException(503, "This service has no TOOLS_SERVICE_TOKEN configured yet.")
    if not _tokens_match(x_internal_token, _TOKEN):
        raise HTTPException(401, "Invalid or missing internal token.")
    if not body.cmd:
        raise HTTPException(400, "Empty command.")
    _require_allowed_executable(body.cmd[0])
    if not body.target:
        raise HTTPException(400, "Missing target context. Requests must come through the OPOSITE registry.")
    # Workspace placeholders are transport paths, not network targets.
    # Validate their relative path before excluding them from hostname checks;
    # otherwise the "__OPOSITE_TMP__" marker is mistaken for OPOSITE's domain.
    guarded_arguments = []
    for argument in body.cmd[1:]:
        prefix = ""
        candidate = argument
        if argument.startswith("--") and "=" in argument:
            prefix, candidate = argument.split("=", 1)
        if candidate.startswith(_WORKSPACE_MARKER):
            try:
                _safe_relative_path(candidate[len(_WORKSPACE_MARKER):])
            except ValueError as exc:
                raise HTTPException(400, "Unsafe uploaded workspace path.") from exc
            continue
        guarded_arguments.append(argument)

    if (is_non_public_ip_target(body.target)
            or command_targets_non_public_ip(guarded_arguments)
            or text_targets_non_public_ip(body.input_text)):
        record_blocked_attempt(body.target, "internal_worker_non_public_target")
        raise HTTPException(403, non_public_target_message())
    if (is_protected_target(body.target)
            or command_targets_protected_asset(guarded_arguments)
            or text_targets_protected_asset(body.input_text)):
        record_blocked_attempt(body.target, "internal_worker")
        raise HTTPException(403, protected_target_message())

    if not _REMOTE_EGRESS_FILTER_VERIFIED:
        raise HTTPException(503, _REMOTE_EGRESS_DISABLED_MESSAGE)

    if not _EXECUTION_SLOTS.acquire(timeout=_QUEUE_WAIT_SECONDS):
        raise HTTPException(429, "Worker is busy. Retry after an active job finishes.")

    timeout = min(max(body.timeout, 1), _MAX_TIMEOUT)
    workspace = None
    command = list(body.cmd)
    response = {
        "ok": False,
        "returncode": -1,
        "stdout": "",
        "stderr": "",
    }

    try:
        if body.workspace_zip_b64 is not None:
            workspace = tempfile.mkdtemp(prefix="oposite-job-")
            _extract_workspace(body.workspace_zip_b64, workspace)
            command = [_resolve_workspace_arg(arg, workspace) for arg in command]

        returncode, stdout, stderr = _run_process(
            command, timeout, body.input_text, workspace, _child_environment()
        )
        response.update({
            "ok": True,
            "returncode": returncode,
            "stdout": _bounded_output(stdout),
            "stderr": _bounded_output(stderr),
        })
    except FileNotFoundError:
        response.update({
            "returncode": 127,
            "stderr": f"'{command[0]}' isn't installed on the tools-service.",
        })
    except subprocess.TimeoutExpired:
        response.update({
            "returncode": -1,
            "stderr": f"Timed out after {timeout}s.",
        })
    except (OSError, ValueError, zipfile.BadZipFile):
        response.update({
            "returncode": -1,
            "stderr": "Remote workspace or execution failed. Check the uploaded files and tool arguments.",
        })
    finally:
        if workspace is not None:
            try:
                response["workspace_zip_b64"] = _archive_workspace(workspace)
            except (OSError, ValueError, zipfile.BadZipFile):
                response["workspace_error"] = "The updated workspace could not be returned to the backend."
            shutil.rmtree(workspace, ignore_errors=True)
        _EXECUTION_SLOTS.release()

    return response
