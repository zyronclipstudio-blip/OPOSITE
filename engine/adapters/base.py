"""Common result shape + subprocess runner used by every adapter."""

import shutil
import subprocess
from dataclasses import dataclass, field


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


def check_binary(name: str) -> bool:
    """True if the underlying tool is actually installed on this machine -
    either as a real command on PATH, or (for a pip package with no
    usable console-script file) as a "<python> -m <tool>" fallback the
    installer already confirmed works."""
    return shutil.which(name) is not None or name in _resolved_commands()


def run(cmd: list[str], timeout: int = 120, input_text: str | None = None) -> subprocess.CompletedProcess:
    """
    Run a tool as a subprocess. cmd is always a list (never a shell
    string), so there is no shell injection surface from the target
    string or any other argument. input_text is for the handful of
    tools (like ppmap) that take their target on stdin instead of as
    a command-line argument.
    """
    if cmd and shutil.which(cmd[0]) is None:
        resolved = _resolved_commands().get(cmd[0])
        if resolved:
            cmd = resolved + cmd[1:]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input_text,
    )
