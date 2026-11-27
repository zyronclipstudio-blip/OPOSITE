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


def check_binary(name: str) -> bool:
    """True if the underlying tool is actually installed on this machine."""
    return shutil.which(name) is not None


def run(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    """
    Run a tool as a subprocess. cmd is always a list (never a shell
    string), so there is no shell injection surface from the target
    string or any other argument.
    """
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
