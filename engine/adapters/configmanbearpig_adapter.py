"""Local-only, DC-only SCCM attack-path discovery via ConfigManBearPig."""

from datetime import datetime
from pathlib import Path
import re
import subprocess

from .base import ToolResult, check_binary, run

_VALID_DOMAIN = re.compile(
    r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
)


def scan(target: str) -> ToolResult:
    domain = str(target or "").strip().rstrip(".")
    if not _VALID_DOMAIN.fullmatch(domain):
        return ToolResult(
            tool="ConfigManBearPig",
            target=domain,
            ok=False,
            raw_output="",
            error="Enter one authorized Active Directory DNS domain, such as example.internal.",
        )

    if not check_binary("openhound"):
        return ToolResult(
            tool="ConfigManBearPig",
            target=domain,
            ok=False,
            raw_output="",
            error=(
                "OpenHound/ConfigManBearPig is not installed. Requires system Python 3.13 or 3.14. "
                "Install uv, then run: uv tool install openhound --with configmanbearpig --prerelease=allow. "
                "Official instructions: https://github.com/SpecterOps/ConfigManBearPig"
            ),
        )

    run_id = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    output_dir = Path.home() / ".oposite" / "reports" / "configmanbearpig" / run_id
    try:
        output_dir.mkdir(parents=True, exist_ok=False)
    except OSError:
        return ToolResult(
            tool="ConfigManBearPig",
            target=domain,
            ok=False,
            raw_output="",
            error="OPOSITE could not create a local report folder for the SCCM graph.",
        )

    # --dc-only forces LDAP + DNS discovery and skips local/per-host collection.
    # No credentials, hashes, tickets, proxy, upload or arbitrary CLI options.
    command = [
        "openhound", "collect", "sccm", str(output_dir),
        "--run-all", "--dc-only", "--domain", domain,
    ]
    try:
        proc = run(command, timeout=1800)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="ConfigManBearPig",
            target=domain,
            ok=False,
            raw_output="",
            error="SCCM discovery exceeded the 1,800-second limit and was stopped.",
        )
    except Exception:
        return ToolResult(
            tool="ConfigManBearPig",
            target=domain,
            ok=False,
            raw_output="",
            error="OpenHound could not start. Check its local Python 3.13/3.14 installation.",
        )

    output = proc.stdout or ""
    graph_dir = output_dir / "graph"
    graph_files = []
    if graph_dir.is_dir():
        try:
            graph_files = [path for path in graph_dir.rglob("*") if path.is_file()]
        except OSError:
            graph_files = []

    if proc.returncode == 0 and graph_files:
        findings = [line.strip() for line in output.splitlines() if line.strip()]
        findings.append(f"BloodHound OpenGraph files saved locally: {graph_dir}")
        findings.append("Collection mode: DC-only LDAP and DNS; per-host probing was disabled.")
        findings.append("OPOSITE did not upload the collected data.")
        return ToolResult(
            tool="ConfigManBearPig",
            target=domain,
            ok=True,
            raw_output=output,
            findings=findings,
        )

    error = (proc.stderr or "").strip()
    if not error:
        error = (
            f"OpenHound exited with code {proc.returncode}."
            if proc.returncode
            else "Collection finished without producing the expected local graph files."
        )
    return ToolResult(
        tool="ConfigManBearPig",
        target=domain,
        ok=False,
        raw_output=output,
        findings=[line.strip() for line in output.splitlines() if line.strip()],
        error=error,
    )
