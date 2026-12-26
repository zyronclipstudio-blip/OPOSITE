"""Analyze a local Process Monitor trace for Windows privilege-escalation paths."""

from datetime import datetime
from pathlib import Path
import platform
import subprocess

from .base import ToolResult, check_binary


def scan(target: str) -> ToolResult:
    raw_path = str(target or "").strip().strip('"').strip("'")
    if not raw_path or Path(raw_path).suffix.lower() != ".pml":
        return ToolResult(tool="Crassus", target=raw_path, ok=False, raw_output="", error="Provide the path to a local Process Monitor .PML trace file.")

    if platform.system().lower() != "windows":
        return ToolResult(tool="Crassus", target=raw_path, ok=False, raw_output="", error="Crassus is a Windows-only tool. Run this analysis from OPOSITE on Windows.")

    try:
        trace_path = Path(raw_path).expanduser().resolve(strict=True)
    except (OSError, RuntimeError):
        return ToolResult(tool="Crassus", target=raw_path, ok=False, raw_output="", error="The selected .PML trace file could not be found or opened.")
    if not trace_path.is_file():
        return ToolResult(tool="Crassus", target=raw_path, ok=False, raw_output="", error="The selected .PML path is not a file.")

    if not check_binary("Crassus.exe"):
        return ToolResult(tool="Crassus", target=str(trace_path), ok=False, raw_output="", error="Crassus is not installed. Download the official Crassus.exe from the upstream binaries folder and place it in OPOSITE's tools folder.")

    run_id = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    output_dir = Path.home() / ".oposite" / "reports" / "crassus" / run_id
    try:
        output_dir.mkdir(parents=True, exist_ok=False)
    except OSError:
        return ToolResult(tool="Crassus", target=str(trace_path), ok=False, raw_output="", error="OPOSITE could not create a local report folder for this analysis.")

    try:
        proc = subprocess.run(
            ["Crassus.exe", str(trace_path)],
            cwd=str(output_dir),
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(tool="Crassus", target=str(trace_path), ok=False, raw_output="", error="Crassus exceeded the 600-second analysis limit and was stopped.")
    except OSError:
        return ToolResult(tool="Crassus", target=str(trace_path), ok=False, raw_output="", error="Crassus could not start. Check the local executable and Windows runtime.")

    output = proc.stdout or ""
    csv_path = output_dir / "results.csv"
    if proc.returncode == 0 and csv_path.is_file():
        findings = [line.strip() for line in output.splitlines() if line.strip()]
        findings.append(f"Analysis CSV saved locally: {csv_path}")
        if (output_dir / "stubs").is_dir():
            findings.append(f"Generated proxy-DLL source templates saved locally: {output_dir / 'stubs'}")
        findings.append("No generated source was compiled or executed by OPOSITE.")
        return ToolResult(tool="Crassus", target=str(trace_path), ok=True, raw_output=output, findings=findings)

    error = (proc.stderr or "").strip()
    if not error:
        error = f"Crassus exited with code {proc.returncode}." if proc.returncode else "Crassus completed without creating the expected results.csv report."
    return ToolResult(
        tool="Crassus",
        target=str(trace_path),
        ok=False,
        raw_output=output,
        findings=[line.strip() for line in output.splitlines() if line.strip()],
        error=error,
    )
