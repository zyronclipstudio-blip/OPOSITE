#!/usr/bin/env python3
"""Install and smoke-check OPOSITE's reviewed packages in isolated Kali containers.

Each package gets a fresh container based on Kali's official rolling image.
APT indexes and downloaded .deb files are cached between containers, but no
installed package or dependency state is shared between package tests.
Only package metadata, apt simulation, installation and safe help/version
probes are performed. No scans or network attack functions are invoked.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.kali_catalog import KALI_PACKAGE_TIERS  # noqa: E402


@dataclass(frozen=True)
class HelpProbe:
    argv: tuple[str, ...]
    accepted_exit_codes: tuple[int, ...] = (0,)
    expected_text: str = ""


# Only non-networking version/help commands are allowed here. Packages with
# GUI/service startup behaviour are installed and inventoried, but not launched.
HELP_PROBES: dict[str, HelpProbe] = {
    "nmap": HelpProbe(("nmap", "--version"), expected_text="Nmap version"),
    "dnsrecon": HelpProbe(("dnsrecon", "--help"), (0, 1), "usage"),
    "theharvester": HelpProbe(("theHarvester", "-h"), (0, 1), "theharvester"),
    "enum4linux-ng": HelpProbe(("enum4linux-ng", "--help"), (0, 1), "enum4linux"),
    "gobuster": HelpProbe(("gobuster", "version"), expected_text="gobuster"),
    "ffuf": HelpProbe(("ffuf", "-V"), expected_text="ffuf"),
    "sqlmap": HelpProbe(("sqlmap", "--version"), expected_text="sqlmap"),
    "nikto": HelpProbe(("nikto", "-Version"), (0, 1), "nikto"),
    "wpscan": HelpProbe(("wpscan", "--version", "--no-update"), expected_text="wpscan"),
    "whatweb": HelpProbe(("whatweb", "--version"), expected_text="whatweb"),
    "aircrack-ng": HelpProbe(("aircrack-ng", "--help"), (0, 1), "aircrack-ng"),
    "subfinder": HelpProbe(("subfinder", "-version"), expected_text="subfinder"),
    "hydra": HelpProbe(("hydra", "-h"), (0, 1), "hydra"),
    "john": HelpProbe(("john", "--list=build-info"), expected_text="john"),
    "hashcat": HelpProbe(("hashcat", "--version"), expected_text="hashcat"),
    "masscan": HelpProbe(("masscan", "--version"), expected_text="masscan"),
    "mitmproxy": HelpProbe(("mitmproxy", "--version"), expected_text="mitmproxy"),
    "bettercap": HelpProbe(("bettercap", "-version"), expected_text="bettercap"),
    "radare2": HelpProbe(("r2", "-v"), expected_text="radare2"),
    "jadx": HelpProbe(("jadx", "--version"), expected_text="jadx"),
    "apktool": HelpProbe(("apktool", "--version"), expected_text="apktool"),
    "amass": HelpProbe(("amass", "-version"), expected_text="amass"),
    "reaver": HelpProbe(("reaver", "-h"), (0, 1), "reaver"),
    "nuclei": HelpProbe(("nuclei", "-version"), expected_text="nuclei"),
    "katana": HelpProbe(("katana", "-version"), expected_text="katana"),
    "arjun": HelpProbe(("arjun", "--help"), (0, 1), "arjun"),
    "dalfox": HelpProbe(("dalfox", "version"), expected_text="dalfox"),
    "metasploit-framework": HelpProbe(("msfconsole", "--version"), expected_text="metasploit"),
    "netexec": HelpProbe(("nxc", "--version"), expected_text="netexec"),
    "certipy-ad": HelpProbe(("certipy", "-h"), (0, 1), "certipy"),
    "impacket-scripts": HelpProbe(("impacket-smbclient", "-h"), (0, 1), "impacket"),
    "evil-winrm": HelpProbe(("evil-winrm", "-h"), (0, 1), "evil-winrm"),
    "coercer": HelpProbe(("coercer", "-h"), (0, 1), "coercer"),
    "adaptixc2": HelpProbe(("adaptixserver", "-h"), (0, 1), "adaptix"),
    "bloodyad": HelpProbe(("bloodyAD", "--help"), (0, 1), "bloody"),
    "ghidra": HelpProbe(("analyzeHeadless", "-help"), (0, 1), "ghidra"),
    "afl++": HelpProbe(("afl-fuzz", "-h"), (0, 1), "afl"),
    "penelope": HelpProbe(("penelope", "-h"), (0, 1), "penelope"),
}

PROBE_SKIP_REASONS = {
    "burpsuite": "GUI application; do not launch a GUI in package CI.",
    "zaproxy": "GUI/service application; install only in headless package CI.",
    "responder": "Network listener; never launch it in package CI.",
    "beef-xss": "Web service; do not start the service in package CI.",
}


def _run(
    args: Sequence[str],
    *,
    runner: Callable = subprocess.run,
    timeout: int = 120,
) -> subprocess.CompletedProcess:
    return runner(
        list(args), capture_output=True, text=True, timeout=timeout, check=False
    )


def _volume_args(lists_dir: Path, archives_dir: Path) -> list[str]:
    return [
        "--volume", f"{lists_dir.resolve()}:/var/lib/apt/lists",
        "--volume", f"{archives_dir.resolve()}:/var/cache/apt/archives",
    ]


def build_package_script(package: str, probe: HelpProbe | None) -> str:
    """Build a fixed shell script; package and probe values come from source constants."""
    pkg = shlex.quote(package)
    lines = [
        "set +e",
        "export DEBIAN_FRONTEND=noninteractive",
        "printf '%s\\n' '#!/bin/sh' 'exit 101' > /usr/sbin/policy-rc.d",
        "chmod 0755 /usr/sbin/policy-rc.d",
        f"apt-cache policy {pkg} > /tmp/oposite-policy.log 2>&1",
        "CANDIDATE=$(awk '/Candidate:/ {print $2; exit}' /tmp/oposite-policy.log)",
        "printf 'OPOSITE_CANDIDATE=%s\\n' \"$CANDIDATE\"",
        f"apt-get --simulate --no-install-recommends install {pkg} > /tmp/oposite-sim.log 2>&1",
        "SIM_RC=$?",
        "printf 'OPOSITE_SIM_EXIT=%s\\n' \"$SIM_RC\"",
        "tail -n 25 /tmp/oposite-sim.log",
        "if [ \"$SIM_RC\" -ne 0 ]; then printf '%s\\n' 'OPOSITE_INSTALL_EXIT=SKIPPED'; exit 0; fi",
        f"apt-get install --yes --no-install-recommends {pkg} > /tmp/oposite-install.log 2>&1",
        "INSTALL_RC=$?",
        "printf 'OPOSITE_INSTALL_EXIT=%s\\n' \"$INSTALL_RC\"",
        "tail -n 35 /tmp/oposite-install.log",
        f"dpkg-query -W -f='\u0024{{Status}}|\u0024{{Version}}\\n' {pkg} > /tmp/oposite-dpkg.log 2>&1",
        "DPKG_RC=$?",
        "printf 'OPOSITE_DPKG_EXIT=%s\\n' \"$DPKG_RC\"",
        "cat /tmp/oposite-dpkg.log",
    ]
    if probe is None:
        reason = PROBE_SKIP_REASONS.get(package, "No non-networking probe is configured.")
        lines.extend([
            "printf '%s\\n' 'OPOSITE_PROBE=SKIPPED'",
            f"printf '%s\\n' {shlex.quote('OPOSITE_PROBE_REASON=' + reason)}",
        ])
    else:
        command = shlex.join(probe.argv)
        accepted = ",".join(str(code) for code in probe.accepted_exit_codes)
        lines.extend([
            f"PROBE_COMMAND={shlex.quote(command)}",
            "timeout --signal=TERM 35s sh -c \"$PROBE_COMMAND\" > /tmp/oposite-probe.log 2>&1",
            "PROBE_RC=$?",
            "printf 'OPOSITE_PROBE_EXIT=%s\\n' \"$PROBE_RC\"",
            f"printf '%s\\n' {shlex.quote('OPOSITE_PROBE_ACCEPTED=' + accepted)}",
            f"printf '%s\\n' {shlex.quote('OPOSITE_PROBE_EXPECT=' + probe.expected_text)}",
            "printf '%s\\n' 'OPOSITE_PROBE_OUTPUT_BEGIN'",
            "tail -n 30 /tmp/oposite-probe.log",
        ])
    lines.append("exit 0")
    return "\n".join(lines)


def parse_package_output(package: str, tier: str, output: str, returncode: int) -> dict:
    def value(pattern: str) -> str | None:
        match = re.search(pattern, output, re.MULTILINE)
        return match.group(1).strip() if match else None

    candidate = value(r"^OPOSITE_CANDIDATE=(.*)$")
    sim_exit = value(r"^OPOSITE_SIM_EXIT=(\d+)$")
    install_exit = value(r"^OPOSITE_INSTALL_EXIT=(\d+|SKIPPED)$")
    dpkg_exit = value(r"^OPOSITE_DPKG_EXIT=(\d+)$")
    dpkg_line = value(r"^((?:install ok installed|[^|]+)\|[^\n]+)$")
    probe_skip = "OPOSITE_PROBE=SKIPPED" in output
    probe_exit = value(r"^OPOSITE_PROBE_EXIT=(-?\d+)$")
    accepted_line = value(r"^OPOSITE_PROBE_ACCEPTED=([0-9,]+)$")
    expected = value(r"^OPOSITE_PROBE_EXPECT=(.*)$") or ""
    accepted = tuple(int(part) for part in accepted_line.split(",")) if accepted_line else (0,)
    if probe_skip:
        probe_status = "skipped"
    elif probe_exit is None:
        probe_status = "failed"
    else:
        probe_marker = "OPOSITE_PROBE_OUTPUT_BEGIN\n"
        probe_output = output.split(probe_marker, 1)[1].lower() if probe_marker in output else ""
        has_expected = not expected or expected.lower() in probe_output
        probe_status = "passed" if int(probe_exit) in accepted and has_expected else "failed"

    sim_status = (
        "passed" if sim_exit == "0" else
        "failed" if sim_exit is not None else
        "blocked"
    )
    install_status = (
        "passed" if install_exit == "0" and dpkg_exit == "0" and dpkg_line and dpkg_line.startswith("install ok installed|") else
        "failed" if install_exit not in (None, "SKIPPED") else
        "not_run"
    )
    metadata_status = "passed" if candidate and candidate != "(none)" else "failed"
    if returncode != 0 and sim_exit is None:
        metadata_status = "blocked"
        sim_status = "blocked"
        install_status = "blocked"

    version = dpkg_line.split("|", 1)[1] if dpkg_line else None
    return {
        "package": package,
        "tier": tier,
        "apt_candidate": candidate,
        "apt_metadata": metadata_status,
        "install_simulation": sim_status,
        "install_simulation_exit": int(sim_exit) if sim_exit and sim_exit.isdigit() else None,
        "installation": install_status,
        "install_exit": int(install_exit) if install_exit and install_exit.isdigit() else None,
        "installed_version": version,
        "help_version_probe": probe_status,
        "help_version_command": list(HELP_PROBES[package].argv) if package in HELP_PROBES else None,
        "help_version_probe_exit": int(probe_exit) if probe_exit and probe_exit.lstrip("-").isdigit() else None,
        "docker_exit": returncode,
        "output_tail": output[-12000:],
    }


def verify_package(
    image: str,
    package: str,
    tier: str,
    lists_dir: Path,
    archives_dir: Path,
    *,
    runner: Callable = subprocess.run,
    timeout: int = 1200,
) -> dict:
    probe = HELP_PROBES.get(package)
    script = build_package_script(package, probe)
    args = [
        "docker", "run", "--rm",
        *_volume_args(lists_dir, archives_dir),
        image, "/bin/sh", "-c", script,
    ]
    try:
        result = _run(args, runner=runner, timeout=timeout)
        output = (result.stdout or "") + "\n" + (result.stderr or "")
        return parse_package_output(package, tier, output, result.returncode)
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {
            "package": package, "tier": tier,
            "apt_candidate": None, "apt_metadata": "blocked",
            "install_simulation": "blocked", "install_simulation_exit": None,
            "installation": "blocked", "install_exit": None,
            "installed_version": None, "help_version_probe": "blocked",
            "help_version_command": list(probe.argv) if probe else None,
            "help_version_probe_exit": None, "docker_exit": None,
            "output_tail": (stdout + "\n" + stderr)[-12000:],
            "error": f"Timed out after {timeout} seconds.",
        }


def _write_report(report: dict, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown = [
        "# Kali package installation verification",
        "",
        f"- Image: `{report['image']}`",
        f"- Image digest: `{report.get('image_digest') or 'unknown'}`",
        f"- Checked: {report['checked_at']}",
        "",
        "| Package | Tier | APT metadata | Simulation | Install | Help/version |",
        "|---|---|---|---|---|---|",
    ]
    for item in report["packages"]:
        markdown.append(
            f"| `{item['package']}` | {item['tier']} | {item['apt_metadata']} | "
            f"{item['install_simulation']} | {item['installation']} | {item['help_version_probe']} |"
        )
    markdown += ["", "This does not test WSL2 hardware, GPU acceleration, network attacks or tool functionality against a target."]
    output.with_suffix(".md").write_text("\n".join(markdown) + "\n", encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="kalilinux/kali-rolling:latest")
    parser.add_argument("--output", type=Path, default=Path("artifacts/kali-package-verification.json"))
    parser.add_argument("--package-timeout", type=int, default=1200)
    parser.add_argument("--package", action="append", dest="packages", help="Verify only this package; may be repeated.")
    args = parser.parse_args(argv)

    chosen = list(KALI_PACKAGE_TIERS.items())
    if args.packages:
        unknown = sorted(set(args.packages) - set(KALI_PACKAGE_TIERS))
        if unknown:
            parser.error("Unreviewed package(s): " + ", ".join(unknown))
        chosen = [(package, KALI_PACKAGE_TIERS[package]) for package in KALI_PACKAGE_TIERS if package in set(args.packages)]

    report = {
        "image": args.image,
        "image_digest": None,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "environment": "official Kali rolling Docker image; fresh container per package",
        "cache": "APT indexes and downloaded .deb archives shared; installed dpkg state is not shared",
        "packages": [],
        "overall_status": "running",
    }
    runner = subprocess.run
    try:
        version = _run(["docker", "version", "--format", "{{.Server.Version}}"], runner=runner, timeout=30)
        if version.returncode != 0:
            raise RuntimeError(version.stderr or "Docker engine is not available.")
        pull = _run(["docker", "pull", args.image], runner=runner, timeout=300)
        if pull.returncode != 0:
            raise RuntimeError(pull.stderr or "Could not pull the official Kali container image.")
        inspect = _run(
            ["docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", args.image],
            runner=runner, timeout=30,
        )
        report["image_digest"] = (inspect.stdout or "").strip() or None

        with tempfile.TemporaryDirectory(prefix="oposite-kali-apt-") as temp:
            root = Path(temp)
            lists_dir = root / "lists"
            archives_dir = root / "archives"
            lists_dir.mkdir()
            archives_dir.mkdir()
            update_script = "export DEBIAN_FRONTEND=noninteractive; apt-get update"
            update = _run([
                "docker", "run", "--rm",
                *_volume_args(lists_dir, archives_dir),
                args.image, "/bin/sh", "-c", update_script,
            ], runner=runner, timeout=600)
            report["apt_index_update"] = {
                "status": "passed" if update.returncode == 0 else "failed",
                "exit_code": update.returncode,
                "output_tail": ((update.stdout or "") + "\n" + (update.stderr or ""))[-12000:],
            }
            if update.returncode != 0:
                raise RuntimeError("Kali APT index update failed; package verification stopped.")

            failures = 0
            for index, (package, tier) in enumerate(chosen, start=1):
                print(f"[{index}/{len(chosen)}] Installing and checking {package} ({tier})", flush=True)
                item = verify_package(
                    args.image, package, tier, lists_dir, archives_dir,
                    runner=runner, timeout=args.package_timeout,
                )
                report["packages"].append(item)
                if (
                    item["apt_metadata"] != "passed"
                    or item["install_simulation"] != "passed"
                    or item["installation"] != "passed"
                    or item["help_version_probe"] == "failed"
                ):
                    failures += 1
                print(
                    f"  APT={item['apt_metadata']} simulation={item['install_simulation']} "
                    f"install={item['installation']} probe={item['help_version_probe']}",
                    flush=True,
                )
        report["overall_status"] = "passed" if failures == 0 else "failed"
        report["failed_packages"] = failures
    except Exception as exc:
        report["overall_status"] = "failed"
        report["error"] = str(exc)
        report["failed_packages"] = len([
            item for item in report["packages"]
            if item["apt_metadata"] != "passed"
            or item["install_simulation"] != "passed"
            or item["installation"] != "passed"
            or item["help_version_probe"] == "failed"
        ])
        _write_report(report, args.output)
        print(f"ERROR: {exc}")
        return 1

    _write_report(report, args.output)
    return 0 if report["overall_status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
