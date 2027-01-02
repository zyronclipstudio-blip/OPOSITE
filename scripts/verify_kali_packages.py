"""Install and safely smoke-check the reviewed OPOSITE Kali package set.

Each package gets a fresh official Kali container and its own dpkg state.
APT metadata and downloaded archives are cached between containers. The
container network is disconnected before help/version probes execute.
No target-facing actions are run.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from engine.kali_catalog import _OFFENSIVE_PACKAGE_ALLOWLIST

IMAGE = "kalilinux/kali-rolling:latest"
PACKAGE_TIMEOUT_SECONDS = 1200
PROBE_TIMEOUT_SECONDS = 45
MAX_LOG_CHARS = 5000

TOOL_TIERS = {
    "nmap": "Standard",
    "dnsrecon": "Standard",
    "theharvester": "Standard",
    "enum4linux-ng": "Standard",
    "gobuster": "Standard",
    "ffuf": "Standard",
    "sqlmap": "Standard",
    "nikto": "Standard",
    "wpscan": "Standard",
    "whatweb": "Standard",
    "aircrack-ng": "Standard",
    "subfinder": "Standard",
    "burpsuite": "Pro",
    "hydra": "Pro",
    "john": "Pro",
    "hashcat": "Pro",
    "masscan": "Pro",
    "mitmproxy": "Pro",
    "bettercap": "Pro",
    "radare2": "Pro",
    "jadx": "Pro",
    "apktool": "Pro",
    "amass": "Pro",
    "reaver": "Pro",
    "nuclei": "Pro",
    "katana": "Pro",
    "arjun": "Pro",
    "dalfox": "Pro",
    "zaproxy": "Pro",
    "metasploit-framework": "Pro Max",
    "netexec": "Pro Max",
    "certipy-ad": "Pro Max",
    "impacket-scripts": "Pro Max",
    "evil-winrm": "Pro Max",
    "coercer": "Pro Max",
    "adaptixc2": "Pro Max",
    "responder": "Pro Max",
    "bloodyad": "Pro Max",
    "beef-xss": "Pro Max",
    "ghidra": "Pro Max",
    "afl++": "Pro Max",
    "penelope": "Pro Max",
}

# These commands are limited to help/version/build-information output.
# The Docker network is disconnected before any of them execute.
SAFE_PROBES = {
    "nmap": ("nmap", "--version"),
    "dnsrecon": ("dnsrecon", "-h"),
    "theharvester": ("theHarvester", "-h"),
    "enum4linux-ng": ("enum4linux-ng", "-h"),
    "gobuster": ("gobuster", "--version"),
    "ffuf": ("ffuf", "-V"),
    "sqlmap": ("sqlmap", "--version"),
    "nikto": ("nikto", "-Version"),
    "wpscan": ("wpscan", "--version"),
    "whatweb": ("whatweb", "--version"),
    "aircrack-ng": ("aircrack-ng", "--help"),
    "subfinder": ("subfinder", "-version"),
    "hydra": ("hydra", "-h"),
    "john": ("john", "--list=build-info"),
    "hashcat": ("hashcat", "--version"),
    "masscan": ("masscan", "--version"),
    "mitmproxy": ("mitmproxy", "--version"),
    "bettercap": ("bettercap", "-version"),
    "radare2": ("r2", "-v"),
    "jadx": ("jadx", "--version"),
    "apktool": ("apktool", "--version"),
    "reaver": ("reaver", "-h"),
    "nuclei": ("nuclei", "-version"),
    "katana": ("katana", "-version"),
    "arjun": ("arjun", "-h"),
    "dalfox": ("dalfox", "--version"),
    "metasploit-framework": ("msfconsole", "--version"),
    "netexec": ("nxc", "-h"),
    "certipy-ad": ("certipy-ad", "-h"),
    "impacket-scripts": ("impacket-GetNPUsers", "-h"),
    "evil-winrm": ("evil-winrm", "--help"),
    "coercer": ("coercer", "-h"),
    "responder": ("responder", "-h"),
    "bloodyad": ("bloodyad", "-h"),
    "afl++": ("afl-fuzz", "-h"),
}

# GUI applications and service/client suites are installed and verified in
# dpkg, but are not launched by this headless CI job.
NO_HEADLESS_PROBE = {
    "burpsuite": "GUI application; GUI startup must be tested on Kali desktop",
    "zaproxy": "GUI/service application; do not start daemon in package CI",
    "adaptixc2": "C2 client/server suite; do not launch services in package CI",
    "beef-xss": "Service application; service startup requires an isolated lab",
    "ghidra": "GUI and headless-analysis suite; validate with a controlled sample project",
    "penelope": "Interactive shell manager requires a real TTY; headless package CI cannot safely probe it",
    "amass": "Amass checks for Libpostal data updates even during its version probe; automatic probing could make an external request",
}

# Reviewed nonzero informational exit codes. Each one additionally requires
# recognisable output, so an arbitrary error cannot pass a probe.
PROBE_NONZERO_POLICIES = {
    "afl++": {"returncodes": (1,), "required_text": ("afl-fuzz", "Required parameters:")},
    "hydra": {"returncodes": (255,), "required_text": ("Hydra v", "Syntax:")},
    "masscan": {"returncodes": (1,), "required_text": ("Masscan version",)},
    "reaver": {"returncodes": (1,), "required_text": ("Reaver v", "Required Arguments:")},
    "netexec": {"returncodes": (1,), "required_text": ("usage: nxc", "Version :")},
}

# AdaptixC2's Kali post-install script invokes openssl to create a local certificate,
# but its package metadata omits that prerequisite.
INSTALL_EXTRA_DEPENDENCIES = {"adaptixc2": ("openssl",)}

_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*$")
_CANDIDATE_RE = re.compile(r"^\s*Candidate:\s*(\S+)\s*$", re.MULTILINE)


def validate_catalogue() -> None:
    package_names = set(TOOL_TIERS)
    if package_names != set(_OFFENSIVE_PACKAGE_ALLOWLIST):
        missing = sorted(set(_OFFENSIVE_PACKAGE_ALLOWLIST) - package_names)
        extra = sorted(package_names - set(_OFFENSIVE_PACKAGE_ALLOWLIST))
        raise RuntimeError(f"Verifier/catalogue mismatch. Missing={missing}; extra={extra}")
    if set(SAFE_PROBES) & set(NO_HEADLESS_PROBE):
        raise RuntimeError("A package cannot have both a CLI probe and a headless skip.")
    if set(SAFE_PROBES) | set(NO_HEADLESS_PROBE) != package_names:
        raise RuntimeError("Every package must have exactly one safe probe policy.")
    if not set(INSTALL_EXTRA_DEPENDENCIES).issubset(package_names):
        raise RuntimeError("Install prerequisites may only be assigned to reviewed catalogue packages")
    for package in package_names:
        if not _PACKAGE_RE.fullmatch(package):
            raise RuntimeError(f"Unsafe package identifier in allowlist: {package}")
    allowed_flags = {"--version", "-version", "-Version", "--help", "-h", "-V", "-v", "--list=build-info"}
    for package, command in SAFE_PROBES.items():
        if not command or command[1] not in allowed_flags:
            raise RuntimeError(f"Probe for {package} is not a recognized help/version-only command: {command}")
        if command[1] == "version":
            raise RuntimeError(f"Probe for {package} uses an ambiguous subcommand instead of a help/version flag")
    if not set(PROBE_NONZERO_POLICIES).issubset(SAFE_PROBES):
        raise RuntimeError("A nonzero exit policy references a package without a CLI probe")


def partition_packages(batch_index: int, batch_count: int) -> list[str]:
    if batch_count < 1 or batch_index < 0 or batch_index >= batch_count:
        raise ValueError("Invalid verification batch.")
    ordered = sorted(TOOL_TIERS, key=lambda p: (("Standard", "Pro", "Pro Max").index(TOOL_TIERS[p]), p))
    return ordered[batch_index::batch_count]


def run_command(command: list[str], *, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)


def tail(value: str | None, limit: int = MAX_LOG_CHARS) -> str:
    return (value or "")[-limit:]


def install_package_set(package: str) -> list[str]:
    """Return a reviewed package and its fixed install-time prerequisites."""
    if package not in TOOL_TIERS:
        raise ValueError(f"Package is not in the reviewed Kali catalogue: {package}")
    extras = list(INSTALL_EXTRA_DEPENDENCIES.get(package, ()))
    if any(not _PACKAGE_RE.fullmatch(item) for item in extras):
        raise RuntimeError(f"Invalid fixed install prerequisite for {package}")
    return list(dict.fromkeys([*extras, package]))


def candidate_version(output: str) -> str:
    match = _CANDIDATE_RE.search(output or "")
    if not match or match.group(1) == "(none)":
        return ""
    return match.group(1)


def probe_succeeded(package: str, returncode: int, output: str) -> bool:
    """Accept normal success or an explicitly reviewed nonzero info result."""
    if not (output or "").strip():
        return False
    if returncode == 0:
        return True
    policy = PROBE_NONZERO_POLICIES.get(package)
    if not policy or returncode not in policy["returncodes"]:
        return False
    return all(marker in output for marker in policy["required_text"])


def _new_result(package: str) -> dict[str, Any]:
    return {
        "package": package,
        "tier": TOOL_TIERS[package],
        "candidate_version": "",
        "apt_metadata": "Not run",
        "install_simulation": "Not run",
        "installed": "Not run",
        "installed_version": "",
        "help_version_probe": "Not run",
        "probe_command": list(SAFE_PROBES[package]) if package in SAFE_PROBES else None,
        "probe_policy": NO_HEADLESS_PROBE.get(package, ""),
        "install_prerequisites": list(INSTALL_EXTRA_DEPENDENCIES.get(package, ())),
        "probe_output": "",
        "error": "",
        "functional_test": "Not run",
    }


def _docker_exec(container: str, *args: str, timeout: int = PACKAGE_TIMEOUT_SECONDS) -> subprocess.CompletedProcess[str]:
    return run_command(["docker", "exec", container, *args], timeout=timeout)


def verify_one_package(
    package: str,
    *,
    lists_volume: str,
    archives_volume: str,
    image: str,
    container_name: str,
) -> dict[str, Any]:
    result = _new_result(package)
    mounts = [
        "--mount", f"type=volume,source={lists_volume},target=/var/lib/apt/lists",
        "--mount", f"type=volume,source={archives_volume},target=/var/cache/apt/archives",
    ]
    created = run_command([
        "docker", "create", "--name", container_name, *mounts,
        "--env", "DEBIAN_FRONTEND=noninteractive",
        "--env", "DEBIAN_PRIORITY=critical",
        image, "sh", "-c", "while :; do sleep 3600; done",
    ])
    if created.returncode:
        result["error"] = "Container creation failed: " + tail(created.stderr or created.stdout)
        result["apt_metadata"] = result["install_simulation"] = result["installed"] = result["help_version_probe"] = "Blocked"
        return result

    try:
        started = run_command(["docker", "start", container_name], timeout=60)
        if started.returncode:
            result["error"] = "Container start failed: " + tail(started.stderr or started.stdout)
            result["apt_metadata"] = result["install_simulation"] = result["installed"] = result["help_version_probe"] = "Blocked"
            return result

        policy = _docker_exec(
            container_name, "sh", "-c",
            "printf '#!/bin/sh\\nexit 101\\n' > /usr/sbin/policy-rc.d && chmod 0755 /usr/sbin/policy-rc.d",
            timeout=30,
        )
        if policy.returncode:
            result["error"] = "Could not disable package service auto-start: " + tail(policy.stderr or policy.stdout)
            result["apt_metadata"] = result["install_simulation"] = result["installed"] = result["help_version_probe"] = "Blocked"
            return result

        apt_policy = _docker_exec(container_name, "apt-cache", "policy", package, timeout=60)
        version = candidate_version(apt_policy.stdout)
        result["candidate_version"] = version
        if apt_policy.returncode or not version:
            result["apt_metadata"] = "Failed"
            result["error"] = "No APT candidate found. " + tail(apt_policy.stderr or apt_policy.stdout)
            result["install_simulation"] = result["installed"] = result["help_version_probe"] = "Not run"
            return result
        result["apt_metadata"] = "Passed"

        install_packages = install_package_set(package)
        simulation = _docker_exec(
            container_name, "apt-get", "-s", "--no-install-recommends", "install", *install_packages,
            timeout=300,
        )
        if simulation.returncode:
            result["install_simulation"] = "Failed"
            result["error"] = "APT simulation failed: " + tail(simulation.stderr or simulation.stdout)
            result["installed"] = result["help_version_probe"] = "Not run"
            return result
        result["install_simulation"] = "Passed"

        install = subprocess.run(
            [
                "docker", "exec", "-e", "DEBIAN_FRONTEND=noninteractive",
                "-e", "DEBIAN_PRIORITY=critical", container_name,
                "apt-get", "-y", "--no-install-recommends", "install", *install_packages,
            ],
            capture_output=True, text=True, timeout=PACKAGE_TIMEOUT_SECONDS, check=False,
        )
        if install.returncode:
            result["installed"] = "Failed"
            install_output = (install.stdout or "") + "\n" + (install.stderr or "")
            result["error"] = "APT install failed: " + tail(install_output)
            result["help_version_probe"] = "Not run"
            return result

        installed_record = _docker_exec(container_name, "dpkg-query", "-W", package, timeout=60)
        if installed_record.returncode:
            result["installed"] = "Failed"
            result["error"] = "dpkg-query could not confirm the installed package: " + tail(installed_record.stderr or installed_record.stdout)
            result["help_version_probe"] = "Not run"
            return result
        fields = installed_record.stdout.strip().split()
        result["installed"] = "Passed"
        result["installed_version"] = fields[-1] if len(fields) > 1 else version

        # No scanner, network client or service can reach a target from this point.
        disconnected = run_command(["docker", "network", "disconnect", "bridge", container_name], timeout=30)
        if disconnected.returncode:
            result["help_version_probe"] = "Blocked"
            result["error"] = "Network isolation failed; probe was not run: " + tail(disconnected.stderr or disconnected.stdout)
            return result

        probe = SAFE_PROBES.get(package)
        if probe is None:
            result["help_version_probe"] = "Blocked (headless probe not applicable)"
            result["probe_output"] = NO_HEADLESS_PROBE[package]
            return result

        probe_result = _docker_exec(container_name, "timeout", "30s", *probe, timeout=PROBE_TIMEOUT_SECONDS)
        result["probe_output"] = tail((probe_result.stdout or "") + (probe_result.stderr or ""))
        if probe_succeeded(package, probe_result.returncode, result["probe_output"]):
            result["help_version_probe"] = "Passed"
        else:
            result["help_version_probe"] = "Failed"
            result["error"] = (
                f"Safe help/version probe exited {probe_result.returncode}. "
                + result["probe_output"]
            )
        return result
    except subprocess.TimeoutExpired as exc:
        result["error"] = f"Timed out while verifying package (limit {exc.timeout}s)."
        if result["apt_metadata"] == "Not run":
            result["apt_metadata"] = "Blocked"
        if result["install_simulation"] == "Not run":
            result["install_simulation"] = "Blocked"
        if result["installed"] == "Not run":
            result["installed"] = "Blocked"
        if result["help_version_probe"] == "Not run":
            result["help_version_probe"] = "Blocked"
        return result
    finally:
        run_command(["docker", "rm", "-f", container_name], timeout=60)


def make_markdown_report(results: list[dict[str, Any]], image_digest: str, batch_index: int, batch_count: int) -> str:
    q = chr(96)
    lines = [
        "# Kali package verification results",
        "",
        f"- Image: {q}{IMAGE}{q}",
        f"- Image digest: {q}{image_digest or 'not available'}{q}",
        f"- Batch: {batch_index + 1}/{batch_count}",
        f"- Test time (UTC): {datetime.now(timezone.utc).isoformat()}",
        "- Every package used a fresh container and a separate APT install attempt.",
        "- Help/version probes ran only after the container network was disconnected.",
        "- No active scans, authentication attempts, exploitation or C2 actions were run.",
        "",
        "| Package | Tier | APT metadata | Install simulation | Installed | Help/version probe | Functional test |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in results:
        lines.append(
            f"| {q}{item['package']}{q} | {item['tier']} | {item['apt_metadata']} "
            f"| {item['install_simulation']} | {item['installed']} "
            f"| {item['help_version_probe']} | {item['functional_test']} |"
        )
    lines.extend(["", "## Package notes", ""])
    for item in results:
        if item["error"] or item["probe_policy"]:
            lines.append(f"### {q}{item['package']}{q}")
            if item["probe_policy"]:
                lines.append(f"- Headless probe policy: {item['probe_policy']}")
            if item["error"]:
                lines.append(f"- Error: {q}{item['error'].replace(chr(96), '')[:1000]}{q}")
            if item["probe_output"] and item["probe_policy"]:
                lines.append(f"- Note: {item['probe_output']}")
            lines.append("")
    lines.extend([
        "## Interpretation",
        "",
        "- A passing package install proves only that this Kali image can resolve and install that package in this container.",
        "- A passing help/version probe proves only that the named executable starts and prints its informational output.",
        "- GUI/service applications are not launched in this headless test.",
        "- Functional testing remains Not run and must be done later in an isolated, deliberately vulnerable lab.",
        "- This container run does not prove Windows WSL2 hardware, GUI, GPU, wireless USB or service integration.",
        "",
    ])
    return "\n".join(lines)


def run_batch(batch_index: int, batch_count: int, output_dir: Path) -> int:
    validate_catalogue()
    packages = partition_packages(batch_index, batch_count)
    output_dir.mkdir(parents=True, exist_ok=True)

    run_id = re.sub(r"[^A-Za-z0-9_.-]", "-", os.environ.get("GITHUB_RUN_ID", "local"))
    suffix = f"{run_id}-{batch_index}"
    lists_volume = f"oposite-kali-lists-{suffix}"
    archives_volume = f"oposite-kali-archives-{suffix}"
    results: list[dict[str, Any]] = []
    image_digest = ""

    pull = run_command(["docker", "pull", IMAGE], timeout=900)
    if pull.returncode:
        results = [_new_result(p) for p in packages]
        for item in results:
            item["apt_metadata"] = item["install_simulation"] = item["installed"] = item["help_version_probe"] = "Blocked"
            item["error"] = "Could not pull official Kali image: " + tail(pull.stderr or pull.stdout)
    else:
        inspected = run_command(
            ["docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", IMAGE],
            timeout=60,
        )
        image_digest = inspected.stdout.strip() if inspected.returncode == 0 else ""

        for volume in (lists_volume, archives_volume):
            created = run_command(["docker", "volume", "create", volume], timeout=60)
            if created.returncode:
                raise RuntimeError("Could not create APT cache volume: " + tail(created.stderr or created.stdout))

        update = run_command([
            "docker", "run", "--rm",
            "--mount", f"type=volume,source={lists_volume},target=/var/lib/apt/lists",
            "--mount", f"type=volume,source={archives_volume},target=/var/cache/apt/archives",
            IMAGE, "apt-get", "update",
        ], timeout=900)
        if update.returncode:
            for package in packages:
                item = _new_result(package)
                item["apt_metadata"] = item["install_simulation"] = item["installed"] = item["help_version_probe"] = "Blocked"
                item["error"] = "Kali APT index refresh failed: " + tail(update.stderr or update.stdout)
                results.append(item)
        else:
            for index, package in enumerate(packages):
                print(f"VERIFY {package} ({index + 1}/{len(packages)} in batch {batch_index + 1})", flush=True)
                container_name = f"oposite-kali-verify-{suffix}-{index}"
                item = verify_one_package(
                    package,
                    lists_volume=lists_volume,
                    archives_volume=archives_volume,
                    image=IMAGE,
                    container_name=container_name,
                )
                print(
                    f"RESULT {package}: APT={item['apt_metadata']}; "
                    f"simulation={item['install_simulation']}; "
                    f"install={item['installed']}; probe={item['help_version_probe']}",
                    flush=True,
                )
                results.append(item)

        for volume in (lists_volume, archives_volume):
            run_command(["docker", "volume", "rm", "-f", volume], timeout=60)

    payload = {
        "image": IMAGE,
        "image_digest": image_digest,
        "batch_index": batch_index,
        "batch_count": batch_count,
        "tested_at_utc": datetime.now(timezone.utc).isoformat(),
        "results": results,
    }
    stem = f"kali-verification-batch-{batch_index}"
    (output_dir / f"{stem}.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (output_dir / f"{stem}.md").write_text(
        make_markdown_report(results, image_digest, batch_index, batch_count),
        encoding="utf-8",
    )

    failed = [
        item for item in results
        if item["apt_metadata"] == "Failed"
        or item["install_simulation"] == "Failed"
        or item["installed"] == "Failed"
        or item["help_version_probe"] == "Failed"
    ]
    blocked = [
        item for item in results
        if "Blocked" in item["help_version_probe"]
        or item["apt_metadata"] == "Blocked"
    ]
    passed_installs = sum(item["installed"] == "Passed" for item in results)
    passed_probes = sum(item["help_version_probe"] == "Passed" for item in results)
    print(
        f"BATCH SUMMARY: {len(results)} packages; {passed_installs} installed; "
        f"{passed_probes} help/version probes passed; {len(failed)} failed; "
        f"{len(blocked)} blocked.",
        flush=True,
    )
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch-index", type=int, required=True)
    parser.add_argument("--batch-count", type=int, default=6)
    parser.add_argument("--output-dir", type=Path, default=Path("artifacts/kali-verification"))
    args = parser.parse_args()
    try:
        return run_batch(args.batch_index, args.batch_count, args.output_dir)
    except Exception as exc:
        print(f"Verifier error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
