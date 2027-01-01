"""Discover and classify offensive-security packages from Kali's own APT metadata.

The catalogue is derived from Kali metapackages, not a hand-maintained list.
Only direct members of offensive-testing metapackages are considered. Runtime
package descriptions are read from APT; dependencies are installed by APT itself.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import re
import subprocess
from typing import Callable, Iterable

_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*$")
_DEPENDENCY_RE = re.compile(r"^\s*(?:Depends|PreDepends):\s*([a-z0-9][a-z0-9+.-]*)", re.I)

# Kali-maintained groups that principally contain offensive assessment tools.
# Defensive/forensics/reporting groups are intentionally not imported.
KALI_GROUPS = {
    "kali-tools-information-gathering": ("Reconnaissance", "standard"),
    "kali-tools-web": ("Web application testing", "standard"),
    "kali-tools-database": ("Database testing", "standard"),
    "kali-tools-wireless": ("Wireless testing", "standard"),
    "kali-tools-sniffing-spoofing": ("Network testing", "standard"),
    "kali-tools-vulnerability": ("Vulnerability assessment", "standard"),
    "kali-tools-passwords": ("Password auditing", "pro"),
    "kali-tools-reverse-engineering": ("Reverse engineering", "pro"),
    "kali-tools-fuzzing": ("Fuzzing", "pro"),
    "kali-tools-crypto-stego": ("Cryptography and steganography", "pro"),
    "kali-tools-exploitation": ("Exploitation", "pro_max"),
    "kali-tools-post-exploitation": ("Post-exploitation", "pro_max"),
    "kali-tools-social-engineering": ("Social engineering", "pro_max"),
    "kali-tools-windows-resources": ("Windows red-team resources", "pro_max"),
    "kali-tools-hardware": ("Hardware security testing", "pro"),
    "kali-tools-802-11": ("Wi-Fi testing", "standard"),
    "kali-tools-bluetooth": ("Bluetooth testing", "pro"),
    "kali-tools-rfid": ("RFID testing", "pro"),
    "kali-tools-sdr": ("Software-defined radio", "pro"),
    "kali-tools-voip": ("VoIP testing", "pro"),
    "kali-tools-top10": ("Core assessment tools", "standard"),
}

# Additional reviewed Kali packages not consistently assigned to the selected
# tool metapackages. A package is admitted only when local APT metadata exists
# and the same offensive-purpose filter used for group members accepts it.
KALI_EXTRA_PACKAGES = {
    "enum4linux-ng": ("Windows and SMB enumeration", "standard"),
    "gobuster": ("Web application testing", "standard"),
    "ffuf": ("Web application testing", "standard"),
    "certipy-ad": ("Active Directory testing", "pro_max"),
    "coercer": ("Active Directory testing", "pro_max"),
    "impacket-scripts": ("Network protocol testing", "pro_max"),
    "evil-winrm": ("Windows remote management", "pro_max"),
    "adaptixc2": ("Post-exploitation", "pro_max"),
    "bloodyad": ("Active Directory testing", "pro_max"),
    "subfinder": ("Passive reconnaissance", "standard"),
    "amass": ("Attack-surface mapping", "pro"),
    "nuclei": ("Vulnerability testing", "pro"),
    "katana": ("Web application testing", "pro"),
    "arjun": ("Web application testing", "pro"),
    "dalfox": ("Web application testing", "pro"),
    "zaproxy": ("Web application testing", "pro"),
    "reaver": ("Wireless testing", "pro"),
    "ghidra": ("Binary reverse engineering", "pro_max"),
    "afl++": ("Fuzzing", "pro_max"),
    "penelope": ("Post-exploitation shell handling", "pro_max"),
}
_TIER_RANK = {"standard": 0, "pro": 1, "pro_max": 2}
# These are package-level exceptions where the Kali category alone is too broad.
_TIER_OVERRIDES = {
    "metasploit-framework": "pro_max",
    "adaptixc2": "pro_max",
    "bloodhound": "pro_max",
    "bloodhound.py": "pro_max",
    "bloodhound-ce-python": "pro_max",
    "netexec": "pro_max",
    "impacket-scripts": "pro_max",
    "evil-winrm": "pro_max",
    "evil-winrm-py": "pro_max",
    "certipy-ad": "pro_max",
    "coercer": "pro_max",
    "bloodyad": "pro_max",
    "responder": "pro_max",
    "nuclei": "pro",
    "amass": "pro",
    "katana": "pro",
    "arjun": "pro",
    "dalfox": "pro",
    "subfinder": "standard",
    "zaproxy": "pro",
    "reaver": "pro",
    "ghidra": "pro_max",
    "afl++": "pro_max",
    "penelope": "pro_max",
    "burpsuite": "pro",
    "caido": "pro",
    "caido-cli": "pro",
    "masscan": "pro",
    "mitmproxy": "pro",
    "bettercap": "pro",
    "nmap": "standard",
    "gobuster": "standard",
    "ffuf": "standard",
    "enum4linux-ng": "standard",
    "sqlmap": "standard",
}
# Never expose metapackages, libraries, docs or development headers as tools.
_EXCLUDED_EXACT = {
    "kali-meta", "kali-linux-core", "kali-linux-headless",
    "kali-linux-default", "kali-linux-large", "kali-linux-everything",
    # Defensive auditing, code-quality and compliance products are outside
    # OPOSITE’s offensive-tool catalogue policy.
    "lynis", "chkrootkit", "rkhunter", "clamav", "trivy", "semgrep",
    "prowler", "scout", "checkov", "osv-scanner", "bandit", "gosec",
    "kube-bench", "brakeman", "njsscan", "docker-bench-security",
    "testssl.sh", "sslscan", "sslyze", "ssllabs-scan", "gitleaks",
    "trufflehog", "retire.js", "shcheck", "http-observatory",
    # General-purpose system, network and web infrastructure packages that
    # appear as dependencies of Kali tool groups, but are not attack tools.
    "apache2", "default-mysql-server", "php", "php-mysql", "sqlitebrowser",
    "mdbtools", "httrack", "cutycapt", "wireshark", "tcpdump", "ncat",
    "netcat-traditional", "arping", "fping", "netmask", "iw", "bluez",
    "hostapd", "freeradius", "sipp", "rdesktop", "ncat-w32", "tftpd32",
    "autopsy", "guymager", "regripper", "gvm", "defectdojo", "faraday",
    "faraday-cli", "zenmap", "hydra-gtk", "ccrypt", "clang",
    # GUI/automation wrappers whose underlying tool is already represented.
    "wifite", "airgeddon", "johnny", "armitage",
    # BloodHound server and ingestors are not a self-contained local tool
    # experience in OPOSITE; dependent packages may still be installed by APT.
    "bloodhound", "bloodhound.py", "bloodhound-ce-python",
    # Windows-only or platform-specific packages deferred until their
    # execution path from Kali under WSL2 has been tested.
    "mimikatz", "nishang", "powersploit", "ollydbg", "shellter",
    "ncat-w32", "tftpd32", "windows-binaries", "wce", "regripper", "hyperion",
}
_EXCLUDED_PREFIXES = ("lib", "python3-", "ruby-", "golang-", "node-", "fonts-")
_EXCLUDED_SUFFIXES = ("-dev", "-doc", "-docs", "-dbgsym", "-dbg", "-common", "-examples", "-testdata")

# This explicit allowlist is the source of catalogue approval. APT
# descriptions provide metadata only; they cannot auto-approve new packages.
# New Kali packages stay hidden until they are reviewed and deliberately added.
KALI_PACKAGE_TIERS = {
    # Standard: common reconnaissance and entry-level assessment.
    "nmap": "standard",
    "dnsrecon": "standard",
    "theharvester": "standard",
    "enum4linux-ng": "standard",
    "gobuster": "standard",
    "ffuf": "standard",
    "sqlmap": "standard",
    "nikto": "standard",
    "wpscan": "standard",
    "whatweb": "standard",
    "aircrack-ng": "standard",
    "subfinder": "standard",
    # Pro: specialist web, password, network and reverse-engineering tools.
    "burpsuite": "pro",
    "hydra": "pro",
    "john": "pro",
    "hashcat": "pro",
    "masscan": "pro",
    "mitmproxy": "pro",
    "bettercap": "pro",
    "radare2": "pro",
    "jadx": "pro",
    "apktool": "pro",
    "amass": "pro",
    "reaver": "pro",
    "nuclei": "pro",
    "katana": "pro",
    "arjun": "pro",
    "dalfox": "pro",
    "zaproxy": "pro",
    # Pro Max: advanced exploitation, AD, post-exploitation and specialist work.
    "metasploit-framework": "pro_max",
    "netexec": "pro_max",
    "certipy-ad": "pro_max",
    "impacket-scripts": "pro_max",
    "evil-winrm": "pro_max",
    "coercer": "pro_max",
    "adaptixc2": "pro_max",
    "responder": "pro_max",
    "bloodyad": "pro_max",
    "beef-xss": "pro_max",
    "ghidra": "pro_max",
    "afl++": "pro_max",
    "penelope": "pro_max",
}

_OFFENSIVE_PACKAGE_ALLOWLIST = {
    "nmap",
    "dnsrecon",
    "theharvester",
    "enum4linux-ng",
    "gobuster",
    "ffuf",
    "sqlmap",
    "nikto",
    "wpscan",
    "whatweb",
    "aircrack-ng",
    "subfinder",
    "burpsuite",
    "hydra",
    "john",
    "hashcat",
    "masscan",
    "mitmproxy",
    "bettercap",
    "radare2",
    "jadx",
    "apktool",
    "amass",
    "nuclei",
    "katana",
    "arjun",
    "dalfox",
    "zaproxy",
    "reaver",
    "metasploit-framework",
    "netexec",
    "certipy-ad",
    "impacket-scripts",
    "evil-winrm",
    "coercer",
    "adaptixc2",
    "responder",
    "bloodyad",
    "beef-xss",
    "ghidra",
    "afl++",
    "penelope",
}



# Exact non-networking probes used after a package is installed. These commands
# request version/help output only; they never accept targets or start scans.
# Packages without a safe, stable CLI probe are deliberately marked manual.
KALI_SAFE_PROBES = {
    "nmap": ((("nmap", "--version"), (0,)),),
    "dnsrecon": ((("dnsrecon", "--help"), (0, 1)),),
    "theharvester": ((("theHarvester", "-h"), (0, 1)),),
    "enum4linux-ng": ((("enum4linux-ng", "--help"), (0, 1)),),
    "gobuster": ((("gobuster", "--version"), (0,)),),
    "ffuf": ((("ffuf", "-V"), (0,)),),
    "sqlmap": ((("sqlmap", "--version"), (0,)),),
    "nikto": ((("nikto", "-Version"), (0, 1)),),
    "wpscan": ((("wpscan", "--version"), (0,)),),
    "whatweb": ((("whatweb", "--version"), (0,)),),
    "aircrack-ng": ((("aircrack-ng", "--help"), (0, 1)),),
    "subfinder": ((("subfinder", "-version"), (0,)),),
    "hydra": ((("hydra", "-h"), (0, 255)),),
    "john": ((("john", "--list=build-info"), (0,)),),
    "hashcat": ((("hashcat", "--version"), (0,)),),
    "masscan": ((("masscan", "--version"), (0, 1)),),
    "mitmproxy": ((("mitmproxy", "--version"), (0,)),),
    "bettercap": ((("bettercap", "-version"), (0,)),),
    "radare2": ((("r2", "-v"), (0,)),),
    "jadx": ((("jadx", "--version"), (0,)),),
    "apktool": ((("apktool", "--version"), (0,)),),
    "reaver": ((("reaver", "-h"), (0, 1)),),
    "nuclei": ((("nuclei", "-version"), (0,)),),
    "katana": ((("katana", "-version"), (0,)),),
    "arjun": ((("arjun", "-h"), (0, 1)),),
    "dalfox": ((("dalfox", "--version"), (0,)),),
    "netexec": ((("nxc", "-h"), (0, 1)),),
    "certipy-ad": ((("certipy-ad", "-h"), (0, 1)),),
    "impacket-scripts": (
        (("impacket-GetUserSPNs", "-h"), (0, 1)),
        (("impacket-secretsdump", "-h"), (0, 1)),
    ),
    "evil-winrm": ((("evil-winrm", "--help"), (0, 1)),),
    "coercer": ((("coercer", "-h"), (0, 1)),),
    "responder": ((("responder", "-h"), (0, 1)),),
    "bloodyad": ((("bloodyad", "-h"), (0, 1)),),
    "afl++": ((("afl-fuzz", "-h"), (0, 1)),),
}


# Nonzero informational exit codes must include the expected tool signature.
KALI_PROBE_SUCCESS_MARKERS = {
    "afl++": ("afl-fuzz", "Required parameters:"),
    "hydra": ("Hydra v", "Syntax:"),
    "masscan": ("Masscan version",),
    "reaver": ("Reaver v", "Required Arguments:"),
    "netexec": ("usage: nxc", "Version :"),
}


KALI_INSTALL_EXTRA_PACKAGES = {"adaptixc2": ("openssl",)}

KALI_MANUAL_PROBE_REASONS = {
    "amass": "Amass checks for Libpostal data updates even during its version probe; manual review avoids automatic external requests.",
    "burpsuite": "GUI application; verify startup on the actual Kali desktop.",
    "zaproxy": "GUI/service application; verify startup in an isolated lab.",
    "adaptixc2": "Client/server suite; verify startup and service configuration manually in an isolated lab.",
    "beef-xss": "Service application; verify startup in an isolated lab.",
    "ghidra": "GUI and headless analysis suite; verify with a controlled sample project.",
    "penelope": "Interactive shell manager requires a real TTY.",
}

def _has_offensive_purpose(package: str, description: str) -> bool:
    """Admit only packages explicitly reviewed for OPOSITE's offensive catalogue."""
    return bool(
        description
        and _is_tool_package(package)
        and package in _OFFENSIVE_PACKAGE_ALLOWLIST
    )


@dataclass(frozen=True)
class KaliTool:
    package: str
    name: str
    description: str
    category: str
    tier: str
    source: str = "Kali APT"
    install_supported: bool = True
    version: str = ""
    homepage: str = ""
    maintainer: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _run_wsl(
    args: list[str],
    *,
    distro: str = "kali-linux",
    run: Callable = subprocess.run,
    timeout: int = 90,
) -> subprocess.CompletedProcess:
    if not args or any(not isinstance(part, str) or not part for part in args):
        raise ValueError("A non-empty argument list is required.")
    return run(
        ["wsl.exe", "--distribution", distro, "--", *args],
        capture_output=True, text=True, timeout=timeout, check=False,
    )


def _valid_package(package: str) -> bool:
    return bool(_PACKAGE_RE.fullmatch(package))


def _direct_dependencies(output: str) -> list[str]:
    packages = []
    for line in (output or "").splitlines():
        match = _DEPENDENCY_RE.match(line)
        if match:
            name = match.group(1).lower()
            if _valid_package(name) and name not in packages:
                packages.append(name)
    return packages


def _is_tool_package(package: str) -> bool:
    if package in _EXCLUDED_EXACT or package.startswith("kali-tools-"):
        return False
    if package.startswith(_EXCLUDED_PREFIXES):
        return False
    if package.endswith(_EXCLUDED_SUFFIXES):
        return False
    return True


def classify_tier(package: str, group_tiers: Iterable[str]) -> str:
    """Use Kali's group membership plus reviewed package exceptions.

    A package in multiple groups receives the highest group tier. Exceptions
    are explicit and testable; no popularity, price or install difficulty score.
    """
    override = _TIER_OVERRIDES.get(package.lower())
    if override:
        return override
    tiers = [tier for tier in group_tiers if tier in _TIER_RANK]
    if not tiers:
        raise ValueError("A package must belong to a configured Kali offensive-tool group.")
    return max(tiers, key=lambda tier: _TIER_RANK[tier])


class KaliCatalogError(RuntimeError):
    pass


class KaliPackageCatalog:
    def __init__(self, *, distro: str = "kali-linux", run: Callable = subprocess.run):
        self.distro = distro
        self._run = run
        # Installation and download APIs accept only packages discovered from
        # the approved Kali offensive-tool groups during this session.
        self._approved_packages: set[str] = set()

    def refresh_indexes(self, *, confirmed: bool) -> subprocess.CompletedProcess:
        """Refresh Kali APT metadata only after the UI obtains user consent."""
        if not confirmed:
            raise PermissionError("Refreshing Kali package indexes requires confirmation.")
        result = _run_wsl(
            ["sudo", "-n", "apt-get", "update"], distro=self.distro,
            run=self._run, timeout=900,
        )
        if result.returncode:
            raise KaliCatalogError((result.stderr or result.stdout or "APT update failed").strip())
        return result

    def discover(self) -> list[KaliTool]:
        """Discover tools from Kali's official offensive metapackage membership."""
        self._approved_packages.clear()
        membership: dict[str, list[tuple[str, str]]] = {}
        for group, (category, group_tier) in KALI_GROUPS.items():
            result = _run_wsl(
                ["apt-cache", "depends", "--no-recommends", "--no-suggests", group],
                distro=self.distro, run=self._run, timeout=60,
            )
            if result.returncode:
                continue
            for package in _direct_dependencies(result.stdout or ""):
                if _is_tool_package(package):
                    membership.setdefault(package, []).append((category, group_tier))

        if not membership:
            raise KaliCatalogError(
                "No Kali tool groups were found. Check that Kali is installed and run APT update."
            )

        for package, (category, tier) in KALI_EXTRA_PACKAGES.items():
            if _is_tool_package(package):
                membership.setdefault(package, []).append((category, tier))

        # Query descriptions in batches rather than starting one WSL process
        # per package. A full Kali catalogue can contain hundreds of entries.
        metadata: dict[str, dict[str, str]] = {}
        packages = sorted(membership)
        for offset in range(0, len(packages), 80):
            batch = packages[offset:offset + 80]
            show = _run_wsl(
                ["apt-cache", "show", *batch], distro=self.distro,
                run=self._run, timeout=90,
            )
            if show.returncode == 0:
                metadata.update(_package_metadata_from_apt(show.stdout or ""))

        tools = []
        for package, memberships in sorted(membership.items()):
            details = metadata.get(package, {})
            description = details.get("description", "")
            # A Kali group is only a candidate source: mixed groups can still
            # contain generic utilities or tools with an unclear purpose.
            # Fail closed unless the APT description or a reviewed exception
            # demonstrates an offensive assessment capability.
            if not _has_offensive_purpose(package, description):
                continue
            category = memberships[0][0]
            tier = KALI_PACKAGE_TIERS.get(package)
            if tier is None:
                continue
            tools.append(KaliTool(
                package=package,
                name=package.replace("-", " ").title(),
                description=description,
                category=category,
                tier=tier,
                version=details.get("version", ""),
                homepage=details.get("homepage", ""),
                maintainer=details.get("maintainer", ""),
            ))
        self._approved_packages = {tool.package for tool in tools}
        return tools

    def _validated_selection(self, packages: Iterable[str]) -> list[str]:
        unique = sorted(set(packages))
        if (
            not unique
            or any(
                not _valid_package(package)
                or not _is_tool_package(package)
                or package not in self._approved_packages
                for package in unique
            )
        ):
            raise ValueError(
                "Select only packages discovered in the latest offensive Kali catalogue."
            )
        return unique

    def _installation_packages(self, packages: Iterable[str]) -> list[str]:
        """Add fixed prerequisites to packages approved by catalogue discovery."""
        selected = self._validated_selection(packages)
        extras = sorted({
            dependency
            for package in selected
            for dependency in KALI_INSTALL_EXTRA_PACKAGES.get(package, ())
        })
        if any(not _valid_package(dependency) for dependency in extras):
            raise RuntimeError("An invalid fixed Kali install prerequisite was configured.")
        return list(dict.fromkeys([*extras, *selected]))

    def installed_packages(self) -> set[str]:
        result = _run_wsl(
            ['dpkg-query', '-W', r'-f=${binary:Package}\t${db:Status-Status}\n'],
            distro=self.distro, run=self._run, timeout=90,
        )
        if result.returncode not in (0, 1):
            raise KaliCatalogError((result.stderr or 'Could not read installed Kali packages').strip())
        installed = set()
        for line in (result.stdout or '').splitlines():
            parts = line.split('\t', 1)
            if len(parts) == 2 and parts[1].strip() == 'installed':
                installed.add(parts[0].strip().split(':', 1)[0])
        return installed

    def simulate_install(self, packages: Iterable[str]) -> subprocess.CompletedProcess:
        unique = self._installation_packages(packages)
        return _run_wsl(
            ['apt-get', '--simulate', '--no-install-recommends', 'install', *unique],
            distro=self.distro, run=self._run, timeout=180,
        )

    def verify_package(self, package: str) -> dict:
        """Run read-only APT checks and safe local help/version probes for one package."""
        package = self._validated_selection([package])[0]
        result = {
            "package": package,
            "tier": KALI_PACKAGE_TIERS[package],
            "metadata_status": "not_checked",
            "candidate_version": "",
            "simulation_status": "not_checked",
            "simulation_output": "",
            "extra_install_dependencies": list(KALI_INSTALL_EXTRA_PACKAGES.get(package, ())),
            "probe_reason": KALI_MANUAL_PROBE_REASONS.get(package, ""),
            "installed_status": "not_checked",
            "installed_version": "",
            "probe_status": "not_run",
            "probes": [],
            "functional_test_status": "not_run",
        }

        policy = _run_wsl(
            ["apt-cache", "policy", package],
            distro=self.distro, run=self._run, timeout=45,
        )
        policy_output = (policy.stdout or "") + "\n" + (policy.stderr or "")
        candidate = re.search(r"^\s*Candidate:\s*(\S+)", policy_output, re.M)
        result["candidate_version"] = candidate.group(1) if candidate else ""
        result["metadata_status"] = (
            "passed" if policy.returncode == 0 and result["candidate_version"]
            and result["candidate_version"] != "(none)" else "failed"
        )

        install_packages = self._installation_packages([package])
        result["extra_install_dependencies"] = [item for item in install_packages if item != package]
        simulation = _run_wsl(
            ["apt-get", "--simulate", "--no-install-recommends", "install", *install_packages],
            distro=self.distro, run=self._run, timeout=180,
        )
        result["simulation_status"] = "passed" if simulation.returncode == 0 else "failed"
        result["simulation_output"] = (
            (simulation.stdout or "") + "\n" + (simulation.stderr or "")
        ).strip()[-4000:]

        installed = _run_wsl(
            ["dpkg-query", "-W", "-f=${db:Status-Status}\t${Version}", package],
            distro=self.distro, run=self._run, timeout=45,
        )
        installed_fields = (installed.stdout or "").strip().split("\t", 1)
        if installed.returncode == 0 and len(installed_fields) == 2 and installed_fields[0] == "installed":
            result["installed_status"] = "passed"
            result["installed_version"] = installed_fields[1].strip()
        else:
            result["installed_status"] = "not_installed"

        if result["installed_status"] == "passed":
            probes = KALI_SAFE_PROBES.get(package, ())
            if not probes:
                result["probe_status"] = "manual_review_required"
                result["probe_reason"] = KALI_MANUAL_PROBE_REASONS.get(
                    package, "No reviewed non-networking headless probe is defined."
                )
            else:
                for command, accepted_codes in probes:
                    try:
                        probe = _run_wsl(
                            list(command), distro=self.distro,
                            run=self._run, timeout=30,
                        )
                        output = ((probe.stdout or "") + "\n" + (probe.stderr or "")).strip()
                        markers = KALI_PROBE_SUCCESS_MARKERS.get(package, ())
                        passed = (
                            probe.returncode in accepted_codes
                            and bool(output)
                            and (not markers or all(marker in output for marker in markers))
                        )
                        result["probes"].append({
                            "command": list(command),
                            "status": "passed" if passed else "failed",
                            "returncode": probe.returncode,
                            "output": output[-1500:],
                        })
                    except (OSError, subprocess.SubprocessError) as exc:
                        result["probes"].append({
                            "command": list(command),
                            "status": "failed",
                            "error": str(exc)[:500],
                        })
                result["probe_status"] = (
                    "passed" if result["probes"] and all(item["status"] == "passed" for item in result["probes"])
                    else "failed"
                )
        return result

    def refresh_args(self) -> list[str]:
        """Return the interactive command used to refresh APT indexes."""
        return [
            "wsl.exe", "--distribution", self.distro, "--",
            "sudo", "apt-get", "update",
        ]

    def download_args(self, package: str, *, confirmed: bool) -> list[str]:
        if not confirmed:
            raise PermissionError("Downloading a Kali package requires confirmation.")
        package = self._validated_selection([package])[0]
        install_packages = self._installation_packages([package])
        return [
            "wsl.exe", "--distribution", self.distro, "--",
            "sudo", "apt-get", "install", "--download-only", "--yes",
            "--no-install-recommends", *install_packages,
        ]

    def download_many_args(self, packages: Iterable[str], *, confirmed: bool) -> list[str]:
        if not confirmed:
            raise PermissionError('Downloading Kali packages requires confirmation.')
        install_packages = self._installation_packages(packages)
        return [
            'wsl.exe', '--distribution', self.distro, '--',
            'sudo', 'apt-get', 'install', '--download-only', '--yes',
            '--no-install-recommends', *install_packages,
        ]

    def download_all_args(self, packages: Iterable[str], *, confirmed: bool) -> list[str]:
        """Download every currently available catalogue package, plus dependencies."""
        return self.download_many_args(packages, confirmed=confirmed)

    def install_args(self, package: str, *, confirmed: bool) -> list[str]:
        if not confirmed:
            raise PermissionError("Installing a Kali package requires confirmation.")
        package = self._validated_selection([package])[0]
        install_packages = self._installation_packages([package])
        return [
            "wsl.exe", "--distribution", self.distro, "--",
            "sudo", "apt-get", "install", "--yes", "--no-install-recommends", *install_packages,
        ]

    def install_many_args(self, packages: Iterable[str], *, confirmed: bool) -> list[str]:
        if not confirmed:
            raise PermissionError("Installing Kali packages requires confirmation.")
        install_packages = self._installation_packages(packages)
        return [
            "wsl.exe", "--distribution", self.distro, "--",
            "sudo", "apt-get", "install", "--yes", "--no-install-recommends", *install_packages,
        ]


def _package_metadata_from_apt(output: str) -> dict[str, dict[str, str]]:
    """Extract descriptions and upstream metadata from apt-cache paragraphs."""
    metadata = {}
    for stanza in re.split(r"\n\s*\n", output or ""):
        fields = {}
        for line in stanza.splitlines():
            if ": " in line and not line.startswith(" "):
                key, value = line.split(": ", 1)
                if key in {"Package", "Version", "Description", "Homepage", "Maintainer"}:
                    fields[key.lower()] = value.strip()
        package = fields.get("package", "").lower()
        if package:
            metadata[package] = {
                "description": fields.get("description", ""),
                "version": fields.get("version", ""),
                "homepage": fields.get("homepage", ""),
                "maintainer": fields.get("maintainer", ""),
            }
    return metadata


def _descriptions_from_apt(output: str) -> dict[str, str]:
    """Backward-compatible short-description view of APT metadata."""
    return {name: item["description"] for name, item in _package_metadata_from_apt(output).items() if item["description"]}

def _description_from_apt(output: str) -> str:
    """Backward-compatible single-package description parser."""
    return next(iter(_descriptions_from_apt(output).values()), "")
