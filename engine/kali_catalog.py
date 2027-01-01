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
    "aflplusplus": ("Fuzzing", "pro_max"),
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
    "aflplusplus": "pro_max",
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
    "mimikatz", "ollydbg", "shellter", "ncat-w32", "tftpd32",
    "windows-binaries", "wce", "regripper", "hyperion",
}
_EXCLUDED_PREFIXES = ("lib", "python3-", "ruby-", "golang-", "node-", "fonts-")
_EXCLUDED_SUFFIXES = ("-dev", "-doc", "-docs", "-dbgsym", "-dbg", "-common", "-examples", "-testdata")

# Package descriptions are the primary purpose signal. These explicit package
# names are reviewed exceptions for tools whose APT summary is too generic.
_OFFENSIVE_PACKAGE_ALLOWLIST = {
    "nmap", "masscan", "unicornscan", "netdiscover", "p0f", "lbd",
    "metasploit-framework", "exploitdb", "beef-xss", "armitage", "set",
    "aircrack-ng", "airgeddon", "wifite", "reaver", "bully", "mdk3", "mdk4",
    "hostapd-wpe", "freeradius-wpe",
    "hashcat", "john", "hydra", "medusa", "patator", "ncrack", "crowbar", "ophcrack",
    "dmitry", "theharvester", "recon-ng", "maltego", "spiderfoot", "fierce",
    "dnsrecon", "dnsenum", "dnsmap", "urlcrazy", "metagoofil", "goofile",
    "enum4linux", "enum4linux-ng", "smbmap", "ike-scan", "smtp-user-enum",
    "onesixtyone", "nbtscan", "snmpcheck", "firewalk", "ftester",
    "burpsuite", "caido", "caido-cli", "sqlmap", "nikto", "dirb", "dirbuster",
    "gobuster", "wfuzz", "ffuf", "wpscan", "xsser", "commix", "whatweb",
    "wafw00f", "joomscan", "feroxbuster", "zaproxy",
    "bloodhound", "bloodhound.py", "bloodhound-ce-python", "netexec",
    "impacket-scripts", "evil-winrm", "evil-winrm-py", "certipy-ad",
    "coercer", "bloodyad", "mimikatz", "nishang", "powersploit", "responder",
    "adaptixc2", "evilginx2", "eaphammer", "bettercap",
    "proxmark3", "rfdump", "redfang", "bluesnarfer", "spooftooph", "crackle",
    "iaxflood", "inviteflood", "rtpflood", "sipvicious", "voiphopper",
    "t50", "thc-ssl-dos", "slowhttptest", "spike", "sfuzz", "afl++", "bed",
    "cisco-global-exploiter", "cisco-torch", "msfpc", "donut", "shellter",
    "ettercap", "dsniff", "mitmproxy", "sslsplit", "sslsniff", "fragrouter",
    "subfinder", "amass", "nuclei", "katana", "arjun", "dalfox",
    "ghidra", "aflplusplus", "penelope",
}

_OFFENSIVE_PURPOSE_PATTERNS = tuple(re.compile(pattern, re.I) for pattern in (
    r"\b(?:penetration[- ]testing|pentesting|penetration test(?:ing)?)\b",
    r"\b(?:exploit(?:ation|ing)?|exploit development)\b",
    r"\b(?:vulnerability (?:assessment|analysis|scanner|scanning|testing)|security (?:assessment|testing|scanner|scanning))\b",
    r"\b(?:web application|webapp|web security).{0,35}\b(?:attack|testing|assessment|fuzz(?:er|ing)|scanner|enumeration|injection)\b",
    r"\b(?:sql|command|ldap|xml|xpath|nosql|template|code) injection\b",
    r"\b(?:password|hash|credential).{0,25}\b(?:crack(?:er|ing)?|brute[- ]?force|audit(?:ing)?|recovery|dump(?:ing)?)\b",
    r"\b(?:login|logon|network authentication).{0,25}\b(?:cracker|brute[- ]?force|cracking)\b",
    r"\b(?:brute[- ]?force|fuzz(?:er|ing)|enumeration|reconnaissance)\b",
    r"\b(?:open[- ]source intelligence|osint|information gathering|active reconnaissance)\b",
    r"\b(?:network|port|service|host|dns|smb|snmp|voip|bluetooth|wireless) (?:discovery|scanning|scanner|enumeration|fingerprinting)\b",
    r"\b(?:spoof(?:ing|er)?|sniff(?:ing|er)?|poison(?:ing|er)?|packet crafting|traffic interception)\b",
    r"\b(?:wireless|wi-?fi|bluetooth|rfid|voip) (?:security|attacks?|auditing|testing|assessment)\b",
    r"\b(?:social engineering|phishing|post[- ]exploitation|privilege escalation)\b",
    r"\b(?:payload (?:creation|creator|generator|builder)|shellcode|remote (?:code|command) execution)\b",
    r"\b(?:directory traversal|cross[- ]site scripting|server[- ]side request forgery|ssrf)\b",
    r"\b(?:firewall|network) (?:evasion|fingerprinting|assessment)\b",
))


def _has_offensive_purpose(package: str, description: str) -> bool:
    """Require clear offensive purpose or a specifically reviewed package."""
    if not description or not _is_tool_package(package):
        return False
    if package in _OFFENSIVE_PACKAGE_ALLOWLIST:
        return True
    return any(pattern.search(description) for pattern in _OFFENSIVE_PURPOSE_PATTERNS)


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
            tier = classify_tier(package, (item[1] for item in memberships))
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
        unique = self._validated_selection(packages)
        return _run_wsl(
            ['apt-get', '--simulate', '--no-install-recommends', 'install', *unique],
            distro=self.distro, run=self._run, timeout=180,
        )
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
        return [
            "wsl.exe", "--distribution", self.distro, "--",
            "sudo", "apt-get", "install", "--download-only", "--yes",
            "--no-install-recommends", package,
        ]

    def download_many_args(self, packages: Iterable[str], *, confirmed: bool) -> list[str]:
        if not confirmed:
            raise PermissionError('Downloading Kali packages requires confirmation.')
        unique = self._validated_selection(packages)
        return [
            'wsl.exe', '--distribution', self.distro, '--',
            'sudo', 'apt-get', 'install', '--download-only', '--yes',
            '--no-install-recommends', *unique,
        ]
    def download_all_args(self, packages: Iterable[str], *, confirmed: bool) -> list[str]:
        """Download every currently available catalogue package, plus dependencies."""
        return self.download_many_args(packages, confirmed=confirmed)

    def install_args(self, package: str, *, confirmed: bool) -> list[str]:
        if not confirmed:
            raise PermissionError("Installing a Kali package requires confirmation.")
        package = self._validated_selection([package])[0]
        return [
            "wsl.exe", "--distribution", self.distro, "--",
            "sudo", "apt-get", "install", "--yes", "--no-install-recommends", package,
        ]

    def install_many_args(self, packages: Iterable[str], *, confirmed: bool) -> list[str]:
        if not confirmed:
            raise PermissionError("Installing Kali packages requires confirmation.")
        unique = self._validated_selection(packages)
        return [
            "wsl.exe", "--distribution", self.distro, "--",
            "sudo", "apt-get", "install", "--yes", "--no-install-recommends", *unique,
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
