"""
Auto-installer: when a tool isn't present, figure out how to get it
on THIS machine (OS-aware) and offer to install it right then —
instead of making the person go find and run a command themselves.

This never installs silently. It always asks first — the person
still approves what runs on their machine, same principle as
Guardian's confirm-before-run gate.
"""

import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile

# One dedicated folder for every tool OPOSITE installs or that someone
# downloads manually for it - instead of tools scattering across
# Downloads, Desktop, or wherever a browser happened to save them,
# where they're easy to lose or accidentally delete. Created the moment
# this module is imported, and added to PATH for this process so both
# auto-installed tools (go install's GOBIN below) and anything the
# person places here by hand are found the same way.
def _safe_extract_zip(archive: zipfile.ZipFile, destination: str) -> None:
    """Extract archives without traversal, links, or overwriting existing files."""
    root = os.path.realpath(destination)
    os.makedirs(root, exist_ok=True)
    planned = []
    for member in archive.infolist():
        normalized = member.filename.replace("\\", "/")
        relative = normalized[2:] if normalized.startswith("./") else normalized
        parts = relative.rstrip("/").split("/")
        if (
            not relative or relative.startswith("/")
            or (len(parts[0]) >= 2 and parts[0][1] == ":")
            or any(part in ("", ".", "..") for part in parts)
            or stat.S_ISLNK(member.external_attr >> 16)
        ):
            raise ValueError(f"Unsafe archive member: {member.filename}")
        target = os.path.realpath(os.path.join(root, *parts))
        if os.path.commonpath((root, target)) != root:
            raise ValueError(f"Archive member escapes destination: {member.filename}")
        if not member.is_dir() and os.path.lexists(target):
            raise FileExistsError(f"Refusing to overwrite an existing tool file: {target}")
        planned.append((member, target))
    for member, target in planned:
        if member.is_dir():
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with archive.open(member) as source, open(target, "xb") as output:
            shutil.copyfileobj(source, output)


TOOLS_DIR = os.path.join(os.path.expanduser("~"), ".oposite", "tools")
os.makedirs(TOOLS_DIR, exist_ok=True)
if TOOLS_DIR not in os.environ.get("PATH", "").split(os.pathsep):
    os.environ["PATH"] = TOOLS_DIR + os.pathsep + os.environ.get("PATH", "")


# tool name -> { platform_key: install_command }
# platform_key is one of: "apt" (Debian/Kali/Ubuntu), "brew" (macOS),
# "winget" (Windows 10/11, built in, no extra install needed),
# "go" (any platform with Go installed — used for ProjectDiscovery tools)
_MANUAL_DOWNLOAD_URLS = {
    "nmap": "https://nmap.org/download.html",
    "changeme": "https://github.com/ztgrace/changeme",
    "dnstwist": "https://github.com/elceef/dnstwist",
    "photon": "https://github.com/s0md3v/Photon",
    "bandit": "https://github.com/PyCQA/bandit",
    "cloudsplaining": "https://github.com/salesforce/cloudsplaining",
    "njsscan": "https://github.com/ajinabraham/njsscan",
    "snallygaster": "https://github.com/hannob/snallygaster",
    "altdns": "https://github.com/infosec-au/altdns",
    "zap-full-scan.py": "https://www.zaproxy.org/docs/docker/about/",
    "dirhunt": "https://github.com/Nekmo/dirhunt",
    "ssh-audit": "https://github.com/jtesta/ssh-audit/releases",
    "gitleaks": "https://github.com/gitleaks/gitleaks/releases",
    "subfinder": "https://github.com/projectdiscovery/subfinder/releases",
    "nuclei": "https://github.com/projectdiscovery/nuclei/releases",
    "ffuf": "https://github.com/ffuf/ffuf/releases",
    "katana": "https://github.com/projectdiscovery/katana/releases",
    "testssl.sh": "https://testssl.sh",
    "trufflehog": "https://github.com/trufflesecurity/trufflehog/releases",
    "arjun": "https://github.com/s0md3v/Arjun",
    "whatweb": "https://github.com/urbanadventurer/WhatWeb",
    "theHarvester": "https://github.com/laramies/theHarvester",
    "wpscan": "https://github.com/wpscanteam/wpscan",
    "sqlmap": "https://github.com/sqlmapproject/sqlmap",
    "amass": "https://github.com/owasp-amass/amass",
    "dalfox": "https://github.com/hahwul/dalfox",
    "wafw00f": "https://github.com/EnableSecurity/wafw00f",
    "dnsrecon": "https://github.com/darkoperator/dnsrecon",
    "commix": "https://github.com/commixproject/commix",
    "nikto": "https://github.com/sullo/nikto",
    "naabu": "https://github.com/projectdiscovery/naabu/releases",
    "httpx": "https://github.com/projectdiscovery/httpx/releases",
    "waybackurls": "https://github.com/tomnomnom/waybackurls/releases",
    "subzy": "https://github.com/PentestPad/subzy/releases",
    "corsy": "https://github.com/s0md3v/Corsy",
    "gowitness": "https://github.com/sensepost/gowitness/releases",
    "jwt_tool": "https://github.com/ticarpi/jwt_tool",
    "tplmap": "https://github.com/epinna/tplmap",
    "kr": "https://github.com/assetnote/kiterunner/releases",
    "git-dumper": "https://github.com/arthaud/git-dumper",
    "cmseek": "https://github.com/Tuhinshubhra/CMSeeK",
    "oralyzer": "https://github.com/r0075h3ll/Oralyzer",
    "s3scanner": "https://github.com/sa7mon/S3Scanner/releases",
    "metagoofil": "https://github.com/laramies/metagoofil",
    "joomscan": "https://github.com/OWASP/joomscan",
    "shcheck": "https://github.com/santoru/shcheck",
    "droopescan": "https://github.com/SamJoan/droopescan",
    "retire": "https://github.com/RetireJS/retire.js",
    "sslscan": "https://github.com/rbsec/sslscan/releases",
    "nosqlmap": "https://github.com/codingo/NoSQLMap",
    "parsero": "https://github.com/behindthefirewalls/Parsero",
    "xxexploiter": "https://github.com/luisfontes19/xxexploiter",
    "holehe": "https://github.com/megadose/holehe",
    "zap-baseline.py": "https://www.zaproxy.org/download/",
    "cloudfail": "https://github.com/m0rtem/CloudFail",
    "gobuster": "https://github.com/OJ/gobuster/releases",
    "enum4linux-ng": "https://github.com/cddmp/enum4linux-ng",
    "sslyze": "https://github.com/nabla-c0d3/sslyze/releases",
    "hydra": "https://github.com/vanhauser-thc/thc-hydra",
    "graphql-cop": "https://github.com/dolevf/graphql-cop",
    "interactsh-client": "https://github.com/projectdiscovery/interactsh/releases",
    "ssrfmap": "https://github.com/swisskyrepo/SSRFmap",
    "trivy": "https://github.com/aquasecurity/trivy/releases",
    "semgrep": "https://github.com/semgrep/semgrep/releases",
    "kube-hunter": "https://github.com/aquasecurity/kube-hunter",
    "prowler": "https://github.com/prowler-cloud/prowler",
    "crackmapexec": "https://github.com/Pennyw0rth/NetExec",
    "hashcat": "https://hashcat.net/hashcat/",
    "scout": "https://github.com/nccgroup/ScoutSuite",
    "checkov": "https://github.com/bridgecrewio/checkov",
    "schemathesis": "https://github.com/schemathesis/schemathesis",
    "mobsfscan": "https://github.com/MobSF/mobsfscan",
    "ldapdomaindump": "https://github.com/dirkjanm/ldapdomaindump",
    "secretsdump.py": "https://github.com/fortra/impacket",
    "bloodhound-python": "https://github.com/dirkjanm/BloodHound.py",
    "linkfinder": "https://github.com/GerbenJavado/LinkFinder",
    "secretfinder": "https://github.com/m4ll0k/SecretFinder",
    "sherlock": "https://github.com/sherlock-project/sherlock",
    "cloudbrute": "https://github.com/0xsha/CloudBrute",
    "osv-scanner": "https://github.com/google/osv-scanner",
    "gosec": "https://github.com/securego/gosec",
    "kube-bench": "https://github.com/aquasecurity/kube-bench",
    "brakeman": "https://github.com/presidentbeef/brakeman",
    "docker-bench-security.sh": "https://github.com/docker/docker-bench-security",
    "kxss": "https://github.com/Emoe/kxss",
    "gitgraber": "https://github.com/hisxo/gitGraber",
    "wapiti": "https://github.com/wapiti-scanner/wapiti",
    "paramspider": "https://github.com/devanshbatham/ParamSpider",
    "whois": "https://www.gnu.org/software/inetutils/",
    "firebase-scanner": "https://github.com/arxenix/firebase-scanner",
    "ssllabs-scan": "https://github.com/ssllabs/ssllabs-scan",
    "smtp-user-enum": "https://github.com/pentestmonkey/smtp-user-enum",
    "dig": "https://www.isc.org/bind/",
    "observatory": "https://github.com/mdn/mdn-http-observatory",
    "ike-scan": "https://github.com/royhills/ike-scan",
    "rdp-sec-check": "https://github.com/CiscoCXSecurity/rdp-sec-check",
    "rustscan": "https://github.com/bee-san/RustScan/releases",
    "gau": "https://github.com/lc/gau",
    "gospider": "https://github.com/jaeles-project/gospider",
    "dnsx": "https://github.com/projectdiscovery/dnsx",
    "whatwaf": "https://github.com/Ekultek/WhatWaf",
    "ppmap": "https://github.com/kleiton0x00/ppmap",
    "GetUserSPNs.py": "https://github.com/fortra/impacket",
}

_INSTALL_COMMANDS = {
    "nmap": {
        "apt": ["sudo", "apt", "install", "-y", "nmap"],
        "brew": ["brew", "install", "nmap"],
        "winget": ["winget", "install", "-e", "--id", "Insecure.Nmap",
                   "--scope", "user", "--silent",
                   "--accept-package-agreements", "--accept-source-agreements"],
    },
    "gitleaks": {
        "apt": ["sudo", "apt", "install", "-y", "gitleaks"],
        "brew": ["brew", "install", "gitleaks"],
        "winget": ["winget", "install", "-e", "--id", "Gitleaks.Gitleaks",
                   "--scope", "user", "--silent",
                   "--accept-package-agreements", "--accept-source-agreements"],
    },
    "subfinder": {
        "go": ["go", "install", "-v",
               "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"],
    },
    "nuclei": {
        "go": ["go", "install", "-v",
               "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"],
    },
    "ffuf": {
        "go": ["go", "install", "-v", "github.com/ffuf/ffuf/v2@latest"],
    },
    "katana": {
        "go": ["go", "install", "-v",
               "github.com/projectdiscovery/katana/cmd/katana@latest"],
    },
    "testssl.sh": {
        "apt": ["sudo", "apt", "install", "-y", "testssl.sh"],
        "brew": ["brew", "install", "testssl"],
    },
    "arjun": {
        "apt": ["pip", "install", "--break-system-packages", "arjun"],
        "brew": ["pip3", "install", "arjun"],
        "winget": ["pip", "install", "arjun"],
    },
    # photon isn't on PyPI (unlike most tools here), so there's no plain
    # "pip install photon" - it installs straight from its GitHub repo.
    # Found this one had NO install path registered at all during a
    # sweep of every tool - it would have silently told people "you'll
    # need to install it manually" with no link at all.
    "photon": {
        "apt": ["pip", "install", "--break-system-packages",
                "git+https://github.com/s0md3v/Photon.git"],
        "brew": ["pip3", "install", "git+https://github.com/s0md3v/Photon.git"],
        "winget": ["pip", "install", "git+https://github.com/s0md3v/Photon.git"],
    },
    "whatweb": {
        "apt": ["sudo", "apt", "install", "-y", "whatweb"],
        "brew": ["brew", "install", "whatweb"],
    },
    "wpscan": {
        "apt": ["sudo", "gem", "install", "wpscan"],
        "brew": ["brew", "install", "wpscan"],
    },
    "sqlmap": {
        "apt": ["pip", "install", "--break-system-packages", "sqlmap"],
        "brew": ["pip3", "install", "sqlmap"],
        "winget": ["pip", "install", "sqlmap"],
    },
    "amass": {
        "go": ["go", "install", "-v",
               "github.com/owasp-amass/amass/v4/...@master"],
    },
    "dalfox": {
        "go": ["go", "install", "-v", "github.com/hahwul/dalfox/v2@latest"],
    },
    # Kiterunner does not expose the cmd/kr Go module path. Leave it
    # as a manual release install on desktop; the cloud runner installs
    # the pinned upstream Linux release in its Docker image.
    "wafw00f": {
        "apt": ["pip", "install", "--break-system-packages", "wafw00f"],
        "brew": ["pip3", "install", "wafw00f"],
        "winget": ["pip", "install", "wafw00f"],
    },
    "dnsrecon": {
        "apt": ["pip", "install", "--break-system-packages", "dnsrecon"],
        "brew": ["pip3", "install", "dnsrecon"],
        "winget": ["pip", "install", "dnsrecon"],
    },
    "commix": {
        "apt": ["pip", "install", "--break-system-packages", "commix"],
        "brew": ["pip3", "install", "commix"],
        "winget": ["pip", "install", "commix"],
    },
    "nikto": {
        "apt": ["sudo", "apt", "install", "-y", "nikto"],
        "brew": ["brew", "install", "nikto"],
    },
    "naabu": {
        "go": ["go", "install", "-v",
               "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"],
    },
    "httpx": {
        "go": ["go", "install", "-v",
               "github.com/projectdiscovery/httpx/cmd/httpx@latest"],
    },
    "waybackurls": {
        "go": ["go", "install", "-v", "github.com/tomnomnom/waybackurls@latest"],
    },
    "subzy": {
        "go": ["go", "install", "-v", "github.com/PentestPad/subzy@latest"],
    },
    "corsy": {
        "apt": ["pip", "install", "--break-system-packages", "corsy-scanner"],
        "brew": ["pip3", "install", "corsy-scanner"],
        "winget": ["pip", "install", "corsy-scanner"],
    },
    "gowitness": {
        "go": ["go", "install", "-v", "github.com/sensepost/gowitness@latest"],
    },
    "jwt_tool": {
        "apt": ["pip", "install", "--break-system-packages", "jwt_tool"],
        "brew": ["pip3", "install", "jwt_tool"],
        "winget": ["pip", "install", "jwt_tool"],
    },
    "tplmap": {
        "apt": ["pip", "install", "--break-system-packages", "tplmap"],
        "brew": ["pip3", "install", "tplmap"],
        "winget": ["pip", "install", "tplmap"],
    },
    "git-dumper": {
        "apt": ["pip", "install", "--break-system-packages", "git-dumper"],
        "brew": ["pip3", "install", "git-dumper"],
        "winget": ["pip", "install", "git-dumper"],
    },
    "oralyzer": {
        "apt": ["pip", "install", "--break-system-packages", "oralyzer"],
        "brew": ["pip3", "install", "oralyzer"],
        "winget": ["pip", "install", "oralyzer"],
    },
    "s3scanner": {
        "apt": ["pip", "install", "--break-system-packages", "s3scanner"],
        "brew": ["brew", "install", "s3scanner"],
        "winget": ["pip", "install", "s3scanner"],
    },
    "metagoofil": {
        "apt": ["pip", "install", "--break-system-packages", "metagoofil"],
        "brew": ["pip3", "install", "metagoofil"],
        "winget": ["pip", "install", "metagoofil"],
    },
    "shcheck": {
        "apt": ["pip", "install", "--break-system-packages", "shcheck"],
        "brew": ["pip3", "install", "shcheck"],
        "winget": ["pip", "install", "shcheck"],
    },
    "droopescan": {
        "apt": ["pip", "install", "--break-system-packages", "droopescan"],
        "brew": ["pip3", "install", "droopescan"],
        "winget": ["pip", "install", "droopescan"],
    },
    "retire": {
        "apt": ["npm", "install", "-g", "retire"],
        "brew": ["npm", "install", "-g", "retire"],
        "winget": ["npm", "install", "-g", "retire"],
    },
    "sslscan": {
        "apt": ["sudo", "apt", "install", "-y", "sslscan"],
        "brew": ["brew", "install", "sslscan"],
    },
    "parsero": {
        "apt": ["pip", "install", "--break-system-packages", "parsero"],
        "brew": ["pip3", "install", "parsero"],
        "winget": ["pip", "install", "parsero"],
    },
    "dnstwist": {
        "apt": ["pip", "install", "--break-system-packages", "dnstwist"],
        "brew": ["pip3", "install", "dnstwist"],
        "winget": ["pip", "install", "dnstwist"],
    },
    "gobuster": {
        "apt": ["sudo", "apt", "install", "-y", "gobuster"],
        "brew": ["brew", "install", "gobuster"],
    },
    "sslyze": {
        "apt": ["pip", "install", "--break-system-packages", "sslyze"],
        "brew": ["pip3", "install", "sslyze"],
        "winget": ["pip", "install", "sslyze"],
    },
    "holehe": {
        "apt": ["pip", "install", "--break-system-packages", "holehe"],
        "brew": ["pip3", "install", "holehe"],
        "winget": ["pip", "install", "holehe"],
    },
    "hydra": {
        "apt": ["sudo", "apt", "install", "-y", "hydra"],
        "brew": ["brew", "install", "hydra"],
    },
    "graphql-cop": {
        "apt": ["pip", "install", "--break-system-packages", "graphql-cop"],
        "brew": ["pip3", "install", "graphql-cop"],
        "winget": ["pip", "install", "graphql-cop"],
    },
    "interactsh-client": {
        "go": ["go", "install", "-v",
               "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"],
    },
    "ssrfmap": {
        "apt": ["pip", "install", "--break-system-packages", "ssrfmap"],
        "brew": ["pip3", "install", "ssrfmap"],
        "winget": ["pip", "install", "ssrfmap"],
    },
    "semgrep": {
        "apt": ["pip", "install", "--break-system-packages", "semgrep"],
        "brew": ["brew", "install", "semgrep"],
        "winget": ["pip", "install", "semgrep"],
    },
    "kube-hunter": {
        "apt": ["pip", "install", "--break-system-packages", "kube-hunter"],
        "brew": ["pip3", "install", "kube-hunter"],
        "winget": ["pip", "install", "kube-hunter"],
    },
    "prowler": {
        "apt": ["pip", "install", "--break-system-packages", "prowler"],
        "brew": ["pip3", "install", "prowler"],
        "winget": ["pip", "install", "prowler"],
    },
    "crackmapexec": {
        "apt": ["pipx", "install", "git+https://github.com/Pennyw0rth/NetExec.git"],
        "brew": ["pipx", "install", "git+https://github.com/Pennyw0rth/NetExec.git"],
        "winget": ["pipx", "install", "git+https://github.com/Pennyw0rth/NetExec.git"],
    },
    "hashcat": {
        "apt": ["apt", "install", "-y", "hashcat"],
        "brew": ["brew", "install", "hashcat"],
    },
    "scout": {
        "apt": ["pip", "install", "--break-system-packages", "scoutsuite"],
        "brew": ["pip3", "install", "scoutsuite"],
        "winget": ["pip", "install", "scoutsuite"],
    },
    "checkov": {
        "apt": ["pip", "install", "--break-system-packages", "checkov"],
        "brew": ["pip3", "install", "checkov"],
        "winget": ["pip", "install", "checkov"],
    },
    "schemathesis": {
        "apt": ["pip", "install", "--break-system-packages", "schemathesis"],
        "brew": ["pip3", "install", "schemathesis"],
        "winget": ["pip", "install", "schemathesis"],
    },
    "mobsfscan": {
        "apt": ["pip", "install", "--break-system-packages", "mobsfscan"],
        "brew": ["pip3", "install", "mobsfscan"],
        "winget": ["pip", "install", "mobsfscan"],
    },
    "ldapdomaindump": {
        "apt": ["pip", "install", "--break-system-packages", "ldapdomaindump"],
        "brew": ["pip3", "install", "ldapdomaindump"],
        "winget": ["pip", "install", "ldapdomaindump"],
    },
    "secretsdump.py": {
        "apt": ["pip", "install", "--break-system-packages", "impacket"],
        "brew": ["pip3", "install", "impacket"],
        "winget": ["pip", "install", "impacket"],
    },
    "bloodhound-python": {
        "apt": ["pip", "install", "--break-system-packages", "bloodhound"],
        "brew": ["pip3", "install", "bloodhound"],
        "winget": ["pip", "install", "bloodhound"],
    },
    "sherlock": {
        "apt": ["pip", "install", "--break-system-packages", "sherlock-project"],
        "brew": ["pip3", "install", "sherlock-project"],
        "winget": ["pip", "install", "sherlock-project"],
    },
    "bandit": {
        "apt": ["pip", "install", "--break-system-packages", "bandit"],
        "brew": ["pip3", "install", "bandit"],
        "winget": ["pip", "install", "bandit"],
    },
    "cloudsplaining": {
        "apt": ["pip", "install", "--break-system-packages", "cloudsplaining"],
        "brew": ["pip3", "install", "cloudsplaining"],
        "winget": ["pip", "install", "cloudsplaining"],
    },
    "gosec": {
        "go": ["go", "install", "github.com/securego/gosec/v2/cmd/gosec@latest"],
    },
    "osv-scanner": {
        "go": ["go", "install", "github.com/google/osv-scanner/cmd/osv-scanner@latest"],
    },
    "njsscan": {
        "apt": ["pip", "install", "--break-system-packages", "njsscan"],
        "brew": ["pip3", "install", "njsscan"],
    },
    "brakeman": {
        "apt": ["gem", "install", "brakeman"],
        "brew": ["gem", "install", "brakeman"],
        "winget": ["gem", "install", "brakeman"],
    },
    "kxss": {
        "go": ["go", "install", "github.com/Emoe/kxss@latest"],
    },
    "wapiti": {
        "apt": ["pip", "install", "--break-system-packages", "wapiti3"],
        "brew": ["pip3", "install", "wapiti3"],
        "winget": ["pip", "install", "wapiti3"],
    },
    "paramspider": {
        "apt": ["pip", "install", "--break-system-packages", "paramspider"],
        "brew": ["pip3", "install", "paramspider"],
        "winget": ["pip", "install", "paramspider"],
    },
    "whois": {
        "apt": ["apt", "install", "-y", "whois"],
        "brew": ["brew", "install", "whois"],
    },
    "snallygaster": {
        "apt": ["pip", "install", "--break-system-packages", "snallygaster"],
        "brew": ["pip3", "install", "snallygaster"],
        "winget": ["pip", "install", "snallygaster"],
    },
    "dig": {
        "apt": ["apt", "install", "-y", "dnsutils"],
        "brew": ["brew", "install", "bind"],
    },
    "observatory": {
        "apt": ["npm", "install", "-g", "@mdn/mdn-http-observatory"],
        "brew": ["npm", "install", "-g", "@mdn/mdn-http-observatory"],
        "winget": ["npm", "install", "-g", "@mdn/mdn-http-observatory"],
    },
    "altdns": {
        "apt": ["pip", "install", "--break-system-packages", "py-altdns"],
        "brew": ["pip3", "install", "py-altdns"],
        "winget": ["pip", "install", "py-altdns"],
    },
    "dirhunt": {
        "apt": ["pip", "install", "--break-system-packages", "dirhunt"],
        "brew": ["pip3", "install", "dirhunt"],
        "winget": ["pip", "install", "dirhunt"],
    },
    "ike-scan": {
        "apt": ["apt", "install", "-y", "ike-scan"],
        "brew": ["brew", "install", "ike-scan"],
    },
    "ssh-audit": {
        "apt": ["pip", "install", "--break-system-packages", "ssh-audit"],
        "brew": ["pip3", "install", "ssh-audit"],
        "winget": ["pip", "install", "ssh-audit"],
    },
    "gau": {
        "go": ["go", "install", "-v", "github.com/lc/gau/v2/cmd/gau@latest"],
    },
    "gospider": {
        "go": ["go", "install", "-v", "github.com/jaeles-project/gospider@latest"],
    },
    "dnsx": {
        "go": ["go", "install", "-v",
               "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"],
    },
    # WhatWaf isn't on PyPI, so it installs straight from its GitHub repo
    # (same pattern as photon above).
    "whatwaf": {
        "apt": ["pip", "install", "--break-system-packages",
                "git+https://github.com/Ekultek/WhatWaf.git"],
        "brew": ["pip3", "install", "git+https://github.com/Ekultek/WhatWaf.git"],
        "winget": ["pip", "install", "git+https://github.com/Ekultek/WhatWaf.git"],
    },
    # (ppmap is actually written in Go, not Python - it publishes real
    # compiled GitHub releases, so it needs no entry here at all; it's
    # picked up by the normal release-download path below instead.)
    # GetUserSPNs ships inside the impacket package, same as secretsdump.py.
    "GetUserSPNs.py": {
        "apt": ["pip", "install", "--break-system-packages", "impacket"],
        "brew": ["pip3", "install", "impacket"],
        "winget": ["pip", "install", "impacket"],
    },
}


def _detect_platform() -> str:
    system = platform.system().lower()
    if system == "darwin":
        return "brew" if shutil.which("brew") else "unknown"
    if system == "linux":
        return "apt" if shutil.which("apt") else "unknown"
    if system == "windows":
        return "winget" if shutil.which("winget") else "unknown"
    return "unknown"


_GITHUB_REPO_RE = re.compile(r"^https://github\.com/([^/]+)/([^/]+?)/?(?:/releases.*)?$")


def _parse_github_repo(url: str) -> tuple[str, str] | None:
    """
    Pulls (owner, repo) out of a GitHub URL like
    'https://github.com/owner/repo' or '.../repo/releases' - and
    returns None for anything that isn't a plain GitHub repo link
    (testssl.sh's own site, hashcat.net, zaproxy.org, etc.), since
    those have no release assets we can fetch this way.
    """
    if not url or "github.com" not in url:
        return None
    match = _GITHUB_REPO_RE.match(url.split("#")[0].rstrip("/"))
    if not match:
        return None
    return match.group(1), match.group(2)


def _pick_release_asset(assets: list) -> dict | None:
    """
    Of a GitHub release's assets, pick the one built for this machine.
    OPOSITE ships as a Windows app, so this favors Windows-flavored
    names; falls back to any .exe/.zip if nothing is explicitly
    labeled, rather than giving up.
    """
    system = platform.system().lower()
    tags = {"windows": ["windows", "win64", "win_amd64", "win-amd64", ".exe"]}.get(system, [system])

    def score(asset):
        name = asset.get("name", "").lower()
        if any(tag in name for tag in tags):
            return 0
        if name.endswith((".exe", ".zip")):
            return 1
        return 2

    candidates = [a for a in assets if a.get("name", "").lower().endswith(
        (".zip", ".exe", ".tar.gz")
    )]
    if system == "windows":
        # Never hand a Windows user a Linux/macOS archive just because it
        # happens to be the only ZIP in a release. The installer cannot
        # turn a foreign-platform binary into a working Windows tool.
        foreign_platforms = ("linux", "darwin", "macos", "osx", "freebsd", "openbsd", "solaris")
        candidates = [
            asset for asset in candidates
            if not asset.get("name", "").lower().endswith(".tar.gz")
            and not any(tag in asset.get("name", "").lower() for tag in foreign_platforms)
        ]
    if not candidates:
        return None
    candidates.sort(key=score)
    return candidates[0] if score(candidates[0]) < 2 else None


def _tool_is_available(tool: str) -> bool:
    """Check the executable name plus documented aliases for maintained replacements."""
    aliases = {
        "crackmapexec": ("crackmapexec", "cme", "netexec", "nxc"),
    }
    return any(shutil.which(name) is not None for name in aliases.get(tool, (tool,)))


def _download_github_release(tool: str, repo: tuple, url: str, confirm_callback) -> bool:
    """
    Fetches the right release asset for this machine straight from
    GitHub into TOOLS_DIR, so the only thing left for the person to do
    is double-click it - instead of opening a browser, finding the
    right file among several, and downloading it themselves.

    Returns True only if what we got was a ready-to-use tool binary
    (so offer_install's caller can treat it as installed); an
    installer still needs that one double-click, so this prints clear
    next steps and returns False in that case.
    """
    owner, name = repo
    api_url = f"https://api.github.com/repos/{owner}/{name}/releases/latest"
    try:
        req = urllib.request.Request(api_url, headers={"User-Agent": "OPOSITE-app"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            release = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 403 and "rate limit" in (e.read().decode("utf-8", "ignore").lower()):
            # GitHub caps unauthenticated requests at 60/hour - a long
            # session installing a lot of different tools (each one
            # that comes from a GitHub release, like this one does, is
            # its own request) can hit that for real. This is NOT a
            # connectivity problem and NOT this specific tool being
            # broken - it clears on its own within the hour.
            print(f"\n'{tool}' isn't installed, and GitHub is temporarily "
                  f"limiting how many of these checks this connection can "
                  f"make per hour - that's not a connection problem and not "
                  f"specific to this tool, it clears on its own shortly.")
            print(f"You can still download it manually right now from: {url}")
            print(f"Put the file in {TOOLS_DIR} and OPOSITE will find it automatically.")
        else:
            print(f"\n'{tool}' isn't installed, and I couldn't check its GitHub "
                  f"release automatically just now.")
            print(f"You can download it manually from: {url}")
            print(f"Put the file in {TOOLS_DIR} and OPOSITE will find it automatically.")
        return False
    except Exception:
        # Can't reach the GitHub API right now (offline, or this repo
        # has no releases) - fall back to the plain link rather than
        # leaving the person with nothing.
        print(f"\n'{tool}' isn't installed, and I couldn't check its GitHub "
              f"release automatically just now.")
        print(f"You can download it manually from: {url}")
        print(f"Put the file in {TOOLS_DIR} and OPOSITE will find it automatically.")
        return False

    asset = _pick_release_asset(release.get("assets", []))
    if asset is None:
        print(f"\n'{tool}' isn't installed, and its latest GitHub release "
              f"doesn't have a file I recognize for this system.")
        print(f"You can look yourself from: {url}")
        print(f"Put whatever you download in {TOOLS_DIR} and OPOSITE will find it.")
        return False

    print(f"\n'{tool}' isn't installed. I can fetch it now from its GitHub "
          f"release ({asset['name']}) straight into {TOOLS_DIR}.")
    if not confirm_callback(f"Download {tool} now? [y/N]: "):
        print(f"Skipping. You can download it yourself from: {url}")
        return False

    dest = os.path.join(TOOLS_DIR, asset["name"])
    print(f"Downloading {asset['name']} ...")
    try:
        dl_req = urllib.request.Request(asset["browser_download_url"],
                                         headers={"User-Agent": "OPOSITE-app"})
        with urllib.request.urlopen(dl_req, timeout=60) as resp, open(dest, "wb") as fh:
            shutil.copyfileobj(resp, fh)
    except Exception as e:
        print(f"Download failed: {e}")
        print(f"You can download it manually from: {url}")
        return False

    # A zip is almost always just the binary wrapped up - unpack it
    # into the same folder so the tool is immediately usable, instead
    # of leaving a .zip the person has to extract themselves.
    if dest.endswith(".zip"):
        try:
            with zipfile.ZipFile(dest) as zf:
                _safe_extract_zip(zf, TOOLS_DIR)
            os.remove(dest)
        except Exception:
            print(f"Downloaded to {dest} - couldn't auto-extract it, so "
                  f"double-click it in that folder to unzip it.")
            return False

    if _tool_is_available(tool):
        print(f"{tool} downloaded and ready to use.")
        return True

    print(f"Downloaded to {TOOLS_DIR} - open that folder and double-click "
          f"{asset['name']} to finish installing it, then try again.")
    return False


def _install_env() -> dict:
    """
    Env for install subprocesses: same as this process, but with GOBIN
    pointed at our own tools folder so 'go install' drops the finished
    binary there instead of the default (hidden, easy-to-forget-about)
    Go bin folder.
    """
    env = dict(os.environ)
    env["GOBIN"] = TOOLS_DIR
    return env


def get_install_plan(tool: str) -> tuple[str, list[str]] | None:
    """
    Returns (method_label, command) for the best available install
    method on this machine, or None if we don't know how to install
    this tool here.
    """
    options = _INSTALL_COMMANDS.get(tool)
    if not options:
        return None

    if tool == "crackmapexec":
        # NetExec's Windows source build needs these tools before pipx can
        # build its native dependencies. Refuse a doomed install attempt;
        # offer the official prerequisites instead.
        prerequisites = ("pipx", "git", "rustc")
        if any(shutil.which(name) is None for name in prerequisites):
            return None
        if platform.system().lower() == "windows" and not any(
            shutil.which(name) is not None for name in ("cl", "clang", "gcc")
        ):
            return None

    native = _detect_platform()
    if native in options:
        command = options[native]
        # A few Windows routes use pip/npm/cargo behind the historical
        # "winget" key. Verify the actual package manager before offering it.
        if command and command[0] == "pipx" and shutil.which("pipx") is None:
            return None
        if native == "winget" and command and command[0] != "winget":
            executable = command[0]
            if executable in ("pip", "pip3") and not _real_pip_path(executable):
                return None
            if executable not in ("pip", "pip3", "winget") and shutil.which(executable) is None:
                return None
        return (native, command)

    # Some Windows entries are keyed as "winget" for historical reasons,
    # even though the actual command is pip/npm/gem. Those package managers
    # must remain usable when winget is absent, provided their runtime exists.
    if platform.system().lower() == "windows" and "winget" in options:
        command = options["winget"]
        if command:
            executable = command[0]
            if executable in ("pip", "pip3") and _real_pip_path(executable):
                return ("windows", command)
            if executable not in ("pip", "pip3", "winget") and shutil.which(executable):
                return ("windows", command)

    # Go-based tools work cross-platform if Go itself is installed.
    if "go" in options and shutil.which("go"):
        return ("go", options["go"])

    # PHP analyzers use upstream Composer packages. Do not bootstrap PHP/Composer automatically.
    if "composer" in options and shutil.which("composer") and shutil.which("php"):
        if tool == "phan":
            try:
                modules = subprocess.run(
                    [shutil.which("php"), "-m"],
                    capture_output=True, text=True, timeout=20,
                )
            except Exception:
                return None
            if modules.returncode != 0 or "ast" not in {
                line.strip().lower() for line in modules.stdout.splitlines()
            }:
                return None
        return ("composer", options["composer"])

    return None


# Tools that are a single script living in a plain GitHub repo - no
# PyPI package, no compiled "Releases" asset, nothing to "pip install"
# or download a binary for. Trying the GitHub-release download path on
# these (what used to happen) always failed with a vague "couldn't
# check its GitHub release automatically" message, because there was
# never a release to find - the real fix is to git-clone the repo
# itself and run its script directly with Python, the same way a
# person would by hand.
_GIT_SCRIPT_TOOLS = {
    "cloudfail": ("https://github.com/m0rtem/CloudFail.git", "cloudfail.py"),
    "cmseek": ("https://github.com/Tuhinshubhra/CMSeeK.git", "cmseek.py"),
    "gitgraber": ("https://github.com/hisxo/gitGraber.git", "gitGraber.py"),
    "linkfinder": ("https://github.com/GerbenJavado/LinkFinder.git", "linkfinder.py"),
    "secretfinder": ("https://github.com/m4ll0k/SecretFinder.git", "SecretFinder.py"),
    "nosqlmap": ("https://github.com/codingo/NoSQLMap.git", "nosqlmap.py"),
    "firebase-scanner": (
        "https://github.com/arxenix/firebase-scanner.git",
        "scanner.py",
    ),
    # Found during a full re-audit of every registered tool, same bug
    # class as the 7 above: a plain script repo with no PyPI package
    # and no GitHub release, so it was silently falling into the
    # release-download path and always failing there.
    "enum4linux-ng": ("https://github.com/cddmp/enum4linux-ng.git", "enum4linux-ng.py"),
    "xxexploiter": ("https://github.com/luisfontes19/xxexploiter.git", "xxexploiter.py"),
}

# Same audit also turned up tools whose repo is a Perl or shell script
# with no release and no Python/pip path at all - installing them
# automatically isn't realistic (Perl/bash aren't bundled with
# Windows), so the honest fix is a clear, specific message up front
# instead of quietly trying the GitHub-release check and failing with
# a vague one.
# The official ZAP scan wrappers are shipped in the upstream Docker images,
# not the native Windows installer. Pull the official image once, then run
# the requested wrapper locally through Docker; no cloud worker is involved.
_DOCKER_IMAGE_TOOLS = {
    "zap-baseline.py": ("ghcr.io/zaproxy/zaproxy:stable", "zap-baseline.py"),
    "zap-full-scan.py": ("ghcr.io/zaproxy/zaproxy:stable", "zap-full-scan.py"),
}

_ARCHIVED_UPSTREAM_TOOLS = {
    "terrascan": (
        "The official Tenable repository was archived on 2025-11-20. "
        "No future upstream security fixes or rule updates should be expected."
    ),
    "hydra": (
        "The official THC-Hydra repository was archived on 2026-12-01. "
        "The final upstream release is v9.9; no future upstream security fixes or releases are expected."
    ),
}


_MANUAL_INSTALL_NOTES = {
    "theHarvester": (
        "Use the official source checkout; the similarly named PyPI package is not the real tool. "
        "Requires Python 3.14 or newer and uv. In PowerShell: "
        "git clone https://github.com/laramies/theHarvester.git; "
        "cd theHarvester; uv sync; uv run theHarvester -h.",
        "https://github.com/laramies/theHarvester",
    ),
    "phpstan": (
        "Requires PHP 7.4 or newer and Composer. Install with: "
        "composer global require phpstan/phpstan. Ensure Composer's global bin directory is on PATH.",
        "https://phpstan.org/",
    ),
    "phpcs": (
        "Requires PHP and Composer. Install the official PHP_CodeSniffer package with: "
        "composer global require squizlabs/php_codesniffer. Ensure Composer's global bin directory is on PATH.",
        "https://github.com/PHPCSStandards/PHP_CodeSniffer",
    ),
    "phan": (
        "Requires PHP 8.1 or newer, the php-ast extension, and Composer. Install with: "
        "composer global require phan/phan. Ensure Composer's global bin directory is on PATH.",
        "https://github.com/phan/phan",
    ),
    "crackmapexec": (
        "NetExec's official Windows setup requires Python, pipx, Git, Rust, and Microsoft C++ Build Tools. "
        "Install those prerequisites, run 'python -m pipx ensurepath', then install with "
        "'python -m pipx install git+https://github.com/Pennyw0rth/NetExec'. "
        "Some upstream releases may also include a standalone Windows binary.",
        "https://www.netexec.wiki/getting-started/installation/installation-on-windows",
    ),
}


_UNSUPPORTED_RUNTIME_TOOLS = {
    "joomscan": ("Perl", "https://github.com/OWASP/joomscan"),
    "joomscan.pl": ("Perl", "https://github.com/OWASP/joomscan"),
    "rdp-sec-check": ("Perl", "https://github.com/portcullislabs/rdp-sec-check"),
    "rdp-sec-check.pl": ("Perl", "https://github.com/portcullislabs/rdp-sec-check"),
    "smtp-user-enum": ("Perl", "https://github.com/pentestmonkey/smtp-user-enum"),
    "docker-bench-security.sh": ("Bash + Docker", "https://github.com/docker/docker-bench-security"),
    "changeme": ("unsupported on native Windows and macOS (upstream is Linux-focused; Docker is the recommended desktop workaround)", "https://github.com/ztgrace/changeme"),
    "njsscan": ("unsupported on native Windows (upstream supports Linux and macOS only)", "https://github.com/ajinabraham/njsscan"),
}


def _install_docker_image_tool(tool: str, confirm_callback) -> bool:
    """Install an official Docker-packaged tool and register its local runner."""
    image, entrypoint = _DOCKER_IMAGE_TOOLS[tool]
    if shutil.which("docker") is None:
        print(
            f"\n'{tool}' is distributed by its upstream project as a Docker image. "
            "Install and start Docker Desktop first: https://docs.docker.com/desktop/setup/install/windows-install/"
        )
        return False

    print(f"\n'{tool}' is supplied by the official ZAP image ({image}).")
    if not confirm_callback(f"Download the image now? [y/N]: "):
        print("Skipping image download.")
        return False

    try:
        pulled = subprocess.run(
            ["docker", "pull", image], capture_output=True, text=True,
            timeout=600, env=_install_env(),
        )
    except subprocess.TimeoutExpired:
        print(f"Downloading {image} took longer than ten minutes and was stopped.")
        return False
    except Exception as exc:
        print(f"Docker image download failed: {exc}")
        return False

    if pulled.returncode != 0:
        detail = pulled.stderr.strip() or pulled.stdout.strip() or f"exit code {pulled.returncode}"
        print(f"Docker image download failed: {detail}")
        return False

    try:
        inspected = subprocess.run(
            ["docker", "image", "inspect", image], capture_output=True,
            text=True, timeout=30, env=_install_env(),
        )
    except Exception as exc:
        print(f"Could not verify the downloaded Docker image: {exc}")
        return False
    if inspected.returncode != 0:
        print(f"Docker reported a successful pull but could not verify image {image}.")
        return False

    from engine.adapters.base import _resolved_commands
    _resolved_commands()[tool] = ["docker", "run", "--rm", image, entrypoint]
    print(f"{tool} is ready locally through Docker.")
    return True


def _git_clone_dir(tool: str) -> str:
    """Where a git-cloned script tool's repo lands, inside our own
    tools folder - never loose in Downloads where it's easy to lose."""
    return os.path.join(TOOLS_DIR, "src", tool)


def _needs_git_bootstrap(tool: str) -> bool:
    """Same shape as the Go/Python bootstrap checks below: true when
    this tool can only be installed by cloning its repo, git itself
    isn't on this machine yet, but we could install Git first via
    winget (Windows only, same as the other two bootstraps)."""
    return (
        tool in _GIT_SCRIPT_TOOLS
        and shutil.which("git") is None
        and platform.system().lower() == "windows"
        and shutil.which("winget") is not None
    )


_INSTALL_GIT = [
    "winget", "install", "-e", "--id", "Git.Git",
    "--scope", "user", "--silent",
    "--accept-package-agreements", "--accept-source-agreements",
]


def _clone_script_tool(tool: str, confirm_callback) -> bool:
    """Clones a _GIT_SCRIPT_TOOLS repo into our tools folder and
    registers 'python <script>' as how to run it from then on - the
    exact same transparent fallback mechanism already used for pip
    packages with no usable console-script file."""
    from engine.adapters.base import _resolved_commands

    repo_url, entry_script = _GIT_SCRIPT_TOOLS[tool]
    dest = _git_clone_dir(tool)

    if os.path.isdir(dest) and os.path.isfile(os.path.join(dest, entry_script)):
        _resolved_commands()[tool] = [sys.executable, os.path.join(dest, entry_script)]
        return True
    if os.path.lexists(dest):
        print(
            f"'{tool}' has an existing but incomplete installation at {dest}. "
            "OPOSITE will not delete or overwrite it. Review or back up that folder "
            "before removing it and trying the installation again."
        )
        return False

    print(f"\n'{tool}' isn't installed. It lives as a plain script repo "
          f"on GitHub, not a packaged download - I'd clone it with git "
          f"and run it straight with Python, same as doing it by hand.")
    approved = confirm_callback(f"Download {tool} now? [y/N]: ")
    if not approved:
        print(f"Skipping install. You can clone it yourself later with:\n  "
              f"git clone {repo_url} \"{dest}\"")
        return False

    print(f"Installing {tool} ...")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    shutil.rmtree(dest, ignore_errors=True)
    try:
        result = subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, dest],
            capture_output=True, text=True, timeout=120,
        )
    except subprocess.TimeoutExpired:
        print(f"\nThe clone is taking longer than expected. Check your internet "
              f"connection, then try it yourself from a terminal with:\n  "
              f"git clone {repo_url} \"{dest}\"")
        return False
    except Exception as e:
        print(f"Install failed: {e}")
        return False

    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or (
            f"(no error output - exit code {result.returncode})"
        )
        print(f"Install failed:\n{detail}")
        return False

    script_path = os.path.join(dest, entry_script)
    if not os.path.isfile(script_path):
        print(f"'{tool}' was cloned, but its expected script "
              f"({entry_script}) wasn't where I expected inside the repo. "
              f"You can check {dest} yourself.")
        return False

    # Most of these repos list their Python dependencies in a
    # requirements.txt - install those quietly so the script doesn't
    # immediately fail on its first real run with an import error.
    # These files are often years old with exact version pins (some
    # even Windows-only packages with no environment marker on them) -
    # installing by exact pin regularly fails outright on a current
    # Python, which silently skipped the WHOLE file including the
    # packages that mattered. Stripping the pins and installing by
    # bare package name is far more likely to actually succeed.
    req_file = os.path.join(dest, "requirements.txt")
    if os.path.isfile(req_file):
        try:
            with open(req_file, "r", errors="replace") as f:
                raw_lines = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
            bare_names = [re.split(r"[=<>~!; ]", ln, 1)[0].strip() for ln in raw_lines]
            bare_names = [n for n in bare_names if n]
            if bare_names:
                req_result = subprocess.run(
                    [sys.executable, "-m", "pip", "install", "--break-system-packages",
                     *bare_names],
                    capture_output=True, text=True, timeout=120,
                )
                if req_result.returncode != 0:
                    # Not fatal - the script may still run fine without
                    # every optional extra. Just be honest that this
                    # step didn't fully succeed, instead of claiming
                    # "ready" and leaving an import error as a surprise.
                    print(f"({tool}'s extra Python packages didn't all install "
                          f"cleanly - it may still work, but if it errors on an "
                          f"import, that's why.)")
        except Exception:
            pass  # best-effort - the tool may still work without every extra

    _resolved_commands()[tool] = [sys.executable, script_path]
    print(f"{tool} is ready.")
    return True


def _needs_go_bootstrap(tool: str) -> bool:
    """
    True when this tool can only be installed via 'go install', Go isn't
    on this machine yet, but we could still install Go itself first
    (currently: Windows via winget). Lets offer_install chain "install
    Go, then install the tool" instead of just giving up with a manual
    download link - this is the gap that left subfinder (and every
    other Go-based tool) stuck on a fresh Windows machine with no Go.
    """
    options = _INSTALL_COMMANDS.get(tool, {})
    return (
        "go" in options
        and not shutil.which("go")
        and platform.system().lower() == "windows"
        and shutil.which("winget") is not None
    )


_INSTALL_GO = [
    "winget", "install", "-e", "--id", "GoLang.Go",
    "--scope", "user", "--silent",
    "--accept-package-agreements", "--accept-source-agreements",
]

_INSTALL_PYTHON = [
    "winget", "install", "-e", "--id", "Python.Python.3.12",
    "--scope", "user", "--silent",
    "--accept-package-agreements", "--accept-source-agreements",
]


def _needs_pip_bootstrap(command: list) -> bool:
    """
    True when a tool's install command is actually 'pip install ...'
    (a huge share of the Windows entries in _INSTALL_COMMANDS are
    exactly this, mislabeled under the 'winget' key), pip isn't
    actually available on this machine, but we could install Python
    itself first via winget. Without this, every one of those tools
    fails silently on any fresh Windows machine with no Python - the
    same class of gap the Go bootstrap above already closes for
    Go-based tools.
    """
    return (
        bool(command) and command[0] in ("pip", "pip3")
        and platform.system().lower() == "windows"
        and _real_pip_path(command[0]) is None
        and shutil.which("winget") is not None
    )


def _path_matches(name: str) -> list:
    """Every match for `name` on PATH, in PATH order - unlike
    shutil.which (which only ever returns the first one), this returns
    ALL of them. On Windows, the Microsoft Store ships a 'pip.exe' /
    'python.exe' App Execution Alias under
    ...\\WindowsApps\\, and that folder often sits earlier on PATH
    than a real Python install (from python.org or winget). That
    alias either does nothing at all or silently opens the Store, so
    'pip install x' through it can report exit code 0 while installing
    nothing - the install "succeeds" and the tool is never found
    afterward, no matter how many times you retry or restart.
    """
    found = []
    path_dirs = os.environ.get("PATH", "").split(os.pathsep)
    if platform.system().lower() == "windows":
        exts = [e for e in os.environ.get("PATHEXT", ".EXE").split(os.pathsep) if e]
        if not exts:
            exts = [".EXE"]
    else:
        exts = [""]
    for d in path_dirs:
        if not d:
            continue
        for ext in exts:
            candidate = os.path.join(d, name + ext)
            if os.path.isfile(candidate):
                found.append(candidate)
    return found


def _python_exe_near(pip_path: str):
    """Given pip's own full path (.../Scripts/pip.exe), find the real
    Python interpreter that owns it - normally one folder up."""
    if not pip_path:
        return None
    scripts_dir = os.path.dirname(pip_path)
    parent = os.path.dirname(scripts_dir)
    # Windows (pip and python are siblings, one level up from Scripts\)
    # and venv/mac/linux layouts (python sits right next to pip) both
    # happen in the wild, so check both.
    for base_dir in (parent, scripts_dir):
        for name in ("python.exe", "python3.exe", "python", "python3"):
            candidate = os.path.join(base_dir, name)
            if os.path.isfile(candidate):
                return candidate
    return shutil.which("python") or shutil.which("python3")


# Some tools install fine as a Python package but never get a usable
# console-script file on PATH - no file at all shows up next to pip,
# even though "pip install x" reports success (or "already satisfied").
# This has been confirmed happening for real (sqlmap, with pip showing
# "Requirement already satisfied: sqlmap ... site-packages", yet no
# sqlmap file anywhere near pip). Likely causes: antivirus quietly
# removing the generated .exe stub (security tools are common false
# positives), or the wheel not generating one for this Python version.
# Rather than keep failing, if the package is importable we run it as
# "<python> -m <tool>" instead - same result, no console-script file
# needed at all. This dict remembers that choice so every later call
# to this tool (from any adapter) uses the working form.
RESOLVED_COMMANDS: dict = {}


_ENTRY_POINT_LOOKUP = """
import importlib.metadata as m
name = {tool!r}
try:
    matches = list(m.entry_points(group="console_scripts", name=name))
except TypeError:
    matches = [e for e in m.entry_points().get("console_scripts", []) if e.name == name]
print(matches[0].value if matches else "")
"""

_ENTRY_POINT_VERIFY = """
import importlib
mod = importlib.import_module({module!r})
assert hasattr(mod, {func!r})
"""


def _try_module_fallback(tool: str, pip_path: str) -> bool:
    """If `tool` can't be found as a console script file but the
    package IS importable (pip just installed/confirmed it), work out
    a real way to run it in-process and remember that for next time.
    Tries two approaches, in order:
      1. The package's own declared entry point (what pip would have
         used to BUILD the missing console-script file - e.g. sqlmap
         declares "sqlmap:main", not a runnable __main__.py, so plain
         "python -m sqlmap" fails even though the package is fine).
      2. Plain "python -m <tool>", for packages that do ship __main__.py.
    Returns True if either worked."""
    python_exe = _python_exe_near(pip_path) if pip_path else (
        shutil.which("python") or shutil.which("python3")
    )
    if not python_exe:
        return False

    try:
        lookup = subprocess.run(
            [python_exe, "-c", _ENTRY_POINT_LOOKUP.format(tool=tool)],
            capture_output=True, text=True, timeout=20,
        )
    except Exception:
        lookup = None

    entry_value = lookup.stdout.strip() if lookup and lookup.returncode == 0 else ""
    if entry_value and ":" in entry_value:
        module, _, func = entry_value.partition(":")
        func = func or "main"
        try:
            verify = subprocess.run(
                [python_exe, "-c", _ENTRY_POINT_VERIFY.format(module=module, func=func)],
                capture_output=True, text=True, timeout=20,
            )
        except Exception:
            verify = None
        if verify and verify.returncode == 0:
            code = f"import sys; from {module} import {func} as _f; sys.exit(_f())"
            RESOLVED_COMMANDS[tool] = [python_exe, "-c", code]
            return True

    # For a package that ships __main__.py (unlike sqlmap, which only
    # has an entry point), just confirm that submodule exists - no
    # need to actually run it to find out.
    try:
        has_main = subprocess.run(
            [python_exe, "-c",
             f"import importlib.util as u; "
             f"spec = u.find_spec({tool!r} + '.__main__'); "
             f"assert spec is not None"],
            capture_output=True, text=True, timeout=20,
        )
    except Exception:
        has_main = None
    if has_main and has_main.returncode == 0:
        RESOLVED_COMMANDS[tool] = [python_exe, "-m", tool]
        return True

    return False


def _real_pip_path(pip_name: str):
    """Pick a real pip executable, skipping the Windows Store execution
    -alias stub (anything with 'WindowsApps' in its path) that can
    shadow a genuine Python install on PATH. Returns None if nothing
    at all is found."""
    candidates = _path_matches(pip_name)
    for c in candidates:
        if "windowsapps" not in c.lower():
            return c
    # A Microsoft Store App Execution Alias is not a usable pip install.
    # Treat it as missing so the existing Python bootstrap path can run.
    return None


def offer_install(tool: str, confirm_callback) -> bool:
    """
    If the tool is missing, explain what's needed and ask the person
    to approve installing it. Returns True if it's ready to use
    afterward (already installed, or just installed successfully).
    """
    if _tool_is_available(tool):
        return True

    if tool in _ARCHIVED_UPSTREAM_TOOLS:
        print(f"\\nWARNING: {tool} is archived upstream. {_ARCHIVED_UPSTREAM_TOOLS[tool]}")

    # Local workspace binaries are installable only by the user's desktop.
    # Hosted services must never install dependencies that need local files,
    # Docker sockets, or machine-local credentials.
    from engine.adapters import base as adapter_base
    if tool in adapter_base.LOCAL_ONLY_BINARIES and not adapter_base._LOCAL_ONLY_MODE:
        # Hosted services must never install or execute binaries that need
        # the user's local files, Docker daemon, or machine credentials.
        return False
    if adapter_base._service_url_for_binary(tool):
        return True

    already_confirmed = False

    if tool in _DOCKER_IMAGE_TOOLS:
        return _install_docker_image_tool(tool, confirm_callback)

    if tool in _UNSUPPORTED_RUNTIME_TOOLS:
        runtime, repo_url = _UNSUPPORTED_RUNTIME_TOOLS[tool]
        if runtime.startswith("unsupported on native"):
            detail = runtime[len("unsupported on native"):].strip(" ()")
            if platform.system().lower() in {"windows", "darwin"}:
                print(
                    f"\\n'{tool}' is not supported by OPOSITE's native {platform.system()} installer. "
                    f"{detail}. No install was attempted. Official project: {repo_url}"
                )
            else:
                print(
                    f"\\n'{tool}' has no automatic native Linux install route in OPOSITE. "
                    f"{detail}. Use the upstream Docker workflow if required. Official project: {repo_url}"
                )
        else:
            print(
                f"\\n'{tool}' isn't installed, and it isn't something I can set up "
                f"automatically here - it needs {runtime}, which doesn't come with "
                f"Windows. This isn't a download problem; the tool genuinely "
                f"requires that installed first.\\n"
                f"Install {runtime} yourself, then get the tool from: {repo_url}"
            )
        return False

    if tool in _GIT_SCRIPT_TOOLS:
        if _needs_git_bootstrap(tool):
            print(f"\n'{tool}' needs Git to install, and Git isn't on this machine yet.")
            approved = confirm_callback("Install Git first, then install {0}? [y/N]: ".format(tool))
            if not approved:
                print(f"Skipping install. You'll need Git installed first - get it from "
                      f"https://git-scm.com/downloads - then try this again.")
                return False

            print("Installing Git ...")
            print("(If Windows shows a permission prompt, approve it to continue.)")
            try:
                git_result = subprocess.run(
                    _INSTALL_GIT, capture_output=True, text=True, timeout=120,
                    env=_install_env(),
                )
            except subprocess.TimeoutExpired:
                print("\nThe Git install is taking longer than expected. Open PowerShell as "
                      "Administrator and run:\n  " + " ".join(_INSTALL_GIT))
                return False
            except Exception as e:
                print(f"Git install failed: {e}")
                return False

            if git_result.returncode != 0 or shutil.which("git") is None:
                print(
                    "Git installed, but isn't on PATH yet in this session. Close and reopen "
                    "OPOSITE, then run this command again - it'll pick up from here."
                )
                return False

            print(f"Git installed. Now installing {tool} ...")

        return _clone_script_tool(tool, confirm_callback)

    plan = get_install_plan(tool)
    if plan is None:
        if _needs_go_bootstrap(tool):
            print(f"\n'{tool}' needs Go to install, and Go isn't on this machine yet.")
            approved = confirm_callback("Install Go first, then install {0}? [y/N]: ".format(tool))
            if not approved:
                print(f"Skipping install. You'll need Go installed first - get it from "
                      f"https://go.dev/dl/ - then try this again.")
                return False

            print("Installing Go ...")
            print("(If Windows shows a permission prompt, approve it to continue.)")
            try:
                go_result = subprocess.run(
                    _INSTALL_GO, capture_output=True, text=True, timeout=120,
                    env=_install_env(),
                )
            except subprocess.TimeoutExpired:
                print("\nThe Go install is taking longer than expected. Open PowerShell as "
                      "Administrator and run:\n  " + " ".join(_INSTALL_GO))
                return False
            except Exception as e:
                print(f"Go install failed: {e}")
                return False

            if go_result.returncode != 0 or shutil.which("go") is None:
                print(
                    "Go installed, but isn't on PATH yet in this session. Close and reopen "
                    "OPOSITE, then run this command again - it'll pick up from here."
                )
                return False

            print("Go installed. Now installing {0} ...".format(tool))
            plan = get_install_plan(tool)
            if plan is None:
                print(f"Still couldn't find an install path for '{tool}' even with Go present.")
                return False
            # They already said yes to "install Go, then install {tool}" above -
            # don't ask again for the same thing.
            already_confirmed = True
        else:
            if tool in _MANUAL_INSTALL_NOTES:
                note, official_url = _MANUAL_INSTALL_NOTES[tool]
                print(f"\\n'{tool}' needs its documented runtime prerequisites before OPOSITE can install it automatically.")
                print(note)
                print(f"Official upstream: {official_url}")
                return False

            url = _MANUAL_DOWNLOAD_URLS.get(tool)
            repo = _parse_github_repo(url) if url else None
            if repo:
                # There's no install command for this one, but the file
                # itself lives on a GitHub release - fetch it straight
                # into our own tools folder instead of sending the
                # person to a webpage to find and download it
                # themselves. They still approve it first, same as
                # every other install.
                if _download_github_release(tool, repo, url, confirm_callback):
                    return _tool_is_available(tool)
                return False
            print(f"\n'{tool}' isn't installed, and I don't know how to install it "
                  f"automatically on this system.")
            if url:
                print(f"You can download it manually from: {url}")
                print(f"Put the file in {TOOLS_DIR} and OPOSITE will find it "
                      f"automatically from then on, instead of it sitting loose "
                      f"in Downloads where it's easy to lose or delete by accident.")
            else:
                print("You'll need to install it manually.")
            return False

    method, command = plan

    # If this is a pip-based install on Windows, swap "pip"/"pip3" for the
    # real executable's full path up front - skipping any Microsoft Store
    # App Execution Alias stub that happens to sit earlier on PATH. That
    # stub can make "pip install x" report success while installing
    # nothing, which is why the tool kept not being found afterward no
    # matter how many times the app was restarted.
    if (command and command[0] in ("pip", "pip3")
            and platform.system().lower() == "windows"):
        real_pip = _real_pip_path(command[0])
        if real_pip and real_pip != command[0]:
            command = [real_pip] + command[1:]

    command_str = " ".join(command)
    # What's actually about to run (pip, go, apt, brew, or real winget) -
    # not the _INSTALL_COMMANDS dict key, which for a lot of Windows
    # entries is "winget" even though the command itself is really
    # "pip install ..." - printing that label as-is told people
    # something false about what was about to happen.
    runner = command[0] if command else method
    is_pip = bool(command) and os.path.basename(command[0]).lower().split(".")[0] in ("pip", "pip3")

    if _needs_pip_bootstrap(command) and not already_confirmed:
        print(f"\n'{tool}' installs via pip, and Python/pip isn't on this "
              f"machine yet.")
        approved = confirm_callback(f"Install Python first, then install {tool}? [y/N]: ")
        if not approved:
            print(f"Skipping install. You'll need Python installed first - get it from "
                  f"https://python.org/downloads - then try this again.")
            return False

        print("Installing Python ...")
        print("(If Windows shows a permission prompt, approve it to continue.)")
        try:
            py_result = subprocess.run(
                _INSTALL_PYTHON, capture_output=True, text=True, timeout=120,
                env=_install_env(),
            )
        except subprocess.TimeoutExpired:
            print("\nThe Python install is taking longer than expected. Open PowerShell as "
                  "Administrator and run:\n  " + " ".join(_INSTALL_PYTHON))
            return False
        except Exception as e:
            print(f"Python install failed: {e}")
            return False

        if py_result.returncode != 0 or _real_pip_path(command[0]) is None:
            print(
                "Python installed, but pip isn't on PATH yet in this session. Close and "
                "reopen OPOSITE, then run this command again - it'll pick up from here."
            )
            return False

        print(f"Python installed. Now installing {tool} ...")
        already_confirmed = True

    if already_confirmed:
        approved = True
    else:
        print(f"\n'{tool}' isn't installed yet.")
        print(f"I can install it now using {runner}: {command_str}")
        approved = confirm_callback(
            f"Download {tool} now? [y/N]: "
        )

    if not approved:
        print(f"Skipping install. You can install {tool} manually later with:\n  {command_str}")
        return False

    print(f"Installing {tool} ...")
    if runner == "winget":
        print("(If Windows shows a permission prompt, approve it to continue.)")

    # pip installs can be legitimately slow on a slower connection - give
    # them real breathing room instead of cutting off at the same 120s
    # used for a local winget/go install.
    install_timeout = 240 if is_pip else 120

    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=install_timeout,
            env=_install_env(),
        )
    except subprocess.TimeoutExpired:
        print(f"\nThis is taking longer than expected ({install_timeout}s).")
        if runner == "winget":
            # This one really can be stuck waiting on a permission prompt -
            # winget genuinely needs that no matter what, and it can't be
            # answered automatically from here.
            print(
                "Some installers (nmap's in particular) need administrator "
                "approval no matter what, and that can't be answered "
                "automatically from here."
            )
            print("Easiest fix: open PowerShell as Administrator and run:")
        elif is_pip:
            # pip doesn't pop up permission prompts - this is almost always
            # just a slow download, not anything needing admin approval.
            print(
                "This is most likely just a slow download, not a permission "
                "prompt waiting for you - pip doesn't ask for admin rights. "
                "Check your internet connection, then try running this "
                "yourself from a terminal to see it happen live:"
            )
        else:
            print("You can also try running this yourself from a terminal:")
        print(f"  {command_str}")
        fallback_label = "the tool's official site"
        print(
            f"Or download and run the installer yourself from: "
            f"{_MANUAL_DOWNLOAD_URLS.get(tool, fallback_label)}"
        )
        return False
    except Exception as e:
        print(f"Install failed: {e}")
        return False

    if result.returncode != 0:
        # stderr is sometimes empty even on a real failure (some installers
        # only write to stdout, or write nothing at all) - never print a
        # bare "Install failed:" with nothing after it, that looks like
        # the app itself is broken rather than telling you what happened.
        detail = result.stderr.strip() or result.stdout.strip() or (
            f"(no error output - exit code {result.returncode})"
        )
        print(f"Install failed:\n{detail}")
        print(f"You can also try it yourself from a terminal with:\n  {command_str}")
        return False

    if runner == "composer":
        try:
            composer_bin = subprocess.run(
                ["composer", "config", "--global", "bin-dir", "--absolute"],
                capture_output=True, text=True, timeout=20,
            )
            candidate = composer_bin.stdout.strip().splitlines()[-1] if composer_bin.stdout.strip() else ""
            if composer_bin.returncode == 0 and candidate and os.path.isdir(candidate):
                if candidate not in os.environ.get("PATH", "").split(os.pathsep):
                    os.environ["PATH"] = candidate + os.pathsep + os.environ.get("PATH", "")
        except Exception:
            pass

    scripts_dir = None
    if shutil.which(tool) is None and is_pip:
        # pip puts every console-script it installs (sqlmap.exe, jwt_tool.exe,
        # etc.) in the SAME folder as pip itself - but Windows doesn't
        # always add that folder to PATH, even right after a fresh
        # install. Rather than make someone restart the app and hope,
        # just look next to pip's own location and add it to PATH
        # ourselves if the tool's actually sitting there.
        pip_path = command[0] if os.path.isabs(command[0]) else shutil.which(command[0])
        if pip_path:
            scripts_dir = os.path.dirname(pip_path)
            if scripts_dir not in os.environ.get("PATH", "").split(os.pathsep):
                os.environ["PATH"] = scripts_dir + os.pathsep + os.environ.get("PATH", "")

    if shutil.which(tool) is None and is_pip and _try_module_fallback(tool, pip_path):
        # No console-script file anywhere, but the package IS importable
        # (pip itself just confirmed it's installed) - run it as a
        # module instead. This sidesteps PATH entirely, and also
        # antivirus quietly deleting a generated .exe stub, which is
        # common for security tools like sqlmap.
        print(f"{tool} installed successfully (running it as a Python module - "
              f"no separate command file was needed).")
        return True

    if not _tool_is_available(tool):
        # Real diagnostics instead of another guess: show exactly what
        # pip reported and exactly where we looked, so if this still
        # doesn't find the tool, the next report says precisely why.
        print(f"Install command finished, but '{tool}' still isn't on PATH yet.")
        if is_pip:
            print(f"  - ran: {command_str}")
            if scripts_dir:
                print(f"  - looked next to pip in: {scripts_dir}")
                try:
                    listing = os.listdir(scripts_dir)
                except OSError as e:
                    listing = [f"(couldn't list this folder: {e})"]
                aliases = ("crackmapexec", "cme", "netexec", "nxc") if tool == "crackmapexec" else (tool,)
                matches = [f for f in listing if any(alias.lower() in f.lower() for alias in aliases)]
                if matches:
                    print(f"  - found these related files there, but none matched "
                          f"'{tool}' exactly: {', '.join(matches)}")
                else:
                    print(f"  - no file in that folder has '{tool}' in its name at all")
            else:
                print(f"  - couldn't even find pip's own location to look nearby")
            tail = result.stdout.strip().splitlines()[-5:] if result.stdout.strip() else []
            if tail:
                print(f"  - pip's own last lines of output:")
                for line in tail:
                    print(f"      {line}")
        print(f"Close and reopen OPOSITE, then try again - it'll pick up from here.")
        return False

    print(f"{tool} installed successfully.")
    return True


# Cyber Advanced catalogue: official upstream pages only.
_MANUAL_DOWNLOAD_URLS.update({
    "syft": "https://github.com/anchore/syft/releases",
    "grype": "https://github.com/anchore/grype/releases",
    "govulncheck": "https://go.dev/doc/tutorial/govulncheck",
    "terrascan": "https://github.com/tenable/terrascan/releases",
    "kube-linter": "https://github.com/stackrox/kube-linter/releases",
    "kubeconform": "https://github.com/yannh/kubeconform/releases",
    "kubescape": "https://github.com/kubescape/kubescape/releases",
    "conftest": "https://github.com/open-policy-agent/conftest/releases",
    "hadolint": "https://github.com/hadolint/hadolint/releases",
    "dockle": "https://github.com/goodwithtech/dockle/releases",
    "dive": "https://github.com/wagoodman/dive/releases",
    "cyclonedx": "https://github.com/CycloneDX/cyclonedx-cli/releases",
    "cdxgen": "https://github.com/cdxgen/cdxgen/releases",
    "actionlint": "https://github.com/rhysd/actionlint/releases",
    "zizmor": "https://github.com/zizmorcore/zizmor/releases",
    "ruff": "https://github.com/astral-sh/ruff/releases",
    "pylint": "https://github.com/pylint-dev/pylint",
    "mypy": "https://github.com/python/mypy",
    "pyright": "https://github.com/microsoft/pyright/releases",
    "eslint": "https://github.com/eslint/eslint",
    "biome": "https://github.com/biomejs/biome/releases",
    "prettier": "https://github.com/prettier/prettier",
    "shellcheck": "https://github.com/koalaman/shellcheck/releases",
    "shfmt": "https://github.com/mvdan/sh/releases",
    "yamllint": "https://github.com/adrienverge/yamllint",
    "markdownlint-cli2": "https://github.com/DavidAnson/markdownlint-cli2/releases",
    "detect-secrets": "https://github.com/Yelp/detect-secrets",
    "ggshield": "https://github.com/GitGuardian/ggshield/releases",
    "tflint": "https://github.com/terraform-linters/tflint/releases",
    "kube-score": "https://github.com/zegl/kube-score/releases",
    "helm": "https://github.com/helm/helm/releases",
    "kustomize": "https://github.com/kubernetes-sigs/kustomize/releases",
    "checkmake": "https://github.com/checkmake/checkmake/releases",
    "devskim": "https://github.com/microsoft/DevSkim/releases",
    "cargo-audit": "https://github.com/RustSec/rustsec/releases",
    "cargo-deny": "https://github.com/EmbarkStudios/cargo-deny/releases",
    "cargo-geiger": "https://github.com/geiger-rs/cargo-geiger/releases",
    "pip-audit": "https://github.com/pypa/pip-audit",
    "safety": "https://github.com/pyupio/safety",
    "phpstan": "https://github.com/phpstan/phpstan",
    "phpcs": "https://github.com/PHPCSStandards/PHP_CodeSniffer/releases",
    "phan": "https://github.com/phan/phan",
    "go-licenses": "https://github.com/google/go-licenses/releases",
    "kics": "https://github.com/Checkmarx/kics/releases"
})
_INSTALL_COMMANDS.update({
    "pylint": {
        "winget": [
            "pip",
            "install",
            "pylint"
        ]
    },
    "mypy": {
        "winget": [
            "pip",
            "install",
            "mypy"
        ]
    },
    "yamllint": {
        "winget": [
            "pip",
            "install",
            "yamllint"
        ]
    },
    "detect-secrets": {
        "winget": [
            "pip",
            "install",
            "detect-secrets"
        ]
    },
    "ggshield": {
        "winget": [
            "pip",
            "install",
            "ggshield"
        ]
    },
    "pip-audit": {
        "winget": [
            "pip",
            "install",
            "pip-audit"
        ]
    },
    "safety": {
        "winget": [
            "pip",
            "install",
            "safety"
        ]
    },
    "ruff": {
        "winget": [
            "pip",
            "install",
            "ruff"
        ]
    },
    "pyright": {
        "winget": [
            "npm",
            "install",
            "-g",
            "pyright"
        ]
    },
    "eslint": {
        "winget": [
            "npm",
            "install",
            "-g",
            "eslint"
        ]
    },
    "biome": {
        "winget": [
            "npm",
            "install",
            "-g",
            "@biomejs/biome"
        ]
    },
    "prettier": {
        "winget": [
            "npm",
            "install",
            "-g",
            "prettier"
        ]
    },
    "markdownlint-cli2": {
        "winget": [
            "npm",
            "install",
            "-g",
            "markdownlint-cli2"
        ]
    },
    "govulncheck": {
        "go": [
            "go",
            "install",
            "golang.org/x/vuln/cmd/govulncheck@latest"
        ]
    },
    "go-licenses": {
        "go": [
            "go",
            "install",
            "github.com/google/go-licenses@latest"
        ]
    },
    "checkmake": {
        "go": [
            "go",
            "install",
            "github.com/checkmake/checkmake/cmd/checkmake@latest"
        ]
    },
    "devskim": {
        "winget": ["dotnet", "tool", "install", "--global", "Microsoft.CST.DevSkim.CLI"]
    },
    "phpstan": {
        "composer": ["composer", "global", "require", "phpstan/phpstan"]
    },
    "phpcs": {
        "composer": ["composer", "global", "require", "squizlabs/php_codesniffer"]
    },
    "phan": {
        "composer": ["composer", "global", "require", "phan/phan"]
    }
})
