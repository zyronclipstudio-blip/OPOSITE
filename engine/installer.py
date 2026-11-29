"""
Auto-installer: when a tool isn't present, figure out how to get it
on THIS machine (OS-aware) and offer to install it right then —
instead of making the person go find and run a command themselves.

This never installs silently. It always asks first — the person
still approves what runs on their machine, same principle as
Guardian's confirm-before-run gate.
"""

import platform
import shutil
import subprocess


# tool name -> { platform_key: install_command }
# platform_key is one of: "apt" (Debian/Kali/Ubuntu), "brew" (macOS),
# "winget" (Windows 10/11, built in, no extra install needed),
# "go" (any platform with Go installed — used for ProjectDiscovery tools)
_MANUAL_DOWNLOAD_URLS = {
    "nmap": "https://nmap.org/download.html",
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
    "droopescan": "https://github.com/droope/droopescan",
    "retire": "https://github.com/RetireJS/retire.js",
    "sslscan": "https://github.com/rbsec/sslscan/releases",
    "nosqlmap": "https://github.com/codingo/NoSQLMap",
    "parsero": "https://github.com/behindthefirewalls/Parsero",
    "xxexploiter": "https://github.com/luevano/xxexploiter",
    "holehe": "https://github.com/megadose/holehe",
    "zap-baseline.py": "https://www.zaproxy.org/download/",
    "cloudfail": "https://github.com/m0rtem/CloudFail",
    "gobuster": "https://github.com/OJ/gobuster/releases",
    "enum4linux-ng": "https://github.com/cddmp/enum4linux-ng",
    "sslyze": "https://github.com/nabla-c0d3/sslyze/releases",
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
    "whatweb": {
        "apt": ["sudo", "apt", "install", "-y", "whatweb"],
        "brew": ["brew", "install", "whatweb"],
    },
    "theHarvester": {
        "apt": ["pip", "install", "--break-system-packages", "theHarvester"],
        "brew": ["pip3", "install", "theHarvester"],
        "winget": ["pip", "install", "theHarvester"],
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
    "changeme": {
        "apt": ["pip", "install", "--break-system-packages", "changeme"],
        "brew": ["pip3", "install", "changeme"],
        "winget": ["pip", "install", "changeme"],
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


def get_install_plan(tool: str) -> tuple[str, list[str]] | None:
    """
    Returns (method_label, command) for the best available install
    method on this machine, or None if we don't know how to install
    this tool here.
    """
    options = _INSTALL_COMMANDS.get(tool)
    if not options:
        return None

    native = _detect_platform()
    if native in options:
        return (native, options[native])

    # Go-based tools work cross-platform if Go itself is installed
    if "go" in options and shutil.which("go"):
        return ("go", options["go"])

    return None


def offer_install(tool: str, confirm_callback) -> bool:
    """
    If the tool is missing, explain what's needed and ask the person
    to approve installing it. Returns True if it's ready to use
    afterward (already installed, or just installed successfully).
    """
    if shutil.which(tool) is not None:
        return True

    plan = get_install_plan(tool)
    if plan is None:
        url = _MANUAL_DOWNLOAD_URLS.get(tool)
        print(f"\n'{tool}' isn't installed, and I don't know how to install it "
              f"automatically on this system.")
        if url:
            print(f"You can download it manually from: {url}")
        else:
            print("You'll need to install it manually.")
        return False

    method, command = plan
    command_str = " ".join(command)

    print(f"\n'{tool}' isn't installed yet.")
    print(f"I can install it now using {method}: {command_str}")
    approved = confirm_callback(
        f"Install {tool} now? [y/N]: "
    )

    if not approved:
        print(f"Skipping install. You can install {tool} manually later with:\n  {command_str}")
        return False

    print(f"Installing {tool} ...")
    if method == "winget":
        print("(If Windows shows a permission prompt, approve it to continue.)")

    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        print(
            f"\nThis is taking longer than expected. Some installers (nmap's "
            f"in particular) need administrator approval no matter what, and "
            f"that can't be answered automatically from here."
        )
        print(f"Easiest fix: open PowerShell as Administrator and run:")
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
        print(f"Install failed:\n{result.stderr.strip()}")
        return False

    if shutil.which(tool) is None:
        print(
            f"Install command finished, but '{tool}' still isn't on PATH. "
            f"You may need to restart your terminal."
        )
        return False

    print(f"{tool} installed successfully.")
    return True
