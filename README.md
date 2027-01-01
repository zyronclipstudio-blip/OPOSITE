
# OPOSITE

OPOSITE is a Windows desktop tool manager for offensive-security packages from Kali Linux. It helps you set up a local Kali WSL2 environment, discover eligible packages, filter them by tier, download them and install them through Kali APT.

**OPOSITE does not run scanners.** You launch installed tools yourself in the Kali terminal and remain responsible for every command and target.

## Supported platform

OPOSITE supports Windows 10/11 with WSL2 and Kali Linux. The website is a product and download page, not a remote scanner or terminal.

## Install

1. Open the [OPOSITE download page](https://oposite-production-390b0051.up.railway.app/download/).
2. Download and run **OPOSITE-Setup.exe**. The installer creates the desktop app and Start Menu shortcut.
3. Open OPOSITE and choose **Kali Linux Setup**. OPOSITE checks Windows features, requests visible administrator approval where needed, and guides you through restart/resume steps.
4. Open **Tools catalogue**, update Kali package lists, then sync the catalogue.
5. Search and filter packages by Standard, Pro or Pro Max. Select packages to download or install. APT may open a visible Kali console and request your Linux password.
6. Choose **Open Kali terminal** and run installed tools directly in Kali.

The portable ZIP is an optional distribution format. The Windows installer is the recommended route.

## Catalogue rules

The catalogue is discovered from local Kali APT metadata and filtered for offensive-security purpose. Package counts depend on the Kali repository metadata available on the user's machine. OPOSITE does not pad catalogue tiers to reach arbitrary counts. Package availability and installation state are distinct from proof that a tool works on a particular target.

The app shows the Kali package name, project metadata, category, version and basic installation guidance where Kali provides it. Executable names may differ from package names. Check each tool's own help and manual before use.

## Local-only architecture

- The Windows app manages WSL2/Kali setup and package installation.
- Kali APT resolves package dependencies and installs selected packages.
- Scanner execution occurs in the user's Kali terminal, not inside OPOSITE.
- The website provides downloads, product information, health checks and desktop licence verification. Hosted scanner endpoints are retired.
- Optional local MCP runs over stdio on the user's PC and has read-only access to Kali status, package metadata and explicitly granted scope records. It cannot install packages, modify scope, execute commands or launch scanners.

## Authorized use

Use offensive-security tools only on systems you own or are explicitly authorized to assess. Adding a target to OPOSITE's saved scope is a local record; it is not permission from the target owner and does not cause a scan to run.

## Build on Windows

With Python 3.11 or newer and PowerShell, run:

~~~powershell
powershell -ExecutionPolicy Bypass -File build_exe.ps1
~~~

The script builds the standalone desktop app plus the optional local MCP server and pairing utilities. Build the Inno Setup installer with Inno Setup 6 and installer/oposite.iss.

## Project structure

~~~
oposite/
├── backend/          # Website API: health and desktop licence verification
├── engine/           # Kali WSL2 environment and APT catalogue
├── guardian/         # Local authorized-scope records and protected-asset checks
├── gui/              # Windows desktop interface
├── oposite_mcp/      # Optional local read-only MCP server and pairing
├── reporting/        # Local history and historical health summaries
├── site/             # Static website and desktop download page
└── tests/            # Kali manager, local MCP, Windows UI and backend tests
~~~
