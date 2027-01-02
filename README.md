# OPOSITE

OPOSITE is a **Windows desktop application for discovering and managing offensive-security tools through a local Kali Linux environment**. It helps you prepare Kali on WSL2, browse a reviewed tool catalogue, and download, install, update, and check selected Kali packages from one Windows interface.

OPOSITE is **local-first, not a web-based scanner**. The desktop app manages packages in your own Kali environment. You run installed security tools yourself from the Kali terminal and remain responsible for selecting and assessing every target.

## What OPOSITE does

- Checks whether Windows Subsystem for Linux (WSL2) and Kali Linux are ready.
- Guides you through setting up the local Kali environment, including Windows approval or a restart when required.
- Reads package information from Kali's local APT metadata and displays packages admitted by OPOSITE's reviewed offensive-tool catalogue.
- Lets you search the catalogue and filter it by **Standard**, **Pro**, and **Pro Max**.
- Downloads selected packages to Kali's APT cache and installs or updates selected packages through Kali APT.
- Shows package installation status and provides package-specific descriptions, official project links, and usage guidance where available.
- Offers a limited **Verify selected** check. It checks package metadata, simulates installation, inspects installed versions, and uses fixed help/version probes where available. It does not prove that a tool works against a target.

Catalogue contents depend on the Kali package metadata available on your PC and OPOSITE's reviewed package allowlist. The app does not promise fixed package counts or automatically approve every package in Kali.

## What OPOSITE does not do

- It does not run vulnerability scans, exploitation, or other security-tool operations against targets.
- It does not provide a browser-based terminal or remote scanner service.
- It does not silently install the entire catalogue. Package downloads and installations are selected by the user and confirmed in the app.
- A successful package installation or help/version check is not proof that every feature of that tool works.

After installation, open the Kali terminal from the catalogue or your own terminal and use the tool's official help and documentation. Package names and executable names are not always identical.

## Supported platform

- Windows 10 or Windows 11
- Windows Subsystem for Linux 2 (WSL2)
- Kali Linux installed as a WSL distribution

OPOSITE is currently a Windows desktop product. The website is for product information, downloads, and the authorized-use policy. It is not a web app for running tools.

## Install and get started

1. Open the [OPOSITE download page](https://oposite-production-390b0051.up.railway.app/download/) and download **OPOSITE-Setup.exe**.
2. Run the installer and open OPOSITE from Windows.
3. Review and accept the in-app authorized-use terms before using the application.
4. Open **Kali Linux Setup**. Follow the setup prompts. Windows may ask for administrator approval and may require a restart to enable WSL2. Reopen OPOSITE and continue setup after restarting. Complete Kali's first-run Linux account setup if prompted.
5. Open **Tools catalogue**. Choose **Update package lists**, then **Sync catalogue** to load the available reviewed packages from Kali.
6. Search for packages and filter by Standard, Pro, or Pro Max. Access to locked tiers depends on the current app entitlement.
7. Select packages and choose **Download selected** or **Install / update selected**. Downloads and package operations run in a visible Kali console. Kali may request your Linux password for installation.
8. Use **Verify selected** for the limited package checks described above. Use **Open Kali terminal** and each tool's own documentation when you are ready to work with an installed tool.

The Windows installer is the recommended distribution. A portable ZIP may also be provided on the download page.

## Internet access and local data

The desktop interface and its local configuration are on your PC, but OPOSITE is not fully offline:

- WSL/Kali setup, Kali package-list updates, and package downloads require an internet connection.
- OPOSITE checks for desktop updates and checks connectivity while running.
- Optional desktop licence verification uses the OPOSITE website service.
- Some installed tools need internet access for their own updates, templates, or online functions.

The website provides downloads and product information, plus health and desktop licence-verification endpoints. Server-side scanner endpoints have been retired. Your Kali package catalogue and tool installations are managed locally, not by the website.

## Authorized use and saved scope

Use security tools only on systems you own or have explicit permission to assess.

OPOSITE can keep a local record of intended authorized targets and protects OPOSITE infrastructure from being added to that list. **A saved target is not proof of permission.** The current desktop app does not launch scanners or mediate commands typed directly into Kali, so its saved scope list does not technically prevent a user from entering an out-of-scope command in the Kali terminal. You are responsible for checking authorization before running any tool.

Read the [authorized-use policy](https://oposite-production-390b0051.up.railway.app/legal) before use.

## Optional local MCP

OPOSITE includes an optional local Model Context Protocol (MCP) server that communicates over standard input/output on your PC. After a client is explicitly paired and granted read permissions, it can inspect:

- WSL2 and Kali readiness
- The locally discovered Kali package catalogue and installation status
- Saved authorized-scope records

The MCP server is read-only. It cannot install packages, change saved scope, execute shell commands, or launch security tools. It does not require a separate hosted scanner or remote MCP service.

See [local MCP documentation](docs/local-mcp.md) and [MCP setup](docs/mcp-setup.md).

## Build on Windows

Requirements:

- Windows 10 or Windows 11
- Python 3.11 or newer
- PowerShell
- Inno Setup 6, if you are building the Windows installer

From the repository root, build the desktop executable and optional local MCP utilities:

~~~powershell
powershell -ExecutionPolicy Bypass -File build_exe.ps1
~~~

Compile `installer/oposite.iss` with Inno Setup 6 to create the Windows installer.

Run the Python regression suite:

~~~powershell
python -m unittest discover -s tests -v
~~~

For more detail, see [build instructions](build.md), the [Kali catalogue guide](docs/kali-catalogue.md), and the [package verification notes](docs/kali-tool-verification.md).

## Project structure

~~~text
oposite/
├── backend/          # Website API: health and desktop licence verification
├── docs/             # Product, catalogue, verification, and MCP documentation
├── engine/           # WSL2/Kali environment, APT catalogue, and tool guides
├── guardian/         # Local scope records and protected-asset checks
├── gui/              # Windows desktop interface
├── installer/        # Windows installer definition
├── oposite_mcp/      # Optional local read-only MCP server and pairing
├── reporting/        # Local history and reporting helpers
├── site/             # Product website and Windows download page
└── tests/            # Catalogue, setup, MCP, scope, UI, and backend tests
~~~

## Project links

- [Download OPOSITE for Windows](https://oposite-production-390b0051.up.railway.app/download/)
- [Authorized-use policy](https://oposite-production-390b0051.up.railway.app/legal)
- [GitHub repository](https://github.com/zyronclipstudio-blip/OPOSITE)
