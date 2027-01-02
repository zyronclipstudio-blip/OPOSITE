
# Building OPOSITE for Windows

OPOSITE's supported product is the Windows 10/11 desktop app with a local Kali Linux WSL2 environment. The website is a download and product-information page.

## Requirements

- Windows 10 or Windows 11
- Python 3.11 or newer
- PowerShell
- Inno Setup 6 (only when building the Windows installer manually)

## Build

From the repository root:

~~~powershell
powershell -ExecutionPolicy Bypass -File build_exe.ps1
~~~

This creates the OPOSITE desktop executable and the optional local MCP utilities:

- OPOSITE-MCP.exe: local stdio MCP server, read-only.
- OPOSITE-MCP-Pair.exe: local client pairing and permission utility.

Compile installer/oposite.iss with Inno Setup 6 to produce the Windows installer.

## Verification

Run the Python regression suite:

~~~powershell
python -m unittest discover -s tests -v
~~~

The suite covers Kali catalogue filtering and command construction, WSL2 environment setup, local MCP permissions, scope protections, desktop UI wiring, backend local-only behavior and update integrity. Windows CI also builds and launches the actual desktop executable.

A package's presence in Kali metadata or successful installation is not proof that every function of that tool works. OPOSITE does not run scanners; use each tool's own help/manual and a controlled, authorized lab when validating its behavior.
