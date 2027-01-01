
# Kali package catalogue

OPOSITE discovers eligible packages from the local Kali APT metadata inside the user's WSL2 distribution.

## Workflow

1. Complete Kali Linux setup from the Windows desktop app.
2. Open Tools catalogue.
3. Update Kali's package lists.
4. Sync the catalogue.
5. Search packages and filter by Standard, Pro or Pro Max.
6. Review package details, then download selected packages to the APT cache or install them through Kali APT.
7. Open Kali terminal to use installed tools.

## Catalogue rules

- Only packages with a reviewed offensive-security purpose may be displayed.
- Defensive tools, monitoring, antivirus, endpoint protection, blue-team response, generic utilities and development dependencies are not catalogue entries.
- Tier counts are determined by eligible packages present in Kali metadata; there are no synthetic or padded entries.
- A package's presence in APT metadata is not proof that the package installs cleanly on every system.
- Successful package installation is not proof that every tool function works. Read upstream help/man pages and test only in an authorized environment.

## Download and install

Download selected packages into Kali's APT cache when you want to stage files without installing. Install selected packages only after reviewing the APT simulation. Kali may request the user's Linux password in a visible console.

OPOSITE does not invoke installed security tools. Run them directly in the Kali terminal.
