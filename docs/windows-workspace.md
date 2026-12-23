# Windows desktop workspace

On first launch, OPOSITE asks the user to create a named workspace folder or open an existing folder. The selected path is saved in the current Windows user's application data so later launches reuse it.

The workspace contains:

- `Tools/`: downloaded tool binaries and source checkouts.
- `Tools/packages/python/`: reserved for workspace-managed Python packages.
- `Standard/`, `Pro/`, `Pro-Max/`: tier-specific tool groupings.
- `Projects/` and `Workspaces/`: user projects.
- `Downloads/`: files downloaded through OPOSITE.
- `Logs/`: user-facing command history.
- `Cache/`, `Backups/`, and `Config/`: app-managed support data.

The application itself is installed separately from the workspace. The user can move or change the workspace from the Explorer sidebar or Settings. Existing workspace files are preserved.

External prerequisites installed by system package managers (for example, Python or Go installed through winget) may still be system/user-level dependencies; OPOSITE does not silently replace or uninstall them.
