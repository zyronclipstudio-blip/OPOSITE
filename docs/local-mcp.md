
# Local MCP setup

OPOSITE's optional MCP server runs on the Windows PC over stdio. It does not connect to a hosted OPOSITE scanner service.

## Available read-only tools

- **oposite_environment_status**: read WSL2 and Kali readiness.
- **oposite_list_kali_packages**: list eligible packages from local Kali APT metadata, with optional tier and search filters.
- **oposite_authorized_scope**: read saved authorized targets, only when oposite:scope:read has been granted.

It cannot install packages, modify authorized scope, invoke a scanner, run arbitrary shell commands or approve an action.

## Pair a client

The Windows installer places OPOSITE-MCP.exe and OPOSITE-MCP-Pair.exe beside OPOSITE.exe.

1. Open a terminal in the OPOSITE installation folder.
2. Generate a one-time code:

   ~~~powershell
   .\OPOSITE-MCP-Pair.exe issue --client "Your AI app"
   ~~~

3. Redeem the code and select only the needed read permissions:

   ~~~powershell
   .\OPOSITE-MCP-Pair.exe authorize CODE --client-format generic
   ~~~

4. Merge the returned local stdio server entry into the AI application's MCP configuration.

The default scopes are oposite:status:read and oposite:catalog:read. Grant oposite:scope:read only when needed. Client tokens are stored as hashes in the user's private OPOSITE directory. The returned token is shown once and must be kept private.

## Manage clients

List clients:

~~~powershell
.\OPOSITE-MCP-Pair.exe list
~~~

Restrict permissions:

~~~powershell
.\OPOSITE-MCP-Pair.exe set-scopes CLIENT_ID --scopes oposite:status:read
~~~

Revoke a client:

~~~powershell
.\OPOSITE-MCP-Pair.exe revoke CLIENT_ID
~~~

A revoked client cannot authenticate again. No MCP permission grants the ability to run security tools.
