# Connect an AI assistant to OPOSITE

OPOSITE's MCP server runs locally on your computer. Each AI client gets its own one-time pairing code, unique bearer token, tool permissions, and revocation control. The local server calls OPOSITE's existing registry and Guardian. It does not require Railway, Render, or a hosted scanner.

Findings returned by MCP become part of the AI conversation and are handled by that AI provider under its own data policies. OPOSITE does not upload local files itself.

## 1. Open the installed OPOSITE folder

The Windows installer bundles two console utilities beside `OPOSITE.exe`:

- `OPOSITE-MCP-Pair.exe`: pair, list, restrict, and revoke AI clients.
- `OPOSITE-MCP.exe`: the local stdio MCP server launched by the AI client.

Open PowerShell in the installed OPOSITE folder (normally `%LOCALAPPDATA%\\Programs\\OPOSITE`). No separate Python installation is required.

## 2. Create a one-time pairing code

Run:

```powershell
 .\\OPOSITE-MCP-Pair.exe issue --client "Claude Desktop"
```

OPOSITE prints a one-time code. It expires after five minutes by default. Keep it private and use it only for the AI client you named.

## 3. Authorize that client

Redeem the code locally:

```powershell
.\\OPOSITE-MCP-Pair.exe authorize OP-PASTE-CODE-HERE --client-format claude-desktop
```

The command prints a client-specific MCP configuration containing a unique token. Choose `claude-desktop`, `cursor`, `vscode`, `claude-code`, or `generic` with `--client-format`. Claude Desktop and Cursor use the `mcpServers` shape; VS Code uses its `servers` shape; Claude Code gets a CLI command. The token is shown once and stored only as a hash in `%USERPROFILE%\.oposite\mcp_clients.json` (or the equivalent home directory on another OS).

Copy the generated server entry into the AI client's local MCP configuration. Merge it with existing entries; do not replace the whole configuration file. Keep `OPOSITE_MCP_TOKEN` private. If the configuration or token is exposed, revoke that client and pair it again.

**Important:** MCP does not define a universal authorization prompt where the same code can be pasted into every AI assistant. The pairing code is redeemed by the local OPOSITE command. The resulting client-specific token is then placed in that client's local MCP configuration. A prompt pasted into an ordinary chat is not authentication.

## 4. Client configuration locations

The `authorize` command can generate the relevant config shape with `--client-format`:

### Claude Desktop

Run authorization with `--client-format claude-desktop`. Open Claude Desktop settings → Developer → Edit Config. Merge the generated `oposite` entry into `mcpServers`, then restart Claude Desktop.

### Cursor

Run authorization with `--client-format cursor`. Add the generated server entry to `.cursor/mcp.json` in your workspace, under `mcpServers`. Restart or reload MCP connections.

### VS Code

Run authorization with `--client-format vscode`. VS Code uses a `servers` object and a `type: "stdio"` field in `.vscode/mcp.json`. Merge the generated entry into that file.

### Claude Code

Run authorization with `--client-format claude-code`, then run the printed command in your OPOSITE terminal. Do not put the token in a chat prompt.

Other clients must support launching local stdio MCP processes. A client that only accepts remote HTTPS MCP servers cannot launch this local server directly.

## 5. Restrict each AI client

By default, a newly paired client is allowed to call all registered OPOSITE tools, but Guardian scope still applies. To limit one client to selected tools, use the exact registry names:

```powershell
.\\OPOSITE-MCP-Pair.exe set-tools CLIENT_ID --tools whois_scan,dns_scan
```

Use `*` to allow all registered tools again. Tool permission changes take effect on the next MCP call.

View connected clients:

```powershell
.\\OPOSITE-MCP-Pair.exe list
```

Revoke one client:

```powershell
.\\OPOSITE-MCP-Pair.exe revoke CLIENT_ID
```

Revocation is checked on every MCP request and takes effect without restarting the AI client. Pair each AI assistant separately. Do not share one token between assistants.

## 6. Guardian and execution safety

In OPOSITE's desktop CLI, add only a target you own or have explicit permission to test:

```text
scope add example.com
scope
```

The MCP server can read the existing Guardian scope but cannot add or change it. Every tool call must pass Guardian scope and the permanent protected-target block. Each client also has its own tool allowlist.

Active and intrusive MCP execution is disabled by default. To enable it, add `OPOSITE_MCP_ALLOW_ACTIVE=true` to that client's MCP server environment. After reviewing the exact action and target, approve it outside the AI client with `OPOSITE-MCP-Pair.exe approve CLIENT_ID --tool TOOL --target TARGET`. This prints a short-lived, single-use token bound to that client, tool, and exact target. Supply that token as `approval_token` to the MCP tool call. The MCP server never accepts a boolean claim that a human approved the action.

## 7. Approve an active action

For active or intrusive tools, first review the exact request from your AI assistant. Then, in a separate local PowerShell window, run:

```powershell
.\\OPOSITE-MCP-Pair.exe approve CLIENT_ID --tool port_scan --target owned.example
```

Copy the one-time token into the MCP tool call as `approval_token`. The token expires after two minutes by default, is bound to that exact client/tool/target, and can be used once. It is never generated by the MCP server or AI client. Guardian scope is rechecked when the tool runs.

## 8. Try it

Ask your paired AI assistant:

- "Use OPOSITE to list its tool health."
- "Show my OPOSITE authorized scope."
- "Use OPOSITE to check DNS records for example.com."

Tool health reports local executable presence, not successful end-to-end scans. No scanner is run by the health check.

## What is exposed

- One MCP tool for each registered desktop registry tool.
- `oposite_tool_health` checks local dependency availability.
- `oposite_scope_list` reads the local Guardian scope.
- Every request requires the client's individual token.
- Per-client tool permissions and revocation are checked dynamically.
- Missing dependencies are reported; MCP never installs them automatically.
- Android's native tool subset is not exposed by this desktop MCP server.
- Local file-based scanners require the path to be in Guardian scope. This initial interface accepts a target string and does not transfer file attachments.

## Local and remote operation

This integration is local stdio. The MCP server and local tools do not require a hosted OPOSITE endpoint. Cloud-based AI assistants may still require internet access to operate, and network-dependent scanners still need access to their targets.

ChatGPT's remote MCP connection flow requires a reachable authenticated HTTPS endpoint. A local stdio command cannot be pasted into that remote connection screen. No remote endpoint is created or deployed by this setup.

## Troubleshooting

- **Server does not start:** check that `OPOSITE-MCP.exe` exists beside `OPOSITE-MCP-Pair.exe`, then inspect the AI client's MCP logs.
- **Client is not paired:** issue a new code and redeem it locally with `.\\OPOSITE-MCP-Pair.exe authorize CODE`.
- **Token invalid or revoked:** list clients, revoke the affected client if needed, then pair it again.
- **Tool not authorized:** use `set-tools` to update that client's allowlist.
- **Executable not found:** use the absolute path to `OPOSITE-MCP.exe` in the AI client's MCP configuration.
- **Tool reports missing dependency:** install that scanner through OPOSITE's normal dependency workflow; MCP will not install it.
- **Target not in scope:** add the exact authorized target in OPOSITE first.
- **No tool appears:** restart the AI client and inspect its MCP/server logs.
