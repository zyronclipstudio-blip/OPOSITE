# Connect an AI assistant to OPOSITE

OPOSITE runs its MCP server locally on your computer. Your AI assistant sends tool requests to your own OPOSITE installation; scans and local files stay on that computer. OPOSITE does not need a hosted scanner for this connection.

## 1. Install the MCP dependency

Open PowerShell in the OPOSITE folder:

```powershell
python -m pip install -r requirements.txt
```

The normal OPOSITE desktop dependencies and security tools must also be installed. MCP does not install scanner binaries.

## 2. Add OPOSITE to your AI client

Use the full path to your Python executable and the full path to this repository's `oposite_mcp` folder's parent. Replace the example paths below with the actual paths on your computer.

### Claude Desktop

Open Claude Desktop settings, find **Developer → Edit Config**, and add this entry inside `mcpServers`:

```json
{
  "mcpServers": {
    "oposite": {
      "command": "python",
      "args": ["-m", "oposite_mcp.server"],
      "env": { "PYTHONPATH": "C:\\Users\\YOUR_NAME\\Documents\\OPOSITE" }
    }
  }
}
```

If Claude cannot find Python, replace `"python"` with the full path to `python.exe`. Restart Claude Desktop.

### Cursor

Create or edit `.cursor/mcp.json` in your workspace:

```json
{
  "mcpServers": {
    "oposite": {
      "command": "python",
      "args": ["-m", "oposite_mcp.server"],
      "env": { "PYTHONPATH": "C:\\Users\\YOUR_NAME\\Documents\\OPOSITE" }
    }
  }
}
```

Restart or reload Cursor's MCP connections.

### VS Code

Create or edit `.vscode/mcp.json`:

```json
{
  "servers": {
    "oposite": {
      "type": "stdio",
      "command": "python",
      "args": ["-m", "oposite_mcp.server"],
      "env": { "PYTHONPATH": "C:\\Users\\YOUR_NAME\\Documents\\OPOSITE" }
    }
  }
}
```

Then start the OPOSITE server from VS Code's MCP controls.

### Claude Code

Run this from the OPOSITE folder:

```powershell
claude mcp add --transport stdio oposite -- python -m oposite_mcp.server
```

### Other MCP clients

Choose **Add MCP server → Local / stdio** and enter:

- Name: `OPOSITE`
- Command: `python`
- Arguments: `-m`, `oposite_mcp.server`
- Working directory: your OPOSITE folder

Client configuration screens differ. Use the client's local stdio option, not a remote URL.

## 3. Prepare OPOSITE scope

In OPOSITE's desktop CLI, add only a target you own or have explicit permission to test:

```text
scope add example.com
scope
```

The MCP server can read existing scope but cannot add or change it. This prevents an AI assistant from silently expanding its own testing permissions.

## 4. Try it

Ask your AI assistant:

- "Use OPOSITE to list its tool health."
- "Show my OPOSITE authorized scope."
- "Use OPOSITE to check DNS records for example.com."

For active or intrusive operations, the assistant must ask you to approve the exact action and target before invoking the tool. Keep your MCP client's tool-approval prompts enabled. Do not approve tests against systems outside your authorized scope.

## What is exposed

- One MCP tool for each registered desktop tool.
- `oposite_tool_health` checks whether required local executables are present. It does not claim that a complete scan has passed.
- `oposite_scope_list` reads the local Guardian scope.
- Tool execution uses OPOSITE's existing registry and local adapters.
- Missing dependencies are reported; MCP never installs them automatically.
- Android's 16 native tools are not exposed by this desktop MCP server.
- Local file-based scanners require the target path to be in Guardian scope. This initial MCP interface accepts a target string; it does not transfer file attachments.

## ChatGPT and remote-only clients

This first integration is a **local stdio server**. It works with MCP clients that can launch local stdio processes. ChatGPT's remote MCP connection flow requires a reachable HTTPS MCP endpoint; a local stdio command cannot be pasted into that remote connection screen. A secure remote endpoint needs separate hosting, authentication, and deployment. No public endpoint is created by this setup.

## Troubleshooting

- **Server does not start:** run `python -m pip install -r requirements.txt`, then `python -m oposite_mcp.server` from the OPOSITE folder.
- **Python not found:** use the absolute path to `python.exe` in your AI client's MCP configuration.
- **Tool reports missing dependency:** install that scanner through OPOSITE's normal dependency workflow; the MCP server will not install it.
- **Target not in scope:** add the exact authorized target in OPOSITE first.
- **No tool appears:** restart the AI client and inspect its MCP/server logs.
