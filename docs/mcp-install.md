# Connect EdgeScope over MCP

[Get a EdgeScope API key](https://edge-compliance-node.org/docs). The configs below add the `Bearer` prefix. Supply the raw key when prompted or through the named environment variable. Keep the key out of project files and chat.

## Codex

Merge this block into `~/.codex/config.toml`, make `EDGESCOPE_API_KEY` available in the environment that starts Codex, and start a fresh session.

```toml
[mcp_servers.edgescope]
url = "https://edge-compliance-node.org/mcp"
bearer_token_env_var = "EDGESCOPE_API_KEY"
```

[Codex MCP setup](https://developers.openai.com/codex/mcp)

## VS Code editor-managed MCP

Add this configuration to `.vscode/mcp.json` in your workspace. Merge the corresponding `inputs` and `servers` entries if the file already exists. Run **MCP: List Servers** from the Command Palette, select **edgescope**, and start it. VS Code prompts for the raw key in a password field.

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "edgescope-key",
      "description": "EdgeScope API key (raw key)",
      "password": true
    }
  ],
  "servers": {
    "edgescope": {
      "type": "http",
      "url": "https://edge-compliance-node.org/mcp",
      "headers": {
        "Authorization": "Bearer ${input:edgescope-key}"
      }
    }
  }
}
```

[VS Code MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)

## GitHub Copilot CLI and the native Copilot harness

Use this configuration in the workspace-root `.mcp.json` or in `~/.copilot/mcp-config.json` for personal CLI setup. Merge the new entry under `mcpServers` if the file already exists. Make `EDGESCOPE_API_KEY` available in the environment that launches Copilot, then start a fresh session. Trust the workspace when you use a project file. Your Copilot account must allow third-party MCP servers. The native harness reads this config directly and cannot use the editor password prompt above. In VS Code, choose **Copilot Global** for personal setup or enable workspace-root MCP configuration for a project file.

```json
{
  "mcpServers": {
    "edgescope": {
      "type": "http",
      "url": "https://edge-compliance-node.org/mcp",
      "headers": {
        "Authorization": "Bearer ${EDGESCOPE_API_KEY}"
      },
      "tools": [
        "*"
      ]
    }
  }
}
```

[Configure Copilot CLI MCP servers](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers) · [Configure the VS Code Copilot harness](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)

## Verify the connection

Call `esc_script_inventory` with these arguments.

```json
{
  "page_url": "https://example.com/",
  "html": "<html><script src=\"https://cdn.example.net/a.js\"></script></html>"
}
```

A successful call returns a EdgeScope result. Tool discovery can succeed before authentication. If the call reports a missing or invalid key, confirm that you used this product's key and check the client did not add `Bearer` twice.
