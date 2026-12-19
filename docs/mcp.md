# Controlling SmartVPN from an agent (MCP)

The macOS PKG installs `/usr/local/bin/smartvpn-mcp`, a Model Context
Protocol server that speaks over stdio. Add it to an MCP client as a local
(stdio) server:

```json
{
  "mcpServers": {
    "smartvpn": { "command": "/usr/local/bin/smartvpn-mcp" }
  }
}
```

It talks to the SmartVPN helper through `/var/run/smartvpnd.sock`, which
only admin users can open. Sign in to Proton in the SmartVPN app first;
the MCP server never handles passwords.

Tools:

- `get_status`: connection, servers per route, traffic, forwarded port, proxies
- `connect`, `disconnect`
- `list_servers`: servers in the plan, optionally for one country
- `get_config`, `set_config`: the whole configuration as JSON text
- `set_location`: default route to a country, a server, or the fastest anywhere
- `probe`: rank servers with an HTTP probe without changing anything
- `get_logs`

The configuration text is the same one the app shows under
Configuration as text, with domain sets (domains and address rules),
probes, proxies, NetShield, VPN Accelerator and port forwarding.
