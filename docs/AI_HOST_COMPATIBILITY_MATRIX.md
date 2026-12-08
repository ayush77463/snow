# SNOW AI Host Compatibility Matrix

Applies to `v7.1.4` on branch `master_snow`. Covers local `stdio` (`70` Windows tools + `snow://mesh/topology`) and remote Streamable HTTP (`RemoteMcpGateway` on `:8771` and native Android `AndroidMcpResponder` via Relay `/u/<PHONE_SNOW_ID>/mcp` with `65` tools).

---

## Status Key

- **Tested locally**: Verified end to end over `stdio` or loopback HTTP between Windows 11 and a paired Android phone.
- **Tested remotely**: Verified over public HTTPS (`snow expose`, Relay Hub, or Caddy reverse proxy) with OAuth 2.1 PKCE.
- **Documented provider surface**: Provider documents Streamable HTTP + OAuth compatibility, but live testing depends on paid plan rollout.
- **Unsupported / unavailable**: Client does not allow connecting third-party local or remote MCP servers.

---

## Host Matrix

| Host / Client | Transport | Auth | Status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Claude Desktop (Win/macOS) | `stdio` | Subprocess IPC | Tested locally | Configured with `snow setup --host claude`. |
| Claude Web / Connectors | Streamable HTTP | OAuth 2.1 (PKCE `S256`, DCR/CIMD) | Documented provider surface | Requires eligible paid plan; connects to `/mcp` or `/u/<SNOW_ID>/mcp`. |
| Claude Mobile (iOS/Android) | Streamable HTTP | OAuth 2.1 (PKCE `S256`, DCR/CIMD) | Tested remotely | Connects via Render Hub `/u/<SNOW_ID>/mcp` or `SNW-NET-*` to Windows or native Android MCP responders. |
| ChatGPT Web / Developer Mode | Streamable HTTP | OAuth 2.1 (PKCE `S256` + CIMD) | Tested remotely | Requires Plus/Team/Pro/Edu custom connector access over public HTTPS. |
| Google Antigravity IDE | `stdio` / Custom MCP | Subprocess IPC | Tested locally | Configured with `snow setup --host antigravity`. |
| Gemini CLI | `stdio` | Subprocess IPC | Tested locally | Configured with `snow setup --host gemini`. |
| Gemini Consumer App (Gems) | N/A | Proprietary | Unsupported / unavailable | Does not support arbitrary third-party Streamable HTTP MCP servers. |
| Cursor IDE | `stdio` / HTTP | Subprocess IPC / Bearer | Tested locally | Configured with `snow setup --host cursor`. |
| MCP Inspector / Custom Clients | `stdio` & Streamable HTTP | Subprocess IPC / OAuth 2.1 | Tested locally & remotely | JSON-RPC handshake tests cover all 70 tools. |

---

## Quick Setup Commands

```powershell
# Preview and apply local MCP config updates (writes .bak backups atomically)
snow setup --host all --dry-run
snow setup --host all

# Expose the local Windows Remote MCP Gateway (:8771)
snow expose --provider cloudflared
```

See [MCP_HOSTING_GUIDE.md](MCP_HOSTING_GUIDE.md) for manual config examples and the full 70-tool list, and [PUBLIC_MCP_HOSTING.md](PUBLIC_MCP_HOSTING.md) for Relay Hub and VPS hosting options.
