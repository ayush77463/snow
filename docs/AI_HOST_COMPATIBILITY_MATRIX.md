# SNOW — AI Host Compatibility Matrix (`v7.1.0`)

**Branch:** `master_snow` (`a657ad5`)<br/>
**Standard:** Model Context Protocol (`stdio` + Streamable HTTP, `2024-11-05` through `2026-07-28`)<br/>
**Tool Surface:** `70` Windows MCP tools / `65` Native Android MCP tools (`AndroidMcpResponder`)

---

## 1. Dual MCP Topology in `v7.1.0`

1. **Local `stdio` (`snow mcp` / `snow.exe mcp`):** Zero-network-latency subprocess JSON-RPC (`70` tools + `snow://mesh/topology`).
2. **Remote Streamable HTTP (`RemoteMcpGateway` `:8771` & `AndroidMcpResponder` via Relay Hub `:8770`):**
   - Connect via `snow expose --provider cloudflared|tailscale` (`<https-url>/mcp`), self-hosted Docker + Caddy (`deploy/`), OR persistent per-device Relay Hub URLs (`<hub-url>/u/<SNOW_ID>/mcp`).
   - Enforces OAuth 2.1 + PKCE (`S256`), DCR (RFC 7591), CIMD SSRF IP pinning, and `ExecutionPrincipal.AI_MCP` with 1-click owner approvals.

### Status Classification
- **`Tested locally`**: Verified end-to-end over `stdio` or loopback HTTP on Windows 11 + paired Android (`Realme RMX5110`).
- **`Tested remotely`**: Verified over public HTTPS (`snow expose` / Relay Hub / Caddy) with full OAuth 2.1 PKCE handshake.
- **`Documented provider surface`**: Provider documents compatible Streamable HTTP/OAuth support; live verification depends on paid/rollout access.
- **`Unsupported / unavailable`**: Client restricts custom local or third-party remote MCP endpoints.

---

## 2. Host Matrix

| Host / Client Platform | Transport | Auth Mechanism | Status | Notes & Tier Constraints |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Desktop** (Win/macOS) | `stdio` | Subprocess IPC | **Tested locally** | Auto-configured via `snow setup --host claude`. |
| **Claude Web / Custom Connectors** | Streamable HTTP | OAuth 2.1 (PKCE `S256` / DCR / CIMD) | **Documented provider surface** | Requires Claude Pro/Team/Enterprise where enabled; connects to `/mcp` or `/u/<SNOW_ID>/mcp`. |
| **Claude Mobile** (iOS/Android) | N/A | N/A | **Unsupported / unavailable** | Does not initiate arbitrary third-party local/remote MCP handshakes directly. |
| **ChatGPT Web / Developer Mode** | Streamable HTTP | OAuth 2.1 (PKCE `S256` + CIMD) | **Tested remotely** | Requires Plus/Team/Pro/Edu custom connector access + HTTPS endpoint. |
| **Google Antigravity IDE** | `stdio` / Custom MCP | Subprocess IPC | **Tested locally** | Auto-configured via `snow setup --host antigravity`. |
| **Gemini CLI** | `stdio` | Subprocess IPC | **Tested locally** | Auto-configured via `snow setup --host gemini`. |
| **Gemini Consumer App (Gems)** | N/A | Proprietary | **Unsupported / unavailable** | Consumer app lacks open third-party Streamable HTTP MCP connectors. |
| **Cursor IDE** | `stdio` / HTTP | Subprocess IPC / Bearer | **Tested locally** | Auto-configured via `snow setup --host cursor`. |
| **MCP Inspector / Custom Clients** | `stdio` & Streamable HTTP | Subprocess IPC / OAuth 2.1 | **Tested locally & remotely** | Automated JSON-RPC protocol suite validates all 70 tools. |

---

## 3. Host Setup Quick Reference

```powershell
# Auto-configure local AI hosts (writes .bak backups atomically)
snow setup --host all

# Preview without modifying disk
snow setup --host all --dry-run

# Expose local Windows Remote MCP Gateway (:8771) publicly
snow expose --provider cloudflared
```

See [MCP_HOSTING_GUIDE.md](MCP_HOSTING_GUIDE.md) for JSON configuration snippets and the complete 70-tool inventory, and [PUBLIC_MCP_HOSTING.md](PUBLIC_MCP_HOSTING.md) for always-on VPS & Relay Hub deployment.
