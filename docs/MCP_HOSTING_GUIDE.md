# SNOW AI Assistant Hosting & Integration Guide

Applies to `v7.1.4` on branch `master_snow`. Windows exposes 70 MCP tools (`FastMCP` stdio + local `RemoteMcpGateway`), and Android natively exposes 65 tools (`AndroidMcpResponder`).

---

## 1. Endpoints & Topology

```text
+-------------------------------------------------------------------+
|                        AI Assistant Host                          |
|     (Claude Desktop, ChatGPT Dev Mode, Gemini, Antigravity,       |
|                        Cursor, Windsurf)                          |
+----------------------+--------------------------+-----------------+
                       | Local stdio              | Streamable HTTP
                       | (JSON-RPC 2.0 on stdout) | (OAuth 2.1 + PKCE S256)
                       v                          v
+------------------------------+    +-------------------------------+
| `snow mcp` / `snow.exe mcp`  |    | Windows `RemoteMcpGateway`    |
| (70 tools, Local-First win,  |    | (127.0.0.1:8771 / `/mcp` or   |
|  Core IPC :8767 for mobile)  |    |  `/u/<SNOW_ID>/mcp`)          |
+------------------------------+    +---------------+---------------+
                                                    | `snow expose` OR
                                                    | Relay Hub proxy (:8770)
                                                    v
+-------------------------------------------------------------------+
|  Relay Hub (`src/snow/relay/`)  <--->  Android `AndroidMcpResponder`|
|  `/u/<PHONE_SNOW_ID>/mcp`       <--->  (65 tools, OAuth 2.1 PKCE)  |
+-------------------------------------------------------------------+
```

- All AI tool calls run under `ExecutionPrincipal.AI_MCP`. Sensitive operations (terminal execution, `windows_file_write`, `windows_power_action`, `windows_lock_screen`, screen/camera capture, messaging, notification reply/dismiss, and mutating workflows) require single-use 5-minute owner approvals.
- Web Dashboard (`127.0.0.1:8769`) and Core IPC (`127.0.0.1:8767`) bind only to loopback and are never exposed externally.

---

## 2. Host Integration Summary

| AI Host | Mode | Setup / URL | Notes |
| :--- | :--- | :--- | :--- |
| Claude Desktop | Local `stdio` | `snow setup --host claude` | Updates `%APPDATA%\Claude\claude_desktop_config.json` with a `.bak` backup. |
| Cursor IDE | Local `stdio` | `snow setup --host cursor` | Updates `~/.cursor/mcp.json`. |
| Google Antigravity | Local `stdio` | `snow setup --host antigravity` | Updates `~/.gemini/antigravity/mcp_config.json`. |
| Gemini CLI | Local `stdio` | `snow setup --host gemini` | Updates `~/.gemini/settings.json`. |
| ChatGPT Dev Mode / Claude Web | Remote Streamable HTTP | `snow expose --provider cloudflared` (`<url>/mcp`) or Relay `<hub>/u/<SNOW_ID>/mcp` | Uses OAuth 2.1 + PKCE (`S256`), DCR (RFC 7591), and CIMD with SSRF IP pinning. |
| Remote MCP Client (Phone Only) | Remote Streamable HTTP | `<hub>/u/<PHONE_SNOW_ID>/mcp` | Served directly by `AndroidMcpResponder` even when the PC is off. |

---

## 3. Local `stdio` Setup (70 Tools)

Use `snow setup` to configure supported local clients safely:

```powershell
snow setup --host all --dry-run
snow setup --host all
snow doctor --json
```

Manual `.venv` example:

```json
{
  "mcpServers": {
    "snow": {
      "command": "C:\\path\\to\\snow\\.venv\\Scripts\\python.exe",
      "args": ["-m", "snow.mcp"]
    }
  }
}
```

Manual installed Windows example (`SNOW-Setup-7.1.4.exe`):

```json
{
  "mcpServers": {
    "snow": {
      "command": "%LOCALAPPDATA%\\Programs\\SNOW\\snow.exe",
      "args": ["mcp"]
    }
  }
}
```

---

## 4. Remote Streamable HTTP & OAuth 2.1

### Windows Gateway (`:8771`)
Run locally or behind a Cloudflare/Tailscale tunnel:

```powershell
# Local HTTP gateway only (127.0.0.1:8771/mcp)
snow mcp-gateway

# Gateway with public HTTPS tunnel
snow expose --provider cloudflared
snow expose --provider tailscale
```

- Discovery endpoints: `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`.
- Windows Gateway OAuth scopes: `snow:mcp`, `read`, `write`.
- Resources exposed on Windows Gateway: `snow://mesh/topology`, `snow://clipboard/recent`, `snow://workflows/catalog` (`stdio` currently registers `snow://mesh/topology`).
- Approve or revoke OAuth clients from the Web Dashboard (`http://127.0.0.1:8769` under **AI & Settings**).

### Android Native MCP (`/u/<PHONE_SNOW_ID>/mcp`)
- Enable **Remote AI Link** in Android Settings, connect to the Relay Hub, and copy `<hub-url>/u/<PHONE_SNOW_ID>/mcp`.
- Android OAuth scopes (`AndroidOAuthManager`): `snow:read`, `snow:write`, `snow:execute`, `snow:mesh`.
- Exposes 65 tools and all 3 MCP resources (`snow://mesh/topology`, `snow://clipboard/recent`, `snow://workflows/catalog`).

---

## 5. Complete Windows MCP Tool Inventory (70 Tools)

- **Mesh, Devices & Diagnostics (8):** `snow_get_device_status`, `snow_list_devices`, `snow_mesh_topology`, `snow_mesh_health_summary`, `snow_mesh_connect_peer`, `snow_federation_peers`, `snow_cross_network_execute`, `snow_connection_diagnostics`
- **Windows Telemetry, Windows & Power (12):** `snow_windows_system_info`, `snow_windows_battery`, `snow_windows_network_info`, `snow_windows_processes`, `snow_windows_active_window`, `snow_windows_list_windows`, `snow_windows_focus_window`, `snow_windows_notify`, `snow_windows_hotkey`, `snow_windows_brightness_set`, `snow_windows_lock_screen`, `snow_windows_power_action`
- **Windows Files, Apps & Terminal (7):** `snow_windows_file_read`, `snow_windows_file_write`, `snow_windows_file_list`, `snow_windows_file_search`, `snow_windows_launch_app`, `snow_windows_terminal_exec`, `snow_activity_history`
- **Captures (3):** `snow_windows_screenshot`, `snow_android_screenshot`, `snow_android_camera_capture`
- **Android Telemetry, Controls, Apps & Messaging (14):** `snow_android_device_info`, `snow_android_battery`, `snow_android_audio_status`, `snow_android_ring`, `snow_android_device_controls`, `snow_android_dnd_toggle`, `snow_android_list_apps`, `snow_android_launch_app`, `snow_android_notify`, `snow_android_notifications_list`, `snow_android_notification_dismiss`, `snow_android_notification_reply`, `snow_android_send_message`, `snow_android_whatsapp_send`
- **Android Files & URLs (5):** `snow_android_file_list`, `snow_android_file_read`, `snow_android_file_write`, `snow_android_file_search`, `snow_android_open_url`
- **Cross-Device Storage & Smart Files (5):** `snow_android_file_send`, `snow_android_file_receive`, `snow_transfer_file`, `snow_device_storage_summary`, `snow_smart_files`
- **Clipboard (9):** `snow_windows_clipboard_get`, `snow_windows_clipboard_set`, `snow_android_clipboard_get`, `snow_android_clipboard_push`, `snow_sync_clipboard`, `snow_clipboard_buffer_list`, `snow_clipboard_buffer_add`, `snow_clipboard_buffer_apply`, `snow_clipboard_search`
- **Media & Web (5):** `snow_media_control`, `snow_system_volume_set`, `snow_share_link`, `snow_web_open`, `snow_youtube_play`
- **Workflows (2):** `snow_workflow_run` (7 built-in presets), `snow_workflow_manage` (SQLite custom workflow CRUD, dry-run, resume/cancel)
