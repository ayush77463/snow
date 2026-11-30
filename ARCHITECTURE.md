# SNOW System Architecture

> Applies to `v7.1.0` on branch `master_snow`. Older milestone snapshots are archived under [docs/ARCHITECTURE_V2.md](docs/ARCHITECTURE_V2.md), [docs/ARCHITECTURE_V3.md](docs/ARCHITECTURE_V3.md), [docs/ARCHITECTURE_V4.md](docs/ARCHITECTURE_V4.md), and [docs/PHASE_22_ARCHITECTURE.md](docs/PHASE_22_ARCHITECTURE.md).

---

## 1. System Overview

SNOW separates AI integration, policy enforcement, transport orchestration, and platform handlers into distinct layers. AI hosts and relay servers never hold device decryption keys or bypass per-device access checks.

```text
+------------------------------------------------------------------------------+
|                              AI CLIENTS / HOSTS                              |
|   Local: Claude Desktop / Gemini CLI / Antigravity / Cursor  (stdio MCP)     |
|   Remote: ChatGPT Dev Mode / Claude Web / Agents (Streamable HTTP + OAuth)   |
+---------------------+--------------------------------------+-----------------+
                      | JSON-RPC 2.0 (stdout)                | HTTPS + Bearer
                      v                                      v
+---------------------------------------+   +----------------------------------+
|   WINDOWS CORE & GATEWAYS (Py 3.13)   |   |  PAYLOAD-BLIND RELAY HUB (:8770) |
| - fastmcp / stdio (`snow mcp`)        |   |  `src/snow/relay/server.py`      |
| - RemoteMcpGateway (:8771)            |<->|  - Ed25519 `/v1/hub/session`     |
| - Core IPC Loopback (:8767, secret)   |   |  - `/u/<SNOW_ID>/mcp` HTTP proxy |
| - Web Dashboard (:8769, loopback only)|   |  - `/v1/tunnel` E2E TLS 1.3 fwd  |
| - WSS Control (:8765) / HTTPS (:8766) |   |  - `/v1/directory/resolve/*`     |
| - CapabilityEngine, SQLite v9, Tray   |   |  (Zero decryption keys held)     |
+---------------------+-----------------+   +----------------+-----------------+
                      ^                                      ^
     USB ADB /        | WSS :8765 + HTTPS :8766              | E2E TLS 1.3
     Hotspot / LAN    | (pinned SHA-256 certs)               | (RelayClient)
                      v                                      v
+------------------------------------------------------------------------------+
|                      ANDROID CLIENT (Kotlin + Compose)                       |
| - `SnowForegroundService` + `TransportOrchestrator` + `RelayClient`          |
| - `AndroidPeerHostServer` (WSS :8767) & `AndroidPeerMediaServer` (HTTPS :8769)|
| - `AndroidMcpResponder` (OAuth 2.1 + 65 tools) & `AndroidWorkflowEngine`     |
| - Keystore AES-GCM tokens, SAF Transfer Folder, MediaProjection, Camera2     |
+------------------------------------------------------------------------------+
```

---

## 2. Component & Port Map

| Port / Channel | Component & Bind | Purpose & Limits |
| :--- | :--- | :--- |
| `8765` (WSS) | `src/snow/network/ws_server.py` (`0.0.0.0:8765`) | SNOW Device Protocol v1 control channel (`<= 64 KiB` metadata-only frames, `15s` heartbeats, `45s` timeout, TLS 1.2+/1.3). |
| `8766` (HTTPS) | `src/snow/transfer/http_server.py` (`0.0.0.0:8766`) | Chunked SHA-256 file transfers (`Range` resume, up to `16 GiB` locally), captures, screen frames (up to `1.5 MiB`), and `/api/v1/app/apk`. |
| `8767` (TCP / WSS) | Windows `src/snow/core/ipc.py` (`127.0.0.1:8767`)<br>Android `AndroidPeerHostManager` (`:8767`) | On Windows: loopback IPC authenticated with `~/.snow/ipc.secret`. On Android Peer Host mode: TLS WSS server (`DEFAULT_HOST_PORT = 8767`) for Phone-to-Phone / peer control. |
| `8768` (UDP) | `src/snow/core/network.py` / `DiscoveryManager.kt` | LAN discovery beacons advertising `SNW-XXXX-XXXX` (min `1500 ms` interval on Android). |
| `8769` (HTTP / HTTPS) | Windows `src/snow/web/server.py` (`127.0.0.1:8769`)<br>Android `AndroidPeerMediaServer` (`:8769`) | On Windows: zero-CDN Web Dashboard (`Home`, `Clipboard`, `Files & Apps`, `Devices`, `AI & Settings`). On Android: TLS Peer Media server (`DEFAULT_MEDIA_PORT = 8769`, `1.5 MiB` screen frame cap) and USB ADB reverse media port. |
| `8770` (HTTP / WSS) | `src/snow/relay/server.py` (`0.0.0.0:8770`) | Self-hosted Relay Hub (`/health`, `/v1/tunnel`, `/v1/hub/*`, `/v1/rendezvous/*`, `/v1/directory/resolve/*`, `/u/{snow_id}/*`). `25 MiB` max relay frame, `100 MiB/hr` default quota, `2 MiB` HTTP MCP forward cap. |
| `8771` (HTTP) | `src/snow/mcp/remote_gateway.py` (`127.0.0.1:8771`) | Windows Remote MCP Streamable HTTP Gateway (`/mcp`, `/u/<SNOW_ID>/mcp`, OAuth 2.1 + PKCE `S256` + CIMD SSRF pinning). Exposed via `snow expose` (`cloudflared` / `tailscale`) or Relay reverse proxy. |

When `snow mcp` (`src/snow/mcp/__main__.py`) runs, `stdout` is strictly reserved for JSON-RPC 2.0 frames. All Python logs write to `sys.stderr` or log files.

---

## 3. Device Protocol v1 Wire Format

Control traffic between Windows and Android (`src/snow/protocol/` and `android/app/src/main/java/org/snow/protocol/`) uses UTF-8 JSON envelopes validated against a shared schema:

```json
{
  "version": 1,
  "type": "request | response | error | heartbeat | heartbeat_ack",
  "id": "<uuid-v4>",
  "timestamp": "<iso-8601-utc>",
  "correlation_id": "<uuid-v4>",
  "payload": {},
  "error": {}
}
```

### Field Rules
- `version`: must be integer `1` (`PROTOCOL_VERSION = 1`).
- `type`: must be one of `request`, `response`, `error`, `heartbeat`, `heartbeat_ack`.
- `id`: canonical RFC 4122 UUIDv4 string (`id` and optional `correlation_id`).
- `timestamp`: zero-offset UTC ISO-8601 string (e.g. ending in `Z` or `+00:00`); naive timestamps are rejected.
- `correlation_id`: required on `response` and `heartbeat_ack`, optional on `error`, omitted otherwise.
- `payload` / `error`: optional fields that are **never** serialized as `null` (Clean Serialization Invariant). `request` and `response` carry `payload`; `error` carries `{"code": "...", "message": "..."}` (`ErrorCode` tokens such as `INVALID_JSON`, `OVERSIZED_MESSAGE`, `UNSUPPORTED_ACTION`, `UNAUTHORIZED`, `INVALID_PIN`, `INTEGRITY_MISMATCH`).
- Max frame size: `65,536` bytes (`64 KiB`). Responses correlate within a `30s` default request timeout.

### Request and Response Example
```json
{
  "version": 1,
  "type": "request",
  "id": "3b241101-e2bb-4255-8caf-4136c566a962",
  "timestamp": "2026-11-30T10:00:00.000000Z",
  "payload": {
    "action": "ping",
    "data": { "sender": "snow-client" }
  }
}
```
```json
{
  "version": 1,
  "type": "response",
  "id": "7a353683-9b93-4e4b-9706-e7a9b0c2a71d",
  "correlation_id": "3b241101-e2bb-4255-8caf-4136c566a962",
  "timestamp": "2026-11-30T10:00:00.005000Z",
  "payload": { "status": "success", "action": "pong" }
}
```

---

## 4. Transport Selection, Failover & Binary Framing

1. Active connections follow a fixed priority hierarchy: `USB ADB` -> `Mobile Hotspot` -> `Wi-Fi LAN` -> `Remote Relay`.
2. Make-Before-Break probing tests candidate links without dropping healthy sessions (`snow usb` maps control `8765` and media `8766`/`8769` over ADB reverse). Active file transfers pin their transport until completion or cancel.
3. Inside `/v1/tunnel`, peers negotiate **end-to-end TLS 1.3** directly in memory (`TlsMemoryBioTunnel` via OpenSSL `MemoryBIO` on Python; `E2eRelayTunnel` via `SSLEngine` on Android) and verify pinned SHA-256 X.509 fingerprints. The role rule `local_id > remote_id` assigns server vs client deterministically so symmetric pairs do not deadlock.
4. Relay binary framing uses two prefixes inside the TLS 1.3 tunnel so control messages stay unblocked:
   - `SNOW_FILE_CHUNK\0`: `64 KiB` chunks (`100 MiB` max file size, SHA-256 verified end to end).
   - `SNOW_MEDIA_JPG\0`: live screen frames capped at `<= 512 KiB`, `<= 5 FPS`, and `<= 1280px` long edge (local LAN/USB supports `Data Saver` 720p/5 FPS, `Balanced` 1080p/12 FPS default, and `Smooth HD` 1080p/20 FPS under `1.5 MiB` frames).

---

## 5. Windows Firewall Setup

If direct LAN pairing or file transfer gets blocked by Windows Defender Firewall, add a scoped inbound rule for the project's Python 3.13 executable (or packaged `snow.exe`) on TCP ports `8765` and `8766` on `Private` networks:

```powershell
# Run in an elevated PowerShell window if LAN pairing/transfers are blocked
$pythonPath = (Resolve-Path ".\.venv\Scripts\python.exe").Path

New-NetFirewallRule -DisplayName "SNOW LAN Control & Transfer" `
    -Direction Inbound -Protocol TCP -LocalPort 8765,8766 `
    -Program $pythonPath -Action Allow `
    -Profile Private `
    -RemoteAddress LocalSubnet `
    -Description "Allow inbound SNOW WSS (8765) and HTTPS transfer (8766) on Private networks"
```

Verify or remove the rule anytime:
```powershell
Get-NetFirewallRule -DisplayName "SNOW LAN Control & Transfer" | Format-List
Remove-NetFirewallRule -DisplayName "SNOW LAN Control & Transfer"
```
Do not disable Windows Defender Firewall globally, and avoid switching untrusted Wi-Fi networks to `Private`. Note that phone hotspot adapters often register as `Public` on Windows; for hotspot testing, either use `snow usb` or temporarily allow your trusted hotspot rule rather than opening `Public` broadly.

---

## 6. Security & Trust Model

### Identity & Certificate Pinning
- Each device generates a permanent **Ed25519 identity keypair** deriving a `SNW-XXXX-XXXX` ID (`src/snow/security/identity.py`, Android `DeviceKeyManager`), grouped under `SNW-NET-XXXXXXXX` namespaces in SQLite Schema v9 (`~/.snow/snow_devices.db`).
- Identity recovery (`SNW-REC-V1` or passphrase backup) runs `recovery_takeover` to rotate hub auth and clear stale peer trust/OAuth tokens.
- Pinned SHA-256 TLS fingerprints are verified across WSS, HTTPS, and E2E Relay tunnels. `ensure_tls_certificate` keeps `regenerate_if_ip_missing=False` so DHCP or hotspot IP changes never invalidate pinned trust on paired phones.
- Android encrypts pairing tokens, hub secrets, and certificate pins using hardware-backed **Android Keystore AES-GCM** (`KeyStoreManager.kt`, `TokenStorage.kt`), avoiding deprecated `EncryptedSharedPreferences`.

### Authorization Layers
1. **OAuth 2.1 + PKCE (`S256`):** Windows `RemoteMcpGateway` enforces PKCE `S256`, refresh token rotation with family revocation, rate limiting, CIMD SSRF IP pinning (`PinnedIPHTTPSConnection`), and scopes `snow:mcp`, `read`, `write`. Android `AndroidOAuthManager` enforces PKCE `S256` with scopes `snow:read`, `snow:write`, `snow:execute`, `snow:mesh`.
2. **Principal Isolation (`OWNER_MANUAL` vs `AI_MCP`):** Every request gets an immutable `ExecutionContext` from its transport entrypoint; caller payloads cannot inject `principal`, `trust_tier`, or `is_owner`.
3. **5-Tier Per-Device Access Profiles:** Paired peers default fail-closed and enforce one of `not_allowed`, `clipboard_only`, `files_only`, `files_and_clipboard`, or `full_control` on both inbound (`ws_server.py`, `AndroidPeerMediaServer`) and outbound (`router.py`) paths. `desktop.exec` stays excluded from default paired grants unless explicitly enabled.
4. **Owner Approval Gates (`ApprovalPolicyEngine` / `AndroidMcpResponder`):** Mutating or sensitive AI actions (terminal commands, `windows_file_write`, `windows_power_action`, `windows_lock_screen`, captures, messaging, notification reply/dismiss, mutating workflow steps) generate single-use `5-minute` approvals bound to canonical parameters (using recursive key-sorted `canonicalJsonString` on Android).
5. **Windows Terminal Policy (`terminal.py`):** Uses four tiers (`READ_ONLY`, `WORKSPACE_SCOPED`, `OWNER_CONFIRMED`, `RESTRICTED_BLOCKED`) plus `SHELL_CHAIN_RE` (`r"([&|;<>`\r\n]|\$\()"`) to block chaining, redirection, backticks, newlines, and subshells from read-only or `echo`/`write-output` auto-allow. Outputs cap at `128 KiB` per stream and `120s` max timeout (`30s` default). Arbitrary remote shell execution is prohibited.

### Storage & Privacy Boundaries
- **Windows File Sandbox (`files.py`, `smart_files.py`):** Restricts paths to authorized user roots (`Home`, `Desktop`, `Documents`, `Downloads`, plus narrow `~/.snow/transfers` access), blocking `.snow/`, keys/DB extensions, DOS device names, symlink/junction escapes, and Windows system folders. `snow_smart_files` never auto-deletes or silently overwrites; `unzip` blocks Zip-Slip, encrypted ZIPs (`bit 0`), Unix symlinks (`S_IFLNK`), `> 500` entries, and `> 250 MiB` uncompressed size.
- **Android Storage Boundary:** `OWNER_MANUAL` actions in the Android UI can use `MANAGE_EXTERNAL_STORAGE` if granted, whereas `AI_MCP` calls are always confined to the user-chosen **Transfer Folder (SAF)** with the same Zip-Slip/symlink/size/no-overwrite checks.
- **Notifications (`SnowNotificationListenerService.kt`):** Disabled unless enabled by the user, holds at most `50` items in memory only (no disk persistence), and excludes banking, finance, OTP, 2FA/MFA, payment, wallet, password manager, and authenticator apps.

---

## 7. MCP & Workflow Architecture

- **Windows MCP Surface (70 Tools):** Defined in `src/snow/mcp/registry.py` and `src/snow/mcp/tools.py` with `readOnlyHint`/`destructiveHint` metadata and compact JSON responses. Local Windows tools run in-process when Core is offline (`Local-First`), while cross-device tools use `:8767`. Resources: `snow://mesh/topology` on local `stdio`; `snow://mesh/topology`, `snow://clipboard/recent`, and `snow://workflows/catalog` on `RemoteMcpGateway` (`:8771`).
- **Android Native MCP (65 Tools):** `AndroidMcpResponder.kt` serves `/u/<PHONE_SNOW_ID>/mcp` via the Relay Hub, exposing all 3 read-only resources (`snow://mesh/topology`, `snow://clipboard/recent`, `snow://workflows/catalog`) and forwarding mesh calls to connected peers.
- **Multi-Step Workflows (`workflows.py` & `AndroidWorkflowEngine.kt`):**
  - Windows saves custom workflows in SQLite alongside 7 built-in presets (`device_health_snapshot`, `capture_pc_to_phone`, `share_clipboard_and_notify`, `pc_screenshot`, `study_mode`, `find_and_send_file`, `capture_and_share`).
  - Android saves custom workflows and up to 60 runs in app-private JSON alongside 4 presets (`android_health_snapshot`, `android_focus_mode`, `mesh_battery_check`, `share_clipboard_to_peer`).
  - Both enforce non-recursive steps (`1–15` custom steps), zero-eval dotted templates `${step_id.field}` (max depth `6`, rejecting unclosed `${`), `dry_run`, `continue_on_error`, and `PENDING_APPROVAL` checkpoints.

---

## 8. Packaging & Update Flow

```text
android/gradlew assembleRelease --no-daemon
        \--> android/app/build/outputs/apk/release/app-release.apk (APK v2 signed)
                        |
packaging/windows/build_release.py
  |-- PyInstaller (packaging/windows/snow.spec)  --> dist/snow/{snow.exe, snow-tray.exe}
  |-- Inno Setup 6 (snow_setup.iss)              --> packaging/output/SNOW-Setup-7.1.0.exe
  |-- Syncs APK                                  --> packaging/output/SNOW-Mobile-7.1.0.apk
  |-- Archives Web UI static assets              --> packaging/output/snow-web-ui-7.1.0.zip
  \-- Computes sizes + SHA-256 digests           --> packaging/output/update_manifest.json
```

`src/snow/updater.py` validates `update_manifest.json` SHA-256 digests for Web UI hot-swaps (`~/.snow/web_override` with atomic rollback) and Windows installer updates (`verify_authenticode_or_pe`, falling back to PE header + SHA-256 verification since `SNOW-Setup-7.1.0.exe` is currently unsigned). Phones can pull the APK over LAN via `/api/v1/app/apk` (`:8766` HTTPS) or `/api/install/android-apk` and `/api/app/download-apk?token=...` (`:8769` Dashboard).

---

## 9. Tech Stack & Design Choices

| Area | Choice |
| :--- | :--- |
| Windows Runtime | Python 3.13 (`asyncio`, headless Core; `snow-tray.exe` is an optional Win32 `ctypes` companion) |
| Android Client | Native Kotlin + Jetpack Compose (`minSdk 26`, `targetSdk 34`) |
| Device Protocol | SNOW Device Protocol v1 over WSS (`:8765`/`:8767`, `<= 64 KiB` frames), separate from MCP |
| AI Interface | Official Python `mcp` SDK (`FastMCP` stdio with `stdout` reserved for JSON-RPC) + hardened `RemoteMcpGateway` / `AndroidMcpResponder` (OAuth 2.1 + PKCE `S256`) |
| Persistence | Desktop standard-library `sqlite3` (Schema v9); Android Keystore AES-GCM + SharedPreferences/app-private JSON (no `EncryptedSharedPreferences`) |
| Execution Safety | Explicit app allowlists, scoped file access, no arbitrary remote shell, and payload-blind Relay Hub (`<= 100 MiB` file transfers) |
