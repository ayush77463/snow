# SNOW — System Architecture (`v7.1.0`)

> **Baseline:** `v7.1.0` on branch `master_snow` (`a657ad5`).
> Historical milestone specifications remain archived under [docs/ARCHITECTURE_V2.md](docs/ARCHITECTURE_V2.md), [docs/ARCHITECTURE_V3.md](docs/ARCHITECTURE_V3.md), [docs/ARCHITECTURE_V4.md](docs/ARCHITECTURE_V4.md), and [docs/PHASE_22_ARCHITECTURE.md](docs/PHASE_22_ARCHITECTURE.md).

---

## 1. System Overview

SNOW separates **AI integration**, **capability policy enforcement**, **transport orchestration**, and **device-native execution** so neither the AI client nor any relay server can bypass device-level trust or authorization rules.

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

| Port / Channel | Component & Bind | Purpose & Hard Bounds |
| :--- | :--- | :--- |
| **`8765` (WSS)** | `src/snow/network/ws_server.py` (`0.0.0.0:8765`) | **SNOW Device Protocol v1** control channel (JSON envelopes, heartbeats `15s` / timeout `45s`, metadata-only **`<= 64 KiB`** frame limit, TLS 1.2+/1.3). |
| **`8766` (HTTPS)** | `src/snow/transfer/http_server.py` (`0.0.0.0:8766`) | Out-of-band file transfer (`Range` resume, SHA-256 verified, up to **`16 GiB`** locally), one-time captures, screen frames (up to **`1.5 MiB`**), and local APK delivery (`/api/v1/app/apk`). |
| **`8767` (TCP / WSS)** | Windows `src/snow/core/ipc.py` (`127.0.0.1:8767`)<br>Android `AndroidPeerHostManager` (`:8767`) | On Windows: loopback-only secret-authenticated (`~/.snow/ipc.secret`) IPC for `snow mcp`, Web UI, and `snow tray`. On Android Peer Host mode: TLS WSS server (`DEFAULT_HOST_PORT = 8767`) for Phone↔Phone / inbound peer control. |
| **`8768` (UDP)** | `src/snow/core/network.py` / `DiscoveryManager.kt` | Local network discovery beacons advertising `SNW-XXXX-XXXX` (throttled `>= 1500 ms` intervals on Android). |
| **`8769` (HTTP / HTTPS)** | Windows `src/snow/web/server.py` (`127.0.0.1:8769`)<br>Android `AndroidPeerMediaServer` (`:8769`) | On Windows: zero-CDN companion Web UI (`Home`, `Clipboard`, `Files & Apps`, `Devices`, `AI & Settings`) + CSRF/Host-header protection. On Android: TLS Peer Media server (`DEFAULT_MEDIA_PORT = 8769`, `1.5 MiB` screen frame cap) & USB ADB reverse media port. |
| **`8770` (HTTP / WSS)** | `src/snow/relay/server.py` (`0.0.0.0:8770`) | Self-hostable Relay Hub (`/health`, `/v1/tunnel`, `/v1/hub/*`, `/v1/rendezvous/*`, `/v1/directory/resolve/*`, `/u/{snow_id}/*`). Max relay frame `25 MiB`, default `100 MiB/hr` quota, `2 MiB` HTTP MCP forward cap. |
| **`8771` (HTTP)** | `src/snow/mcp/remote_gateway.py` (`127.0.0.1:8771`) | Windows Remote MCP Streamable HTTP Gateway (`/mcp`, `/u/<SNOW_ID>/mcp`, RFC 8414 OAuth 2.1 + PKCE `S256` + CIMD SSRF pinning). Optionally exposed via `snow expose` (`cloudflared` / `tailscale`) or Relay reverse proxy. |

> **MCP `stdio` Invariant:** When `snow mcp` (`src/snow/mcp/__main__.py`) runs, `stdout` is strictly reserved for JSON-RPC 2.0 protocol frames. All Python application logging goes exclusively to `sys.stderr` or log files.

---

## 3. Transport Selection, Failover & Binary Framing

1. **Priority Order:** Active connections follow strict local-first ordering:
   `USB ADB (usb)` -> `Mobile Hotspot (hotspot)` -> `Wi-Fi LAN (wifi_lan)` -> `Remote Relay (remote_relay)`
2. **Make-Before-Break & Transfer Pinning:**
   - Candidate transports are probed without tearing down an active healthy session (`snow usb` forwards both control `8765` and media `8766`/`8769` over ADB reverse).
   - Active file transfers pin their chosen transport (`SessionRouter` / `TransportOrchestrator`) until completion or explicit cancellation so a transient probe never splits a stream mid-file.
3. **E2E Remote Relay Data Plane (`TlsMemoryBioTunnel`):**
   - Devices connect to `/v1/tunnel` using short-lived Ed25519-signed hub session tokens (`/v1/hub/challenge` -> `/v1/hub/session`).
   - Inside `/v1/tunnel`, peers negotiate an **end-to-end TLS 1.3** session directly in memory (`OpenSSL MemoryBIO` on Python, `SSLEngine` on Android), pinning each other's TLS certificate SHA-256 fingerprint. The deterministic server/client role rule (`local_id > remote_id`) prevents simultaneous-dial deadlocks across PC↔PC and Phone↔Phone pairs.
   - Binary framing inside the encrypted tunnel keeps control frames responsive:
     - `SNOW_FILE_CHUNK\0`: `64 KiB` chunks (`MAX_RELAY_CHUNK_BYTES`), `100 MiB` max relayed file (`MAX_RELAY_TRANSFER_BYTES`), verified end-to-end by SHA-256.
     - `SNOW_MEDIA_JPG\0`: live screen frames capped at **`<= 512 KiB`**, **`<= 5 FPS`**, and **`<= 1280px`** long edge (while LAN/USB screen share runs `Data Saver` 720p/5 FPS, `Balanced` 1080p/12 FPS default, or `Smooth HD` 1080p/20 FPS under `1.5 MiB` frames).

---

## 4. Security & Trust Model

### 4.1 Identity & Certificate Pinning
- Each endpoint generates a persistent **Ed25519 identity keypair** deriving a canonical `SNW-XXXX-XXXX` device ID (`src/snow/security/identity.py`, Android `DeviceKeyManager`) stored alongside SQLite Schema v9 (`~/.snow/snow_devices.db`) or Android Keystore AES-GCM encrypted storage.
- Pairings belong to a network namespace (`SNW-NET-XXXXXXXX`). Cryptographic identity recovery (`SNW-REC-V1` or passphrase-encrypted backup) triggers `recovery_takeover`, rotating hub trust and wiping stale peer certs/OAuth tokens.
- Direct WSS (`:8765`/`8767`), HTTPS (`:8766`/`8769`), and E2E relay tunnels verify **pinned SHA-256 X.509 certificate fingerprints**. TLS certificates persist across Wi-Fi/DHCP/hotspot IP changes so paired devices do not break trust (`ensure_tls_certificate(..., regenerate_if_ip_missing=False)`).
- Android stores pairing tokens, hub secrets, and pinned fingerprints encrypted with hardware-backed **Android Keystore AES-GCM** (`KeyStoreManager.kt`, `TokenStorage.kt`)—never in plaintext and never via deprecated `EncryptedSharedPreferences`.

### 4.2 Authorization Layers
1. **OAuth 2.1 + PKCE (`S256`):**
   - Windows `RemoteMcpGateway` enforces PKCE `S256`, refresh token family rotation with reuse revocation, bounded rate limits, CIMD private-IP/SSRF blocking (`PinnedIPHTTPSConnection`), and scopes `snow:mcp`, `read`, `write`.
   - Android `AndroidOAuthManager` enforces PKCE `S256` and granular scopes `snow:read`, `snow:write`, `snow:execute`, `snow:mesh`.
2. **Caller Principal Isolation (`OWNER_MANUAL` vs `AI_MCP`):**
   - Every operation binds an immutable `ExecutionContext` from the transport entrypoint; caller JSON cannot spoof `principal`, `trust_tier`, or `is_owner`.
3. **5-Tier Per-Device Access Profiles (Fail-Closed):**
   - Paired devices receive one of 5 explicit profiles enforced on **both inbound server handlers (`ws_server.py`, `AndroidPeerMediaServer`) and outbound routing (`router.py`)**:
     `not_allowed` -> `clipboard_only` -> `files_only` -> `files_and_clipboard` -> `full_control`.
   - Sensitive execution capabilities (`desktop.exec`) remain excluded from default paired grants unless explicitly enabled.
4. **Owner Approval Gates (`ApprovalPolicyEngine` / `AndroidMcpResponder`):**
   - Mutating or sensitive AI actions (e.g., terminal execution, `windows_file_write`, `windows_power_action`, `windows_lock_screen`, screen/camera capture, messaging, notification reply/dismiss, destructive workflow steps) issue a single-use approval token (`5-minute` / `300s` TTL) bound to canonical sorted-key JSON parameter hashes (`canonicalJsonString` on Android, parameter binding in `approval.py` on Windows).
5. **Windows Terminal Policy (`src/snow/capabilities/windows/terminal.py`):**
   - Four security tiers: `READ_ONLY`, `WORKSPACE_SCOPED`, `OWNER_CONFIRMED`, `RESTRICTED_BLOCKED`.
   - Shared `SHELL_CHAIN_RE` (`r"([&|;<>`\r\n]|\$\()"`) blocks command chaining, redirection, backticks, newlines, and subshells from `READ_ONLY` classification or `echo`/`write-output` auto-allow.
   - Outputs are capped at `128 KiB` per stream and `120s` max timeout (`30s` default); arbitrary background/no-policy remote shell execution is prohibited.

### 4.3 Filesystem & Privacy Boundaries
- **Windows File Sandbox (`files.py`, `smart_files.py`):** Scoped to configured/user roots (`Home`, `Desktop`, `Documents`, `Downloads`, plus narrow `~/.snow/transfers` delivery access), rejecting symlink/junction traversal, DOS reserved names, `.snow/`, `.key`/`.crt`/`.db`/`.sqlite*` files, and `Windows`/`System32`/`Program Files`. `snow_smart_files` never auto-deletes or silently overwrites; `unzip` blocks Zip-Slip, encrypted ZIP bit-0, Unix `S_IFLNK` symlinks, `> 500` entries, and `> 250 MiB` uncompressed output.
- **Android Storage Boundary:** `OWNER_MANUAL` actions can access `MANAGE_EXTERNAL_STORAGE` when explicitly enabled by the device owner, whereas **`AI_MCP` is always strictly confined to the user-chosen Transfer Folder (SAF)** (`AndroidSmartFilesHandler` enforces the same 500-entry / 250 MiB / Zip-Slip / symlink / no-overwrite checks).
- **Notifications (`SnowNotificationListenerService.kt`):** Disabled unless enabled by user; holds at most `50` notifications in memory only (zero disk persistence) and filters out banking, finance, OTP, 2FA/MFA, payment, wallet, password manager, and authenticator apps.

---

## 5. MCP & Workflow Architecture

- **Windows MCP Surface (`70` Tools):** Defined in `src/snow/mcp/registry.py` and `src/snow/mcp/tools.py` with `readOnlyHint`/`destructiveHint` annotations and compact JSON outputs. Local Windows tools execute in-process when Core is offline (`Local-First`), while cross-device tools auto-start/use Core via `:8767`.
  - Resources: `snow://mesh/topology` on local `stdio`; `snow://mesh/topology`, `snow://clipboard/recent`, and `snow://workflows/catalog` on `RemoteMcpGateway` (`:8771`).
- **Android Native MCP Surface (`65` Tools):** Implemented in `AndroidMcpResponder.kt` and exposed through the Render Relay reverse proxy (`/u/<PHONE_SNOW_ID>/mcp`), so phones serve standalone Android tools and forward to paired online mesh peers when a Windows PC is off. Exposes all 3 resources (`snow://mesh/topology`, `snow://clipboard/recent`, `snow://workflows/catalog`).
- **Multi-Step Workflows (`workflows.py` & `AndroidWorkflowEngine.kt`):**
  - Windows persists custom workflows in SQLite plus **7 presets** (`device_health_snapshot`, `capture_pc_to_phone`, `share_clipboard_and_notify`, `pc_screenshot`, `study_mode`, `find_and_send_file`, `capture_and_share`).
  - Android persists workflows & up to `60` runs in app-private JSON plus **4 presets** (`android_health_snapshot`, `android_focus_mode`, `mesh_battery_check`, `share_clipboard_to_peer`).
  - Both engines enforce non-recursive steps (`1–15` custom steps), zero-eval dotted reference resolution `${step_id.field}` (up to depth `6`, rejecting unclosed `${`), `dry_run`, optional `continue_on_error`, and `PENDING_APPROVAL` checkpoints.

---

## 6. Packaging & Update Pipeline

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

- `src/snow/updater.py` validates `update_manifest.json` SHA-256 checksums for Web UI hot-swaps (`~/.snow/web_override` with atomic rollback) and Windows installer updates (`verify_authenticode_or_pe`, falling back to PE signature + SHA-256 verification because `SNOW-Setup-7.1.0.exe` is currently unsigned).
- Phones on the local network can pull the staged APK directly from `/api/v1/app/apk` (`:8766` HTTPS) or `/api/install/android-apk` / `/api/app/download-apk?token=...` (`:8769` Web Dashboard).

---

## 7. Frozen Architectural Decisions

| Area | Non-Negotiable Decision (`v7.1.0`) |
| :--- | :--- |
| Windows Runtime | Python 3.13 (`asyncio`, headless Core, zero mandatory GUI; `snow-tray.exe` is an optional Win32 `ctypes` companion) |
| Android Client | Native Kotlin + Jetpack Compose (`minSdk 26`, `targetSdk 34`) |
| Device Wire Contract | SNOW Device Protocol v1 over WSS (`:8765`/`:8767`, `<= 64 KiB` metadata frames), cleanly separate from MCP |
| AI Interface | Official Python `mcp` SDK (`FastMCP` stdio with `stdout` exclusively for JSON-RPC) + Hardened `RemoteMcpGateway` / `AndroidMcpResponder` (OAuth 2.1 + PKCE `S256`) |
| Persistence | Desktop standard-library `sqlite3` (Schema v9); Android Keystore AES-GCM + standard SharedPreferences/app-private files (no `EncryptedSharedPreferences`) |
| Security Boundaries | Explicit app allowlists, scoped file access, no unrestricted remote shell, and payload-blind Relay Hub (`<= 100 MiB` transfers) |
