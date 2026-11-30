# SNOW Capstone Viva Voce Defense Guide

Technical Q&A reference covering SNOW's architecture, wire protocol, security model, and design choices on `master_snow` (`v7.1.0`).

---

### Question 1: What core problem does SNOW solve?
Modern AI assistants (Claude, Gemini, ChatGPT) run isolated from your personal devices and lack safe, structured access to laptop and phone operations. SNOW bridges Windows and Android over direct local connections or an end-to-end encrypted relay and exposes user-authorized operations over the standard Model Context Protocol (MCP), without exposing arbitrary shell access or relying on brittle screen-scraping.
- References: [../ARCHITECTURE.md](../ARCHITECTURE.md), `src/snow/capabilities/engine.py`, `src/snow/mcp/tools.py`.

---

### Question 2: Why use a headless Desktop Core rather than a traditional desktop GUI?
Keeping Windows Core as an `asyncio` background daemon (`src/snow/core/server.py`) lets CLI commands (`snow`), local `stdio` MCP (`snow mcp`), the optional Win32 system tray (`snow-tray.exe`), and the local Web Dashboard (`http://127.0.0.1:8769`) share one single-owner daemon for SQLite state, sockets, and certificates. AI assistants get deterministic JSON results instead of fragile UI automation.

---

### Question 3: Why adopt MCP instead of building a custom AI protocol?
MCP is an open JSON-RPC 2.0 standard supported across Claude Desktop, Gemini CLI, Google Antigravity, Cursor, and ChatGPT Developer Mode. Windows exposes 70 verified tools (`src/snow/mcp/registry.py`) and Android natively exposes 65 tools (`AndroidMcpResponder.kt`), so compatible AI clients work without custom plugins.

---

### Question 4: Why keep SNOW Device Protocol v1 separate from MCP even when Android also speaks MCP?
- **Layer 1 (MCP):** External AI assistant interface (`stdio` or Streamable HTTP `/mcp` with OAuth 2.1 PKCE), always restricted to `ExecutionPrincipal.AI_MCP`.
- **Layer 2 (SNOW Device Protocol v1):** Lightweight metadata-only JSON envelope (`<= 64 KiB`) used between Windows and Android devices over WSS (`:8765`/`:8767`) or E2E relay tunnels for pairing, telemetry, clipboard sync, file staging, and screen sharing regardless of whether an AI client is connected.
- References: `src/snow/protocol/`, `android/app/src/main/java/org/snow/protocol/`.

---

### Question 5: Why separate WSS control traffic (`:8765`) from HTTPS file/media traffic (`:8766` / `:8769`)?
Sending large binary files or video frames on the control WebSocket causes head-of-line blocking, delays `15s` heartbeats, and triggers false `45s` idle disconnects. Out-of-band HTTPS (`:8766` on Windows, `:8769` on Android Peer Media) handles chunked `Range` resumes, SHA-256 checks, and local 1080p screen frames cleanly. Over the Remote Relay, large payloads use dedicated `SNOW_FILE_CHUNK\0` (`64 KiB`, `100 MiB` max file) and throttled `SNOW_MEDIA_JPG\0` (`<= 512 KiB`, `<= 5 FPS`) frames inside the TLS 1.3 tunnel.

---

### Question 6: Why use loopback IPC (`127.0.0.1:8767`) between `snow mcp` / `snow web` and Core?
AI hosts frequently start and stop `snow mcp` child processes. Running the persistent Core separately prevents AI restarts from dropping phone WebSocket or transfer connections and keeps one owner for ports and SQLite (`~/.snow/ipc.secret` authenticates IPC callers). When Core is stopped, local Windows MCP tools still run in-process (`Local-First`).

---

### Question 7: How do identity, pairing, and Relay privacy work together?
- Each device creates a permanent Ed25519 keypair deriving a `SNW-XXXX-XXXX` ID (`identity.py`, `DeviceKeyManager.kt`), scoped into `SNW-NET-XXXXXXXX` networks.
- Devices pair via zero-PIN QR v2 or 2-step `SNOW ID -> PIN` (60s window, 3-attempt lockout, constant-time `hmac.compare_digest` check).
- When LAN/USB cannot reach, `/v1/tunnel` on the Relay Hub forwards **end-to-end TLS 1.3** (`TlsMemoryBioTunnel` / `E2eRelayTunnel.kt`) verified against pinned X.509 SHA-256 certificate fingerprints. The Relay Hub holds zero decryption keys.

---

### Question 8: Why keep local TLS certificates across DHCP or hotspot IP changes?
Android verifies pinned SHA-256 certificate fingerprints rather than transient LAN IP SANs. Regenerating `server.crt`/`server.key` on every DHCP IP change breaks trust for every previously paired phone. `ensure_tls_certificate` defaults to `regenerate_if_ip_missing=False`, rotating only when certs are missing, corrupt, or within 30 days of expiry.

---

### Question 9: How does Android store secrets cleanly?
`KeyStoreManager.kt`, `TokenStorage.kt`, and `TlsConfig.kt` (`EncryptedCertPinStorage`) create a hardware-backed `AES-256-GCM` key in `AndroidKeyStore` and store only IV + ciphertext in standard `SharedPreferences` (avoiding deprecated `EncryptedSharedPreferences`). AES-GCM provides confidentiality and tamper detection (`AEADBadTagException`) together in one pass.

---

### Question 10: Explain `OWNER_MANUAL` vs `AI_MCP`, 5-tier access profiles, and single-use approvals.
- **Principal isolation (`src/snow/security/context.py`):** Caller payloads cannot supply `principal`, `trust_tier`, or `is_owner`; entrypoints bind immutable execution contexts.
- **5-tier profiles (fail-closed):** `not_allowed`, `clipboard_only`, `files_only`, `files_and_clipboard`, and `full_control` are enforced on both inbound servers and outbound routing.
- **Canonical approvals (`approval.py`, `AndroidMcpResponder.kt`):** Mutating AI actions generate single-use 5-minute approval tokens bound to canonical parameter hashes (using recursive sorted-key `canonicalJsonString` on Android).

---

### Question 11: How does SNOW block shell command-chaining and unrestricted shell access?
`terminal.py` classifies commands across four tiers (`READ_ONLY`, `WORKSPACE_SCOPED`, `OWNER_CONFIRMED`, `RESTRICTED_BLOCKED`) and uses `SHELL_CHAIN_RE` (`r"([&|;<>`\r\n]|\$\()"`) across both `terminal.py` and `approval.py`. Any command containing `&`, `|`, `;`, `<`, `>`, backticks, newlines, or `$(...)` is rejected from `READ_ONLY` and never auto-allowed under `echo` or `write-output`.

---

### Question 12: How are Windows and Android filesystems protected against traversal and Zip-Slip?
- **Windows (`files.py`, `smart_files.py`):** Canonical path containment limits access to approved user roots (`Home`, `Desktop`, `Documents`, `Downloads`, plus narrow `~/.snow/transfers` staging), blocking `.snow/`, secret/DB files, DOS reserved names, junctions/symlinks, and system directories.
- **Android (`AndroidFileHandler.kt`, `AndroidSmartFilesHandler.kt`):** All `AI_MCP` file calls are locked to the user's Transfer Folder (SAF). `smart_files` `unzip` on both platforms validates every entry up front against Zip-Slip (`..`), encrypted ZIPs (`bit 0`), Unix symlinks (`S_IFLNK`), `500` max entries, and `250 MiB` max uncompressed size, and never silently overwrites or auto-deletes files.

---

### Question 13: How do multi-step workflows pass outputs between steps safely?
`workflows.py` and `AndroidWorkflowEngine.kt` run 1 to 15 non-recursive steps using strict dotted template lookups (`${step_id.field}`, max depth 6, rejecting unclosed `${` strings with zero `eval()`). Any step requiring approval pauses with `PENDING_APPROVAL` until the owner confirms.

---

### Question 14: How does Android handle Doze, clipboard limits, notifications, and background launches?
- `SnowForegroundService` raises process priority (`connectedDevice`), while `SnowWebSocketClient` and `RelayClient` use exponential backoff to recover from Deep Doze drops rather than assuming sockets never close.
- Android 10+ limits clipboard reads to foreground focus, so clipboard reads run only when SNOW is visible.
- `SnowNotificationListenerService` is opt-in, stores up to 50 notifications in memory only, and excludes banking, OTP, 2FA/MFA, payment, wallet, password manager, and authenticator apps.
- Background app or URL opens post an actionable notification (`ActionNotificationHelper`) instead of illegal background activity launches.

---

### Question 15: Summarize SNOW's transport failover order.
Active links follow `USB ADB -> Mobile Hotspot -> Wi-Fi LAN -> E2E TLS 1.3 Remote Relay`, using Make-Before-Break probing so healthier links are verified before switching and active file transfers pin their chosen socket until finished.
