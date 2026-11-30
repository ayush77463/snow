# SNOW — Capstone Viva Voce Defense Guide (`v7.1.0`)
## Comprehensive Q&A for Academic Examiners & Technical Reviewers

**Candidate**: Ayush<br/>
**Degree**: Bachelor of Technology in Computer Science & Engineering (7th Semester Capstone)<br/>
**Project**: **SNOW (`v7.1.0`)** — Headless, Local-First Cross-Device AI Capability Bridge (`master_snow`)

---

### Question 1: What core problem does SNOW solve?
- **Concept**: Modern AI models (Claude, Gemini, ChatGPT) are powerful reasoning agents, but they run sandboxed from your personal hardware without safe, permissioned access to your laptop or smartphone.
- **SNOW Implementation**: SNOW is an explicitly authorized bridge connecting Windows and Android over direct local links or an E2E TLS 1.3 Relay Hub, exposing structured capabilities over the standard Model Context Protocol (MCP).
- **Design Rationale**: Traditional remote-control tools (SSH, RDP, TeamViewer, ADB-over-Wi-Fi) either expose unrestricted shell access or rely on screen-scraping and continuous GUI clicks.
- **Source References**: [../ARCHITECTURE.md](../ARCHITECTURE.md), `src/snow/capabilities/engine.py`, `src/snow/mcp/tools.py`.

---

### Question 2: Why is SNOW designed around a headless Desktop Core rather than a traditional desktop GUI app?
- **Concept**: Separating the background runtime from UI consumers keeps resource usage low and allows both CLI (`snow`), MCP (`snow mcp`), Tray (`snow-tray.exe`), and local Web UI (`http://127.0.0.1:8769`) to share one single-owner core daemon.
- **SNOW Implementation**: Windows Core runs asynchronously on `asyncio` (`0.225 s` startup, `34.92 MB` RSS, `0.0 %` idle CPU verified by `scripts/benchmark_phase21_resources.py`).
- **Design Rationale**: AI assistants receive deterministic structured JSON outputs rather than fragile pixel/coordinate guesses, and headless execution consumes minimal RAM.
- **Source References**: `src/snow/core/server.py`, `src/snow/tray/app.py`.

---

### Question 3: Why adopt the Model Context Protocol (MCP) instead of inventing a proprietary AI protocol?
- **Concept**: MCP is an open standard (JSON-RPC 2.0 over `stdio` or Streamable HTTP + OAuth 2.1) supported across Claude, Gemini CLI, Antigravity, Cursor, and ChatGPT Developer Mode.
- **SNOW Implementation**: Windows exposes **70** verified MCP tools (`src/snow/mcp/registry.py`, `src/snow/mcp/tools.py`), and Android natively exposes **65** tools (`AndroidMcpResponder.kt`).
- **Design Rationale**: Any standard MCP host connects to SNOW without bespoke plugins or prompt-engineering hacks.

---

### Question 4: Why keep SNOW Device Protocol v1 separate from MCP, even now that Android also supports Native MCP?
- **Concept**: Separation of AI interface concerns from device transport/security protocols.
- **SNOW Implementation**:
  - **Layer 1 (MCP):** Used by AI hosts (`stdio` or Streamable HTTP `/mcp` with OAuth 2.1 PKCE).
  - **Layer 2 (SNOW Device Protocol v1):** Lightweight metadata-only JSON envelope (`<= 64 KiB`) exchanged between Windows and Android over WSS (`:8765`/`:8767`) or inside E2E TLS 1.3 relay tunnels.
- **Design Rationale**: Android↔Windows sync, clipboard queues, screen sharing, and Phone↔Phone mesh operate independently of whether an AI assistant is running, while MCP acts purely as an external adapter gated by `ExecutionPrincipal.AI_MCP`.
- **Source References**: `src/snow/protocol/`, `android/app/src/main/java/org/snow/protocol/`.

---

### Question 5: Why separate control traffic (WSS `:8765`) from data transfer (HTTPS `:8766` / `:8769`)?
- **Concept**: Mixing bulky file/image bytes into a control WebSocket causes head-of-line blocking, freezing heartbeats (`15s` interval, `45s` timeout) and causing false disconnects.
- **SNOW Implementation**: Control frames stay under `64 KiB` on WSS `:8765`; files up to `16 GiB`, captures, and local 1080p screen frames stream over authenticated HTTPS `:8766` (or `:8769` on Android Peer Media) with `Range` resume and SHA-256 verification. Over the Remote Relay, large payloads use dedicated `SNOW_FILE_CHUNK\0` (`64 KiB`, max `100 MiB`) and throttled `SNOW_MEDIA_JPG\0` (`<= 512 KiB`, `<= 5 FPS`) binary prefixes inside the E2E TLS 1.3 tunnel.

---

### Question 6: Why use loopback IPC (`127.0.0.1:8767`) between `snow mcp` / `snow web` and the Windows Core?
- **Concept**: Process isolation and single-owner port/DB ownership.
- **SNOW Implementation**: Ephemeral AI `stdio` subprocesses (`snow mcp`) and the browser dashboard talk to the persistent Core daemon over secret-authenticated loopback TCP (`~/.snow/ipc.secret`). Purely local Windows queries fall back to executing in-process (`Local-First`) even if the Core daemon is stopped.

---

### Question 7: How does identity, pairing, and Relay privacy work?
- **Identity:** Every device holds a persistent Ed25519 keypair deriving `SNW-XXXX-XXXX` (`identity.py`, Android `DeviceKeyManager.kt`). Pairings share a `SNW-NET-XXXXXXXX` network ID.
- **Pairing:** Zero-PIN live QR v2 or 2-step `SNOW ID -> PIN` (60s expiry, 3-attempt lockout, constant-time verification).
- **Relay Privacy:** When direct USB/Hotspot/Wi-Fi LAN cannot reach, devices use `/v1/tunnel` on the Relay Hub (`src/snow/relay/`) to exchange **end-to-end TLS 1.3** frames (`TlsMemoryBioTunnel` / `E2eRelayTunnel.kt`) verified against pinned X.509 SHA-256 certificate fingerprints. The Relay Hub holds **zero decryption keys** and only forwards ciphertext.

---

### Question 8: Why stop regenerating local TLS certificates on Wi-Fi/DHCP IP changes?
- **Concept**: SAN IP changes vs certificate fingerprint pinning.
- **SNOW Implementation**: Android verifies pinned SHA-256 X.509 certificate fingerprints rather than ephemeral DHCP IP SANs. Regenerating `server.crt`/`server.key` on IP rotation permanently invalidates pinned trust on all paired phones. `ensure_tls_certificate` defaults to `regenerate_if_ip_missing=False`, rotating only when missing, corrupt, or within 30 days of expiry.

---

### Question 9: How does Android protect pairing tokens and pinned fingerprints?
- **SNOW Implementation**: `KeyStoreManager.kt`, `TokenStorage.kt`, and `TlsConfig.kt` (`EncryptedCertPinStorage`) generate a hardware-backed AES-256-GCM key inside `AndroidKeyStore` and store only IV + ciphertext in standard `SharedPreferences` (deliberately avoiding deprecated `EncryptedSharedPreferences`).
- **Why AES-GCM over AES-CBC?** GCM provides authenticated encryption (`AEADBadTagException` on bit tampering) in one pass, avoiding CBC padding-oracle vulnerabilities.

---

### Question 10: Explain `OWNER_MANUAL` vs `AI_MCP`, 5-tier profiles, and single-use owner approvals.
- **Principal Isolation (`src/snow/security/context.py`):** Caller payloads cannot inject `principal`, `trust_tier`, or `is_owner`. Entry points bind the caller identity (`AI_MCP` for MCP/OAuth callers, `OWNER_MANUAL` for owner CLI/Web UI).
- **5-Tier Per-Device Access Profiles (Fail-Closed):** `not_allowed`, `clipboard_only`, `files_only`, `files_and_clipboard`, `full_control` — enforced both on inbound server endpoints (`ws_server.py`, `AndroidPeerMediaServer.kt`) and outbound routing (`router.py`).
- **Canonical Approvals:** Sensitive AI actions (terminal execution, `windows_file_write`, `windows_power_action`, captures, messaging, mutating workflow steps) generate single-use `5-minute` approvals bound to canonical parameter hashes (using recursive sorted-key `canonicalJsonString` on Android so JSON key reordering cannot bypass consent).

---

### Question 11: How does SNOW prevent shell command-chaining attacks and arbitrary remote execution?
- **SNOW Implementation (`terminal.py`, `approval.py`):** Four strict tiers (`READ_ONLY`, `WORKSPACE_SCOPED`, `OWNER_CONFIRMED`, `RESTRICTED_BLOCKED`) block destructive/encoded/registry/credential commands and share `SHELL_CHAIN_RE = re.compile(r"([&|;<>`\r\n]|\$\()")`. Any command containing chaining, redirection, backticks, newlines, or subshells is rejected from `READ_ONLY` and never auto-allowed under `echo` / `write-output`.

---

### Question 12: How are Windows and Android filesystems sandboxed against traversal and Zip-Slip?
- **Windows (`files.py`, `smart_files.py`):** Canonical resolution restricts paths to authorized roots (`Home`, `Desktop`, `Documents`, `Downloads`, plus narrow `~/.snow/transfers`), rejecting `.snow/`, `.key`/`.crt`/`.db`/`.sqlite*`, `Windows`/`System32`, junction/symlink escapes, and reserved DOS names.
- **Android (`AndroidFileHandler.kt`, `AndroidSmartFilesHandler.kt`):** All `AI_MCP` file calls stay strictly inside the user-selected **Transfer Folder (SAF)**. Both platforms' `smart_files` `unzip` engines verify every entry before extraction—blocking Zip-Slip (`..`), encrypted ZIPs, Unix `S_IFLNK` symlinks, `> 500` entries, and `> 250 MiB` uncompressed output—and never auto-delete or silently overwrite existing files.

---

### Question 13: How do multi-step workflows pass data safely between steps without `eval()`?
- **SNOW Implementation (`workflows.py`, `AndroidWorkflowEngine.kt`):** Saved workflows (`1–15` non-recursive steps) use strict dotted regex templates (`${step_id.field}` up to depth `6`), rejecting unclosed `${` markers (`INVALID_TEMPLATE_REF`) and never executing arbitrary code. Mutating steps trigger `PENDING_APPROVAL` checkpoints (`status = PENDING_APPROVAL`) until owner approval resumes execution.

---

### Question 14: How are Android OS background restrictions handled honestly?
- **Doze Mode & App Kills:** `SnowForegroundService` elevates process priority (`connectedDevice`), but deep Doze still suspends idle sockets; `SnowWebSocketClient` and `RelayClient` recover using exponential backoff reconnection rather than claiming permanent background uptime.
- **Clipboard Privacy:** Android 10+ forbids silent background clipboard reads, so reading Android clipboard requires active foreground focus.
- **Notification Filtering (`SnowNotificationListenerService.kt`):** Disabled unless opted in, stores up to `50` notifications in memory only (zero disk writes), and excludes banking, OTP, 2FA/MFA, payment, wallet, password manager, and authenticator apps.
- **Background App Launches:** When backgrounded, app/URL opens post an actionable notification (`ActionNotificationHelper`) instead of illegal background activity launches.

---

### Question 15: Walk through end-to-end transport priority and `v7.1.0` verification metrics.
- **Transport Priority:** `USB ADB (snow usb) -> Mobile Hotspot -> Wi-Fi LAN -> E2E TLS 1.3 Relay` with Make-Before-Break probing and transfer pinning.
- **Live `v7.1.0` Baseline (`master_snow`, `commit a657ad5`):**
  - `1,331` Python `unittest` tests passed (`0` failures)
  - `480` Android unit tests across `71` suites passed (`0` failures, `lintDebug` clean)
  - `snow doctor --json`: `READY` (`70/70` Windows MCP tools verified; `65` native Android MCP tools verified)
  - Core daemon resource usage: `0.225 s` startup, `34.92 MB` RSS, `0.0 %` idle CPU
