# SNOW Changelog

All notable changes to the SNOW platform are documented in this file.

---

## [7.1.0] — Final Release (`master_snow`, tag `v7.1.0`)

> Production-ready `v7.1.0` release on branch `master_snow` (`a657ad5`), verified with `1,331` Python tests, `480` Android unit tests across `71` suites, `snow doctor` (`READY`, `70/70` MCP tools), signed Android APK (`versionCode = 6`), Windows installer (`SNOW-Setup-7.1.0.exe`), Web UI hot-swap archive (`snow-web-ui-7.1.0.zip`), and matching `packaging/output/update_manifest.json`.

### Highlights Across Closure Passes & Milestones 4.7A–4.7C
- **70 Verified MCP Tools & 65 Native Android MCP Tools:**
  - Expanded Windows `FastMCP` / `RemoteMcpGateway` catalog from `64` -> `70` tools by adding `snow_workflow_manage`, `snow_smart_files`, `snow_clipboard_search`, `snow_android_notify`, `snow_android_device_controls`, and composite/diagnostic parity (`snow_device_storage_summary`, `snow_windows_network_info`, `snow_android_open_url`, `snow_windows_power_action`).
  - Brought Android's native `AndroidMcpResponder` (`OAuth 2.1` + PKCE `S256` via `/u/<PHONE_SNOW_ID>/mcp`) to **65** tools plus all **3** read-only resources (`snow://mesh/topology`, `snow://clipboard/recent`, `snow://workflows/catalog`), with recursive key-sorted `canonicalJsonString` hashing for deterministic owner approvals.
- **Persistent Workflows & Smart Files:**
  - Added SQLite custom workflow CRUD, dry-run, `${step_id.field}` piping (depth 6), `continue_on_error`, and `PENDING_APPROVAL` resume across **7** Windows presets and **4** Android app-private presets (`AndroidWorkflowEngine`).
  - Added SAF/sandbox-confined `snow_smart_files` across Windows and Android (search, duplicates, organize preview/apply, metadata, and bounded ZIP/UNZIP guarding against Zip-Slip, symlinks, encrypted archives, `> 500` entries, and `> 250 MiB` uncompressed output).
- **1080p High-FPS Screen Sharing & Relay Reliability:**
  - Added selectable screen profiles (`Data Saver` 720p/5 FPS, `Balanced` 1080p/12 FPS default, `Smooth HD` 1080p/20 FPS) up to `1.5 MiB` locally, capped cleanly to `<= 512 KiB` / `<= 5 FPS` / `<= 1280px` over E2E Relay.
  - Stopped rotating pinned TLS certs across DHCP/hotspot IP changes, enabled multiplexed multi-peer E2E Relay tunneling (`ONLINE_RELAYED` support for screenshots/camera captures, files, and Phone↔Phone `:8769` streams), and fixed `SNW-NET-XXXXXXXX` Network ID directory onboarding.
- **Closure Security & Win32 Reliability Hardening (`b033be3` -> `a657ad5`):**
  - Closed shell command-chaining/redirection/subshell bypass (`SHELL_CHAIN_RE`) in `WindowsTerminalExecutor` and `ApprovalPolicyEngine` (`echo` / `write-output` auto-allow).
  - Declared explicit 64-bit-safe `.argtypes` / `.restype` (`ctypes.wintypes`) on Win32 handle/window/input/COM calls (`system.py`, `media.py`).
  - Added `approval_id` forwarding on `snow_windows_file_write` and structured `data` passthrough on MCP error responses (`_format_tool_error`).
  - Escaped single quotes in `src/snow/updater.py` PowerShell `-LiteralPath` commands, reused `snow_icon` for `self._nid.hIcon` in `SnowTrayApp`, rejected blank-host URLs (`MALFORMED_URL`) in `LinkShareHandler.kt`, rejected unclosed `${` workflow templates (`INVALID_TEMPLATE_REF`), and unified 5-second stale submission lock recovery across `PairingFlow.kt`.

---

## [7.0.0] — Pre-Release Milestones (M1 through M4.6)

### Milestone 4.6 — End-to-End Reliability, Multi-Peer Mesh, Always-On Relay, Concurrent Transfers & Device-Aware UI
- **Core Online Stability & Passive Poll Fast-Fail:** Enforced 3-poll `Core Offline` hysteresis, non-blocking passive polls (`passive=True`), and Web/Android listener deduplication.
- **Always-On Hosted Render Relay & Dual-Channel Coexistence:** Enabled Ed25519 Render Relay (`/v1/hub/challenge` -> `/v1/hub/session`) with group resync, `/v1/rendezvous/open`, and non-colliding `mcp_tunnel` / data sockets.
- **Clean 2-Step `SNOW ID -> PIN` Flow & Android↔Android Mesh:** Broadcast `snow_id` in UDP beacons, wired bidirectional `AndroidPeerHostServer` / `AndroidPeerMediaServer`, multi-target screen fan-out, and up to `3` concurrent SHA-256 transfers with fast `DocumentsContract` SAF listings.

### Milestone 4.5 — Final UI/UX Parity, OAuth/Recovery Management & Identity Takeover
- **Canonical Identity & Recovery Takeover:** Unified `SNW-XXXX-XXXX` identity across Windows and Android with `SNW-REC-V1` / encrypted backup recovery and `recovery_takeover` pin/token reset.
- **Streamlined Pairing & OAuth UI:** Live zero-PIN QR v2 pairing, OAuth 2.1 client listing/revocation UI, and `"Transfer Folder"` SAF terminology across Android.

### Milestone 4.4 — Permanent Device Identity & Native Android MCP
- Introduced `identity.py`, `DeviceKeyManager`, `AndroidMcpResponder`, `AndroidOAuthManager`, and expanded the Windows catalog to `60` tools.

### Milestones 1–4.3 (Pairing Security, Universal Clipboard, Branding & Priority Routing)
- **M4.3:** Unified transport orchestration (`USB ADB -> Hotspot -> Wi-Fi LAN -> Remote Relay`) with Make-Before-Break switching.
- **M4.1–M4.2:** Schema v8 (`network_merge_transactions`), resumable transfers up to `16 GiB`, single-instance Core/tray lifecycle, and Web polling optimization.
- **M1–M3:** Token/PIN separation, fail-closed Gradle signing, 15-item 4-format Universal Clipboard (`CF_HDROP`, text, image, file), unified snowflake branding, and Compose Material 3 / Web UI parity.

---

## [5.2.0] — V5 Stage 6C (`50ab0c9`)
- Added any-to-any live screen sharing across LAN/USB/Relay (`54` MCP tools, Schema v7, `228/228` protocol fixtures).

## [5.1.0] — V5 Stage 5–6 (`2b0bcb4`)
- Introduced `SNW-XXXX-XXXX` identity routing, 5-tier permission profiles, direct APK/Web UI updater, and Windows release packaging.

## [5.0.0] — V5 Flagship Compose & Web V5 (`ee8c7cb`)
- Rebuilt Android UI in Jetpack Compose Material 3 alongside the Windows Web UI (`127.0.0.1:8769`) and expanded MCP catalog to `42` tools.

## [4.0.0] — V4 Local Mesh & Cross-Network Federation
- Added `MediaProjection` capture, shared clipboard ring buffer, Win32 tray companion (`snow-tray.exe`), Inno Setup installer, and cross-network federation.

## [3.0.0] — 2026-11-21
- Added consent-gated screen/camera captures, Remote MCP HTTP Gateway (`:8771`), TLS 1.3 Remote Relay (`:8770`), Vanilla Web Dashboard (`:8769`), `snow usb` ADB reverse transport, and `34` dynamic MCP tools.

## [2.0.0] — 2026-11-19
- Added `24`-tool `CapabilityEngine`, `SessionRouter`, `NodeRegistry`, multi-host `snow setup`, and cross-language protocol parity tests.

## [1.0.0] — 2026-11-16
- Initial FastMCP `stdio` server, WSS control channel (`:8765`), authenticated HTTPS file transfer (`:8766`), PIN pairing, and Kotlin Android runtime.
