# SNOW Changelog

All notable changes to the SNOW platform are documented in this file.

---

## [7.1.0] — Milestone 4.7C (`v7.1.0` Release Candidate)

> Release candidate incorporating M4.7A, M4.7B, and M4.7C reliability, 1080p high-FPS screen sharing, transfer/clipboard fixes, 64 MCP tools + Android Native MCP parity, and `SNOW-Setup-7.1.0.exe` / `SNOW-Mobile-7.1.0.apk`.

### Milestone 4.7C — Final Polish, 1080p High-FPS Screen Sharing, Transfer & Clipboard Perfection & 64 MCP Tools
- **M4.7B Audit Fixes & Network ID Onboarding:** Preserved `role` and `endpoints_json` in Schema v8->v9 migrations (plus idempotent `PRAGMA table_info` repair), read `device_snow_id:{device_id}` in `_get_paired_peer_snow_ids()`, enabled remote `desktop_exec`/`windows_lock_screen` relay dispatch, and added `SNW-NET-XXXXXXXX` Network ID resolution in `/v1/directory/resolve/{id}` (`200` member list / `403` PIN trigger).
- **1080p @ 12–20 FPS Screen Sharing, Privacy ACLs & Phone<->Phone Viewer:** Added `DATA_SAVER` (720p/5fps), `BALANCED` (1080p/12fps default), and `SMOOTH_HD` (1080p/20fps) profiles with relay auto-cap (`720p/<=5fps/<=512 KiB`), per-target `Channel.CONFLATED` non-blocking fan-out in `LiveScreenStreamHandler`, bounded 16-thread executor + `authedDeviceId` ACLs + owner stop (`403`) + 15s stale session expiry on `AndroidPeerMediaServer` (`1.5 MiB` local frame cap) and `SnowHttpTransferServer`, adaptive `65ms`/`200ms` Web viewer polling, and Phone<->Phone `:8769` stream aggregation independent of Home dropdown.
- **File Transfers & Reliable Folder Picker:** Eliminated duplicate outbound PC copies into `pc_transfer_dir`, replaced two-pass Web transfer progress jumps with one monotonic `Staging on PC (0-15%) -> Delivering to <Device> (15-99%) -> Completed (100%)` timeline, upgraded `pick_folder_dialog_win32` to topmost STA Windows folder dialog (`120000ms` Web timeout), and strengthened Android<->Android relay fallback.
- **Universal Clipboard & UI/Installer Polish:** Guaranteed non-empty `canonical_sha256` persistence and pre-write recording to eliminate Win+V image duplicates, decoupled Android<->Android clipboard broadcast across all connected peers, aligned Android `Tools -> Apps` `Refresh` button in `SnowSectionHeader`, added Win32 single-instance mutex to `SnowTrayApp`, and added `PrepareToInstall` daemon/tray stop hook in `snow_setup.iss`.
- **64 FastMCP Tools & Full Android Native MCP Parity:** Added `snow_device_storage_summary`, `snow_windows_network_info`, `snow_android_open_url`, and `snow_windows_power_action` (`requires_approval=True` for `AI_MCP`), plus 22 tools (`18` parity + `4` new) in `AndroidMcpResponder`.

---

## [7.0.0] — Pre-Release Candidate (Milestones 1 through 4.6)

> Local pre-release build prepared for physical owner verification (Lenovo V15 + Realme P4 + Render Hub) prior to final `v7.0.0` release tagging.

### Milestone 4.6 — End-to-End Reliability, Multi-Peer Mesh, Always-On Relay, Concurrent Transfers & Device-Aware UI
- **Core Online Stability & Passive Poll Fast-Fail:** Raised Web UI `is_ipc_ready` probe timeout (`1.0s`) with recent-IPC activity tracking, enforced 3 consecutive failed `/api/status` polls before displaying `Core Offline`, skipped `/api/notifications` when no remote Android device is connected, deduplicated screen-share listeners, and added `passive=True` fast-fail so idle background status polls skip multi-second wake/relay retries.
- **Always-On Hosted Render Relay & Dual-Channel Coexistence:** Enabled Hosted Render Relay by default on Windows and Android (`PREF_KEY_REMOTE_RELAY_ENABLED` / `remote_relay_enabled`), authenticated peers via per-device Ed25519 (`/v1/hub/challenge` -> `/v1/hub/session`), mapped shared-network `auth_kind="device"` peers to their shared `network_id` group with reactive resync on pair/merge, enabled standalone `/v1/rendezvous/open` slots for Android peer hosts, and separated concurrent `mcp_tunnel` and data-plane WebSockets per device without `4009` fencing.
- **Clean 2-Step `SNOW ID -> PIN` Flow:** Broadcast canonical Ed25519 `snow_id` in UDP discovery beacons, resolved `SNOW ID` across Paired DB -> LAN discovery -> Render Hub directory, removed manual QR JSON paste & upfront PIN accordions, and implemented inline 2-step `SNOW ID -> PIN` resolution with structured remaining-attempt errors.
- **Bidirectional Android<->Android Mesh & Multi-Target Screen Fan-Out:** Wired `AndroidPeerHostServer`/`AndroidPeerHostManager` peer authentication/disconnect lifecycle and `peerCount`, unified outbound/inbound/relay session tracking (`connectedPeerSessions`) for Android<->Android tools & clipboard sync, added authenticated `/api/v1/screen/status` on `AndroidPeerMediaServer`, and upgraded `LiveScreenStreamHandler` to fan out JPEG frames concurrently across multiple selected `ScreenTargetEndpoint` targets independent of Home selection.
- **Concurrent Transfers, Fast SAF & Permission Alignment:** Supported up to `3` concurrent file transfers plus queueing across Web (`activeTransfers`) and Android (`activeTransfers`, per-ID `cancelledIds` without cross-transfer cancel collisions), switched SAF directory listing to fast `ContentResolver.query(DocumentsContract.buildChildDocumentsUriUsingTree(...))`, scoped `Environment.isExternalStorageManager()` (`MANAGE_EXTERNAL_STORAGE`) + `SYSTEM_ALERT_WINDOW` (`Background Run`) to `OWNER_MANUAL` / Android UI while keeping `AI_MCP` sandboxed to the Transfer Folder, adapted Home/Tools controls per connected target (`This PC`, remote Windows PC, Android Peer), and refined Settings to a single header Remote AI Link toggle and 4-row Permissions card (`Notification Sync`, `File Access`, `Transfer Folder`, `Background Run`).

### Milestone 4.5 — Final UI/UX Parity, OAuth/Recovery Management & M4.4 Audit Fixes
- **Canonical Identity & Recovery Takeover:** Unified permanent Ed25519 `SNW-XXXX-XXXX` identity across Core IPC, Web UI, Relay, and Android with legacy UUID-seeded alias resolution; wired `EncryptedCertPinStorage.clearAllPinnedFingerprints()` into `DeviceKeyManager.clearPeerTrustAndOAuthOnRecovery()` with explicit failure propagation (`DeviceRecoveryTrustResetException`); fixed Web recovery gateway reference (`_mcp_gateway_instance`) to trigger `recovery_takeover=True` Render Hub reconnection when active/enabled.
- **Cryptographic Identity Recovery & OAuth Client Revocation:** Added Web UI & backend endpoints for `SNW-REC-V1` key reveal (no auto-copy, cleared on modal close/hide/unload), passphrase-encrypted backup download/restore with explicit trust-reset confirmation, and OAuth 2.1 client listing & single-click revocation (`GET /api/mcp/oauth/clients`, `POST /api/mcp/oauth/clients/revoke`).
- **Streamlined Pairing & AI/Settings UX Parity:** Displayed live zero-PIN QR v2 immediately on Windows & Android with optional 6-digit countdown PIN and pasteable QR v2 JSON validation (`/api/pair/qr/validate`, `/api/pair/qr/accept`); removed prominent Cross-Network Federation cards while preserving Merge vs Keep Separate conflict dialogs; consolidated AI & Settings to a 3-card AI grid (Claude Desktop, ChatGPT Desktop, Gemini & Antigravity), top-level Remote AI Link toggle + URL + Copy + Show QR, top-level Authorized AI Clients, and collapsed Advanced Settings; replaced user-facing `"SAF"` wording across Android UI with `"Transfer Folder"`.

### Milestone 4.4 — Permanent Device Identity, Per-Device Remote MCP & Native Android MCP (`f2fba90`)
- **Permanent Per-Device Ed25519 Identity:** Introduced `identity.py` and Android `DeviceKeyManager` deriving stable per-device `SNW-XXXX-XXXX` identifiers, recovery key export/restore, and authenticated Render Hub device challenge signatures.
- **Native Standalone Android MCP & OAuth 2.1:** Added `AndroidMcpResponder`, `AndroidOAuthManager`, `AndroidRemoteMcpController`, and `AndroidMcpRelayForwarder` so phones host independent `/u/<SNW-...>/mcp` endpoints directly through the Render Hub without requiring an online Windows PC.
- **60-Tool Catalog & Network-Wide Routing:** Added `snow_android_file_read`, `snow_android_file_write`, `snow_android_file_search`, `snow_android_device_info`, `snow_android_audio_status`, and `snow_android_clipboard_get`, bringing the FastMCP catalog to `60` tools.

### Milestone 4.3 — Intelligent Transport Orchestration (`a11647f`)
- **Priority Transport Model:** Standardized priority `USB -> Hotspot -> Wi-Fi LAN -> Remote Relay` across Python `TransportType`/`SessionRouter` and Android `TransportOrchestrator`, with make-before-break connection switching, bidirectional USB ADB tunneling, and verified active transfer-socket classification.

### Milestone 4.2 — Universal Pairing, Network Formation & Peer Streaming (`5b7d8d7`)
- **SQLite Schema v8 & Mutual Network Merge:** Upgraded schema to version 8 (`network_merge_transactions`), implemented QR v2 PIN/rendezvous negotiation, Mutual Network Merge vs Keep Separate conflict resolution, M4.1 carry-forward fixes, and Android-to-Android peer streaming/hosting.

### Milestone 4.1 — Reliability, Lifecycle & 16 GiB Large-Transfer Hardening (`50a0000`)
- **Core/Tray Single-Instance Lifecycle & Polling Stability:** Hardened Windows daemon PID/lock ownership, tray event-loop reuse, and Web UI visibility-aware polling backoff (verified in headless Chromium CDP).
- **Streaming Transfers & Clipboard Integrity:** Expanded resumable SHA-256 HTTPS transfers up to `16 GiB` (`MAX_SUPPORTED_TRANSFER_SIZE`), added WebSocket connection generation fencing (`M41Unit3WebSocketGenerationTest`), canonical image digest deduplication, and SAF permission recovery.

### Milestone 3B — Multi-Device Trust, Web UI & Play Protect Stabilization (`6f42a2e`)
- Stabilized multi-device trust isolation, remote relay tunnel controls, Google Play Protect metadata posture, and pre-M4 regression coverage.

### Milestone 1 — Pairing, Security, Revocation & Android Trust (`d46579c`)
- **Authoritative QR Pairing & Token/PIN Separation:** Separated short-lived pairing PIN entry from long-lived token authentication and enforced canonical identity matching.
- **Authenticated SNOW ID Directory:** Secured directory resolution for `SNW-XXXX-XXXX` endpoints.
- **Fail-Closed Relay Secret Handling:** Removed permissive fallbacks for relay/tunnel credentials.
- **Consolidated Idempotent Device Removal:** Unified revoke/unpair paths across Core, SQLite, Web UI, and Android.
- **Android Trust & Release Hardening:** Separated Trust Tier vs 5-tier permission profile handling, added Share Code authority/capability guards (`evaluateShareCodeEligibility`), replaced direct ignore-battery-optimization prompts with safe settings routing, and enforced fail-closed Gradle release signing.

### Milestone 2 — Universal Clipboard (`f361813`)
- **Persistent 15-Item Multi-Format Queue:** Thread-safe SQLite Schema v7 clipboard history supporting `text`, `image`, `file`, and `file_bundle` (up to 5 pinned items, 100 MiB persisted-media budget).
- **Windows & Android Capture/Apply Parity:** Added Windows `CF_HDROP` capture/apply, zero-echo deduplication, durable per-device acknowledgements, Android text/image system clipboard apply, and SAF-backed file/bundle delivery over resumable SHA-256 HTTPS (`:8766`).
- **Cross-Process Web Image Previews:** Routed authenticated Web UI clipboard thumbnail/image previews cleanly through Core loopback IPC (`127.0.0.1:8767`).

### Milestone 3A — Product Completion, UI/UX Polish, Branding & Packaging (`7.0.0`, `versionCode = 5`)
- **Universal Branding Regeneration:** Generated clean snowflake assets from `design/snow.png` for Windows `.ico`, Web UI PNG/ICO, and Android drawable/mipmap adaptive launchers; restored root `snow.png`.
- **Windows Web UI Refinement:** Reordered sidebar navigation (`Home -> Clipboard -> Files & Apps -> Devices -> AI & Settings`), refined `Devices` and `AI & Settings` layouts (`Handled automatically` Remote Access), preserved `8fr 4fr` desktop grid for Files & Apps down to `1280x720`, unified `.qr-surface` offline/active contrast, implemented 15-item 4-type Universal Clipboard UI, simplified Render-default Remote AI controls, and added async loading feedback.
- **Android Compose UI Refinement:** Reordered bottom tabs (`Home -> Tools -> Devices -> Settings`) with accessibility semantics, added bidirectional `HorizontalPager` + pill sync in `ToolsScreen` with state retention, replaced off-theme dark `#0F172A` / `#64748B` terminal colors with WCAG AA SNOW semantic tokens, and wired async loading/failure-recovery guards.
- **Verified Dead-File Cleanup:** Removed obsolete legacy XML layouts/drawables, Fragment/ViewModel screens, and scratch/deprecated helper scripts after repo-wide reference checks and unit test migration.
- **Dynamic Versioning & Documentation Alignment:** Promoted version to `7.0.0` / Android `versionCode = 5`, removed the hardcoded version code ceiling in `handle_app_update_info`, fixed `CoreConfig.from_env().version` and `snow_setup.iss` URL, and synchronized docs.

---

## [5.2.0] — V5 Stage 6C (`50ab0c9`)
- Added universal any-to-any live screen sharing across LAN/USB/Relay (`Screen` tab & Web viewer).
- Implemented battery, RAM, and data optimizations and Render Hub default discovery.
- Expanded FastMCP catalog to 54 tools, SQLite Schema v7, and `228/228` wire protocol parity fixtures.

## [5.1.0] — V5 Stage 5–6 (`2b0bcb4`, `a815a4e`)
- Introduced canonical `SNW-XXXX-XXXX` identity routing, 5-tier fail-closed permission profiles (`full_control`, `files_and_clipboard`, `files_only`, `clipboard_only`, `not_allowed`), direct signed APK/Web UI updater, and Windows release packaging pipeline.

## [5.0.0] — V5 Flagship Compose & Web V5 (`ee8c7cb`, `dcfd2e7`, `395bf96`)
- Rebuilt Android UI in Jetpack Compose Material 3 (`SnowTheme` Dark/Light) alongside the Windows Web V5 UI (`127.0.0.1:8769`) and expanded MCP catalog to 42 tools.

## [4.0.0] — V4 Local Mesh & Cross-Network Federation (Phases 26–30)
- Added `MediaProjection` screen capture, shared clipboard ring buffer, allowlisted app launcher, Win32 tray companion (`snow-tray.exe`), Inno Setup installer, and non-transitive Cross-Network Federation with 9-digit PINs and Emergency Kill Switch.

---

## [3.0.0] — 2026-11-21 (Phase 25 Release)

### Added
- **Multi-Step Composite Workflows (Phase 24 & 25):**
  - Added 4 pre-packaged consumer workflows: `device_health_snapshot`, `pc_screenshot`, `capture_pc_to_phone`, and `share_clipboard_and_notify`.
  - Structured Glacier/Obsidian consumer cards in the Web Dashboard (`#workflow-summary-card`) with side-by-side device metrics, authenticated capture previews, and collapsible technical JSON details.
  - Partial failure detection and graceful handling when paired peer nodes are offline.
- **Consent-Gated Screen & Camera Capture (Phase 24):**
  - Interactive approval user experience for `SecurityPrincipal.AI_MCP`, strictly resolvable only by `ExecutionPrincipal.OWNER_MANUAL`.
  - Android `MediaProjection` token lifecycle with system confirmation dialogs.
  - Native Windows desktop screenshot capture via Win32 GDI.
  - Out-of-band HTTPS capture preview (`http://127.0.0.1:8769/api/captures/<file_name>`) exposed on Web Dashboard port 8769, while full authenticated image/file transfer bytes are served through the transfer service on port 8766.
- **Remote MCP Streamable HTTP Gateway (Phase 23):**
  - OAuth 2.1 authorization code flow with mandatory PKCE (RFC 7636).
  - Streamable HTTP endpoint (`/mcp`) with Bearer token authentication on port 8771.
  - Token-bucket rate limiting and loopback redirect URI validation.
- **3-Plane Remote Relay (Phase 22):**
  - TLS 1.3 MemoryBIO encrypted WebSocket relay server on port 8770.
  - Tokenized message routing across presence, control, and transfer planes.
  - Rolling hourly transfer quota enforcement (100 MB default) and max frame size limits.
- **Zero-CDN Vanilla Web Dashboard (Phase 21):**
  - Local-only web dashboard on `http://127.0.0.1:8769` replacing legacy Textual TUI.
  - Complete device trust management (`OWNER` vs `PEER` tiers), QR code pairing, and live system status.
- **Zero-Data USB Transport (Phase 20):**
  - Automatic ADB reverse port forwarding (`snow usb`) for environments with restrictive Wi-Fi or AP isolation.
- **Ticket-Based Transfer & Hardening (Phase 19):**
  - Cryptographic single-use transfer tickets for file transfers.
  - Strict 64 KiB WebSocket control frame boundary enforcement.
- **Dynamic 34-Tool Capability Catalog Expansion:**
  - Expanded tool catalog from V2's 24 baseline static tools to V3's dynamic 34-tool capability registry with strict schema metadata.
- **Packaging & Low-Spec Empirical Benchmarking (Phase 25):**
  - Updated console entry points: `snow`, `snow-mcp`, `snow-relay`.
  - Verified low-spec footprint on Lenovo V15 across full process trees and live protocol readiness (< 85 MB RSS per process, idle CPU 0.0%).

### Changed
- Promoted version from `2.0.0` to `3.0.0` across `pyproject.toml`, `snow.__init__`, and `snow.cli`.
- Replaced Textual TUI with responsive, local-first Web Dashboard.
- Quarantined experimental Android-to-Android mesh (`AndroidPeerHostManager.IS_QUARANTINED = true`) pending physical verification.

---

## [2.0.0] — 2026-11-19 (Phase 18 Release)

### Added
- 24-tool baseline Capability Engine (`CapabilityRegistry`, `CapabilityEngine`).
- Centralized `SessionRouter` for routing requests across LAN, USB, and peer nodes.
- Device discovery and topology management (`NodeRegistry`).
- Unified host onboarding CLI (`snow setup`, `snow doctor`, `snow devices`).
- Cross-language wire protocol parity suite (228 automated JSON fixtures).

---

## [1.0.0] — 2026-11-16 (Phase 11 Release)

### Added
- Standard Model Context Protocol (MCP) stdio server implementation.
- Encrypted WebSocket control channel (port 8765) with pinned self-signed TLS certificates.
- Authenticated HTTPS out-of-band file transfer server (port 8766).
- Android Kotlin mobile runtime with background WebSocket client.
- Initial PIN/QR device pairing flow with SQLite device persistence.
