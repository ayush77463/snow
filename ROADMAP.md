# SNOW — Roadmap (`v7.1.0` Baseline & Beyond)

> Historical phase-by-phase build logs (Phases 0–30 / Milestones 1–4.7C) are summarized in [CHANGELOG.md](CHANGELOG.md) and archived in [docs/ARCHITECTURE_V2.md](docs/ARCHITECTURE_V2.md), [docs/ARCHITECTURE_V3.md](docs/ARCHITECTURE_V3.md), and [docs/ARCHITECTURE_V4.md](docs/ARCHITECTURE_V4.md).

---

## 1. Shipped (`v7.1.0` — Current Release)

Everything listed here is implemented on `master_snow`, backed by automated tests (`1,331` Python + `480` Android unit tests), and packaged in `packaging/output/`:

- **Transport & Pairing:**
  - Local-first transport orchestration (`USB ADB -> Hotspot -> Wi-Fi LAN -> E2E TLS 1.3 Relay`) with Make-Before-Break probing and transfer pinning.
  - Permanent Ed25519 identities (`SNW-XXXX-XXXX` / `SNW-NET-XXXXXXXX`), zero-PIN QR v2 + 6-digit PIN pairing, cryptographic identity recovery (`SNW-REC-V1` / encrypted backup), and persistent TLS certificates across IP changes.
  - Multi-peer Windows↔Android and Android↔Android mesh hosting plus optional self-hosted Render/Docker Relay Hub (`src/snow/relay/`).
- **MCP & Workflows:**
  - **70** verified MCP tools on Windows (`FastMCP` stdio + OAuth 2.1 Streamable HTTP Gateway on `:8771`) and **65** tools on Android's native endpoint (`AndroidMcpResponder` via `/u/<SNOW_ID>/mcp`), plus MCP read-only resources (`snow://mesh/topology`, `snow://clipboard/recent`, `snow://workflows/catalog`).
  - Persistent declarative multi-step workflows (`1–15` steps, `7` Windows presets, `4` Android presets, `${step_id.field}` piping, `dry_run`, `continue_on_error`, `PENDING_APPROVAL` pause/resume).
- **Productivity & Media:**
  - 15-item shared clipboard ring buffer (`text`, `image`, `file`, Windows `CF_HDROP` `file_bundle`), echo suppression, search/pin/broadcast.
  - Resumable 64 KiB chunked SHA-256 file transfers (up to 16 GiB local / 100 MiB Relay) and SAF-sandboxed `snow_smart_files` (search, duplicates, organize preview/apply, bounded ZIP/UNZIP).
  - Live screen sharing (`Data Saver`, `Balanced` 1080p/12 FPS, `Smooth HD` 1080p/20 FPS locally; `<= 512 KiB` / `<= 5 FPS` over Relay), consent-gated captures, notifications, media/volume/brightness/DND controls, and allowlisted app launching.

---

## 2. Planned Next (`v8.0.0` — Universal Automation & MCP v2)

*Items in this section are planned engineering work — **not yet built** in `v7.1.0`.*

1. **MCP v2 Facade Consolidation (`70 -> ~15` Primitives):**
   - Consolidate the outer AI-facing schema from `70` granular tools into ~`15` action-scoped, device-targeted primitives (reducing LLM context/token overhead and tool-selection confusion) while preserving internal `CapabilityEngine` handlers, 5-tier access profiles, and single-use approval gates unchanged.
2. **Event & Time-Based Workflow Triggers + Conditionals:**
   - Add local scheduled timers, peer-connected triggers, and battery-threshold triggers for saved workflows (strictly declarative capabilities—zero background arbitrary scripts).
   - Add declarative `when` step guards alongside the existing `${step_id.field}` template piping.
3. **MCP Prompts & Full `stdio` Resource Parity:**
   - Expose reusable `@server.prompt` templates for common multi-device routines and register `snow://clipboard/recent` and `snow://workflows/catalog` on local `FastMCP` `stdio` (`src/snow/mcp/server.py`) alongside `RemoteMcpGateway` and `AndroidMcpResponder`.

---

## 3. Future Exploration (Unscheduled)

*Exploratory items with no committed release date:*

- **Cross-Platform Desktop Core:** Porting Windows-specific clipboard (`Win32`/`CF_HDROP`), tray (`ctypes`), screen capture (`BitBlt`), and audio/brightness (`COM`/WMI) layers to Linux and macOS backends.
- **Authenticode-Signed Windows Releases:** Code-signing `SNOW-Setup-*.exe` and `snow.exe` with an Authenticode certificate so SmartScreen accepts fresh installs without warnings.
- **Optional Encrypted Cloud Sync for Configs/Workflows:** Passphrase-encrypted export/restore bundle covering paired device trust metadata, custom workflows, and app allowlists across workstation rebuilds.
