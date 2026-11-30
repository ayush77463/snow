# SNOW Roadmap

> Historical milestones (Phases 0 to 30 and Milestones 1 to 4.7C) are recorded in [CHANGELOG.md](CHANGELOG.md) and archived under [docs/ARCHITECTURE_V2.md](docs/ARCHITECTURE_V2.md), [docs/ARCHITECTURE_V3.md](docs/ARCHITECTURE_V3.md), and [docs/ARCHITECTURE_V4.md](docs/ARCHITECTURE_V4.md).

---

## Shipped (`v7.1.0`)

- Priority transport orchestration (`USB ADB -> Hotspot -> Wi-Fi LAN -> E2E TLS 1.3 Relay`) with Make-Before-Break probing and transfer pinning.
- Permanent Ed25519 identities (`SNW-XXXX-XXXX` / `SNW-NET-XXXXXXXX`), zero-PIN QR v2 + 6-digit PIN pairing, identity recovery (`SNW-REC-V1` / encrypted backup), and TLS certificates that persist across IP changes.
- Windows-to-Android and Android-to-Android mesh hosting plus optional self-hosted Render/Docker Relay Hub (`src/snow/relay/`).
- 70 MCP tools on Windows (`FastMCP` stdio + OAuth 2.1 gateway on `:8771`) and 65 native tools on Android (`AndroidMcpResponder` via `/u/<SNOW_ID>/mcp`), alongside read-only MCP resources (`snow://mesh/topology`, `snow://clipboard/recent`, `snow://workflows/catalog`).
- Persistent multi-step workflows (1 to 15 steps, 7 Windows presets, 4 Android presets) with `${step_id.field}` piping, `dry_run`, `continue_on_error`, and `PENDING_APPROVAL` resume.
- 15-item shared clipboard ring buffer (`text`, `image`, `file`, Windows `CF_HDROP` bundles), resumable SHA-256 HTTPS file transfers, SAF/root-confined `snow_smart_files`, consent-gated captures, 1080p local / 5 FPS Relay screen sharing, media/volume/brightness/DND controls, and allowlisted app launching.

---

## Planned Next (`v8.0.0`: Automation & MCP v2)

None of the items below are built yet in `v7.1.0`:

1. **MCP v2 Facade Consolidation:** Collapse the AI-facing tool schema from 70 tools down to roughly 15 action-scoped, device-targeted primitives so models spend fewer context tokens on tool definitions while keeping internal handlers, 5-tier access profiles, and approval gates intact.
2. **Workflow Triggers & Conditionals:** Add local time schedules, peer-connected hooks, and battery-threshold triggers for saved workflows (using declarative capabilities only, without arbitrary background scripting), plus `when` step guards.
3. **MCP Prompts & Full `stdio` Resource Parity:** Expose reusable `@server.prompt` templates for common cross-device flows and register `snow://clipboard/recent` and `snow://workflows/catalog` on local `FastMCP` `stdio` (`src/snow/mcp/server.py`).

---

## Future Exploration

Unscheduled ideas under consideration:

- Linux and macOS ports for the desktop core (currently Windows-only for desktop capabilities like Win32 clipboard, GDI screen capture, and COM audio/brightness).
- Authenticode code-signing for `SNOW-Setup-*.exe` and `snow.exe` to clear Windows SmartScreen warnings out of the box.
- Passphrase-encrypted export/restore bundles for paired device trust metadata, custom workflows, and app allowlists across workstation rebuilds.
