# SNOW (`v7.1.4`)

[![Version](https://img.shields.io/badge/version-7.1.4-blue.svg)](pyproject.toml)
[![Branch](https://img.shields.io/badge/branch-master__snow-informational.svg)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.13-brightgreen.svg)](pyproject.toml)
[![Android](https://img.shields.io/badge/android-API%2026--34-green.svg)](android/README.md)

SNOW (Synthesized Node Orchestration Wireless) is a self-hosted, local-first bridge that connects a Windows PC and an Android phone over encrypted direct links or an end-to-end encrypted relay. It exposes user-authorized device capabilities (files, clipboard, telemetry, notifications, apps, screen sharing, and workflows) to AI assistants such as Claude, ChatGPT Developer Mode, Gemini, and Cursor over the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/).

---

## What Works Today

### Connectivity
- Priority transport switching follows USB ADB, Mobile Hotspot, Wi-Fi LAN, and finally E2E TLS 1.3 Remote Relay, with Make-Before-Break probing and transfer pinning.
- Pairing supports zero-PIN QR v2 codes or 2-step SNOW ID (`SNW-XXXX-XXXX` / `SNW-NET-XXXXXXXX`) with a 6-digit PIN, backed by persistent Ed25519 keys and SHA-256 TLS certificate pinning.
- Multi-peer support covers symmetric Windows-to-Windows PC, Windows-to-Android, and Android-to-Android mesh sessions under a single Network Head, plus an optional payload-blind Relay Hub you can self-host (`src/snow/relay/`).

### MCP & AI Assistants
- Windows exposes 70 MCP tools through local `FastMCP` (`stdio`) and a local Streamable HTTP gateway (`:8771`, `/mcp` or `/u/<SNOW_ID>/mcp`) with OAuth 2.1 PKCE (`S256`) and 1-click owner approval.
- Android hosts a native Streamable HTTP endpoint (`/u/<PHONE_SNOW_ID>/mcp`, 65 tools) routed through the Relay Hub so phones stay reachable even when the PC is offline.
- Read-only MCP resources cover `snow://mesh/topology` everywhere (`stdio`, Windows gateway, Android) plus `snow://clipboard/recent` and `snow://workflows/catalog` on the Windows gateway and Android.

### Files & Clipboard
- The shared clipboard ring buffer holds 15 items (up to 5 pinned) across text, images, files, and Windows `CF_HDROP` bundles with echo suppression, search, and manual broadcast.
- `snow_smart_files` runs cross-device search, duplicate detection, organize preview/apply, metadata checks, and bounded ZIP/UNZIP inside Windows allowed roots and Android's selected Transfer Folder (SAF).
- Direct HTTPS transfers stream 64 KiB resumable chunks with SHA-256 verification.

### Screen Share & Device Control
- Telemetry and controls cover battery, CPU, RAM, storage, network state, allowlisted app launching, media playback, volume, brightness, DND/ringer mode, and an in-memory notification feed (with banking/OTP/authenticator filtering).
- Screen and camera captures require explicit consent, and live screen sharing supports Data Saver (720p/5 FPS), Balanced (1080p/12 FPS default), and Smooth HD (1080p/20 FPS) profiles.

### Workflows
- Declarative multi-step workflows (1 to 15 non-recursive steps) persist in SQLite on Windows (7 built-in presets) and app-private JSON on Android (4 built-in presets).
- Features include `dry_run` preview, dotted `${step_id.field}` parameter piping, `continue_on_error`, and single-use `PENDING_APPROVAL` pause/resume checkpoints.

---

## Quick Start

### 1. Install or Run From Source

**Option A: Release installers**
1. Download `SNOW-Setup-7.1.4.exe` and `SNOW-Mobile-7.1.4.apk` from the `v7.1.4` release (local builds go to `packaging/output/`).
2. Run `SNOW-Setup-7.1.4.exe` on Windows (installs per-user under `%LOCALAPPDATA%\Programs\SNOW`, no admin rights needed) and start SNOW or `snow-tray.exe`.
3. Install `SNOW-Mobile-7.1.4.apk` on Android 8.0+ or download it over LAN from the Windows dashboard's APK QR flow.

**Option B: Run from source (Windows + Python 3.13)**
```powershell
git clone https://github.com/ayush77463/snow.git
cd snow
git checkout master_snow

py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .

.\.venv\Scripts\python.exe -m snow doctor
.\.venv\Scripts\python.exe -m snow daemon start
.\.venv\Scripts\python.exe -m snow web
```
The dashboard opens at `http://127.0.0.1:8769`. See [android/README.md](android/README.md) to build the Android app from `android/`.

### 2. Pair Your PC and Phone
1. Start the Windows Core daemon (`snow daemon start` or via the Web UI / Tray).
2. Open **Devices** in the Web Dashboard (`http://127.0.0.1:8769`) or run `snow pair`.
3. Scan the QR v2 code from the Android app, or enter your `SNW-XXXX-XXXX` / `SNW-NET-XXXXXXXX` ID and confirm the 6-digit PIN.
4. Pick a device access profile (ranging from `not_allowed` to `full_control`) and choose an Android **Transfer Folder** in Android Settings for AI file tools.

### 3. Connect an AI Assistant
- Local desktop clients (Claude Desktop, Gemini CLI, Google Antigravity, Cursor) use `stdio`:
  ```powershell
  snow setup --host all --dry-run
  snow setup --host all
  ```
- Remote or web MCP clients connect over HTTPS + OAuth 2.1 PKCE using `snow expose --provider cloudflared` (`<https-url>/mcp`) or by enabling **Remote AI Link** in the Web Dashboard / Android Settings (`<hub-url>/u/<SNOW_ID>/mcp`).

### 4. Optional: Self-Host the Relay Hub
If your PC and phone need to talk across separate networks, run the payload-blind relay container with Docker or [render.yaml](render.yaml):
```powershell
docker build -f src/snow/relay/Dockerfile -t snow-relay .
docker run -d -p 8770:8770 -e SNOW_RELAY_ENABLED=1 -e SNOW_RELAY_SECRET=<strong-secret> snow-relay
```
See [docs/PUBLIC_MCP_HOSTING.md](docs/PUBLIC_MCP_HOSTING.md) and [docs/MCP_HOSTING_GUIDE.md](docs/MCP_HOSTING_GUIDE.md) for deployment and AI client configuration details.

---

## Known Limitations

- Desktop Core only supports Windows 10/11 on Python 3.13 right now; the mobile app targets Android 8.0+ (`minSdk 26`, `targetSdk 34`). There is no macOS or Linux desktop core yet, though the Relay Hub container runs on Linux/Docker.
- `SNOW-Mobile-7.1.4.apk` is signed with APK Signature Scheme v2, whereas `SNOW-Setup-7.1.4.exe` is currently unsigned (`NotSigned` for Authenticode) and checked by PE header + SHA-256 in SNOW's updater. Windows SmartScreen will prompt until the installer is signed with a code-signing certificate.
- Android OS policies still apply: clipboard reads require SNOW to be in the foreground, camera and screen sharing require explicit user/MediaProjection prompts, background app/URL launches post a notification instead of stealing focus, and deep Doze can pause idle sockets until reconnect backoff runs.
- Over the Remote Relay, files are capped at 100 MiB (100 MiB/hour default rolling quota) and live screen sharing is throttled to 512 KiB/frame at up to 5 FPS (1280px max edge). Render's free plan sleeps when idle and wakes on the first incoming request.

---

## Tests & Footprint

- Python unit & integration tests: `1,331` passed (`0` failures, `0` skipped) via `python -m unittest discover -s tests -v`.
- Android JVM unit tests: `480` passed across `71` suites (`0` failures, `0` skipped); `lintDebug` and `assembleRelease` pass cleanly.
- `snow doctor --json`: `READY`, verifying `70/70` MCP tools.
- Resource benchmark (`scripts/benchmark_phase21_resources.py`): Core daemon `0.225 s` startup, `34.92 MB` RSS, `0.0 %` idle CPU; MCP server `1.716 s` startup, `65.02 MB` RSS.

---

## Documentation Map

- [ARCHITECTURE.md](ARCHITECTURE.md): system topology, port map, Device Protocol v1 wire format, firewall setup, security model, and packaging.
- [ROADMAP.md](ROADMAP.md): what shipped in `v7.1.0`, what is planned for `v8.0.0`, and longer-term ideas.
- [CHANGELOG.md](CHANGELOG.md): release notes from `v1.0.0` to `v7.1.0`.
- [android/README.md](android/README.md): Android package layout, storage/OS notes, and Gradle build commands.
- [docs/MCP_HOSTING_GUIDE.md](docs/MCP_HOSTING_GUIDE.md) and [docs/AI_HOST_COMPATIBILITY_MATRIX.md](docs/AI_HOST_COMPATIBILITY_MATRIX.md): client setup and compatibility.
- [docs/PUBLIC_MCP_HOSTING.md](docs/PUBLIC_MCP_HOSTING.md) and [docs/DISTRIBUTION_GUIDE.md](docs/DISTRIBUTION_GUIDE.md): relay/VPS hosting and release packaging.
- [docs/CONNECTIVITY_TEST_RESULTS.md](docs/CONNECTIVITY_TEST_RESULTS.md) and [docs/VIVA_DEFENSE_GUIDE.md](docs/VIVA_DEFENSE_GUIDE.md): physical hardware test logs and capstone Q&A.
