# SNOW — Synthesized Node Orchestration Wireless (`v7.1.0`)

[![Version](https://img.shields.io/badge/version-7.1.0-blue.svg)](pyproject.toml)
[![Branch](https://img.shields.io/badge/branch-master__snow-informational.svg)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.13-brightgreen.svg)](pyproject.toml)
[![Android](https://img.shields.io/badge/android-API%2026--34-green.svg)](android/README.md)

**SNOW** is a self-hosted, local-first cross-device bridge that links your Windows PC and Android phone over encrypted direct connections or an end-to-end encrypted relay. It exposes explicit, user-authorized device capabilities—files, clipboard, telemetry, notifications, apps, screen sharing, and multi-step workflows—to AI assistants (Claude, ChatGPT Developer Mode, Gemini, Cursor) through the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/).

---

## What Works Today (`v7.1.0`)

| Area | Implemented Capabilities (`v7.1.0`) |
| :--- | :--- |
| **Connectivity** | Priority transport switching (`USB ADB -> Hotspot -> Wi-Fi LAN -> E2E TLS 1.3 Relay`), Make-Before-Break probing, zero-PIN QR v2 & 6-digit PIN pairing, Ed25519 device/network identities (`SNW-XXXX-XXXX` / `SNW-NET-XXXXXXXX`), multi-peer PC↔Phone and Phone↔Phone mesh, and a self-hostable payload-blind Relay Hub (`src/snow/relay/`). |
| **MCP & AI Assistants** | **70** verified tools on Windows (`FastMCP` over `stdio` + Streamable HTTP gateway on `:8771` / `/u/<SNOW_ID>/mcp`), **65** tools on Android's native endpoint (`/u/<PHONE_SNOW_ID>/mcp`), OAuth 2.1 + PKCE (`S256`) with 1-click owner approval, compact JSON responses, and read-only MCP resources (`snow://mesh/topology`, `snow://clipboard/recent`, `snow://workflows/catalog` on gateways/Android; `snow://mesh/topology` on `stdio`). |
| **Productivity** | Shared **15-item** clipboard ring buffer (max 5 pinned, text `<= 64 KiB`, images/files/bundles `<= 15 MiB`, 100 MiB persisted media cap, echo suppression, pin/search/broadcast), scoped Windows & Android SAF file management via `snow_smart_files` (cross-device search, duplicate detection, organize preview/apply, bounded ZIP/UNZIP), and resumable 64 KiB SHA-256 HTTPS file transfers (up to 16 GiB locally; 100 MiB over Relay). |
| **Device Control & Screen Share** | Battery/CPU/RAM/storage/network telemetry, allowlist-only app launching, media/volume/brightness/DND/ringer controls, in-memory notification feed (banking/OTP/authenticator apps excluded), consent-gated screenshots/camera captures, and live screen sharing (`Data Saver` 720p/5 FPS, `Balanced` 1080p/12 FPS default, `Smooth HD` 1080p/20 FPS locally; `<= 512 KiB` / `<= 5 FPS` over Relay). |
| **Workflows** | Persistent multi-step declarative workflows (`1–15` steps; SQLite on Windows with **7** presets, app-private JSON on Android with **4** presets), `dry_run` preview, zero-eval `${step_id.field}` template piping (max depth 6), `continue_on_error`, and single-use `PENDING_APPROVAL` pause/resume checkpoints. |

---

## Quick Start

### 1. Install From Release or Run From Source

**Option A — Prebuilt `v7.1.0` Release Artifacts (Recommended for Users)**
1. Download `SNOW-Setup-7.1.0.exe` and `SNOW-Mobile-7.1.0.apk` from the `v7.1.0` release (local staging builds land in `packaging/output/`).
2. Run `SNOW-Setup-7.1.0.exe` on Windows (installs into `%LOCALAPPDATA%\Programs\SNOW` with no admin rights required) and launch **SNOW** or `snow-tray.exe`.
3. Install `SNOW-Mobile-7.1.0.apk` on Android 8.0+ (or pull it directly from the Windows dashboard via **Install App / QR**).

**Option B — Run From Source (Developers, Windows + Python 3.13)**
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
The local dashboard opens at `http://127.0.0.1:8769`. On Android, build from `android/` with `.\gradlew.bat assembleDebug` (see [android/README.md](android/README.md)).

### 2. Pair Your PC & Android Phone
1. Ensure the PC Core daemon is running (`snow daemon start` or via the Web UI / Tray).
2. Open the **Devices -> Pair** view in the Windows dashboard (`http://127.0.0.1:8769`) or run `snow pair`.
3. Scan the **QR v2** code in the Android app (or enter the target **SNOW ID** `SNW-XXXX-XXXX` / `SNW-NET-XXXXXXXX` and confirm the 6-digit PIN).
4. Set the paired device's access profile (fail-closed options range from `not_allowed` to `full_control`) and choose an Android **Transfer Folder (SAF)** in Android **Settings** for AI file access.

### 3. Connect an AI Assistant
- **Local Desktop AI Clients (`stdio`):** Claude Desktop, Gemini CLI, Google Antigravity, Cursor:
  ```powershell
  snow setup --host all --dry-run
  snow setup --host all
  ```
  Or run `snow mcp` / `snow.exe mcp` manually.
- **Remote / Web AI Clients (Streamable HTTP + OAuth 2.1 PKCE):**
  - Via Windows Gateway tunnel: run `snow expose --provider cloudflared` (or `tailscale`) and connect to `<https-url>/mcp`.
  - Via Relay Hub per-device endpoint: enable **Remote AI Link** in the Web Dashboard or Android Settings and point the client to `<hub-url>/u/<SNOW_ID>/mcp`, then approve the OAuth 2.1 request with one click.

### 4. Optional: Self-Host the Relay Hub
When your devices are on separate networks, run your own payload-blind relay with Docker or [Render](render.yaml):
```powershell
docker build -f src/snow/relay/Dockerfile -t snow-relay .
docker run -d -p 8770:8770 -e SNOW_RELAY_ENABLED=1 -e SNOW_RELAY_SECRET=<strong-secret> snow-relay
```
See [docs/PUBLIC_MCP_HOSTING.md](docs/PUBLIC_MCP_HOSTING.md) and [docs/MCP_HOSTING_GUIDE.md](docs/MCP_HOSTING_GUIDE.md) for reverse-proxy and client setup details.

---

## Known Limitations & Platform Constraints

- **Supported Platforms:** Desktop Core targets **Windows 10/11** (`Python 3.13`); mobile client targets **Android 8.0+** (`minSdk = 26`, `targetSdk = 34`). There is no macOS or Linux desktop core runtime yet (only the standalone Relay Hub container targets Linux/Docker).
- **Installer Signing:** `SNOW-Mobile-7.1.0.apk` is signed with **APK Signature Scheme v2**. `SNOW-Setup-7.1.0.exe` is **not Authenticode-signed** (`NotSigned` in Windows Explorer / `Get-AuthenticodeSignature`); SNOW's updater checks its PE header and matches SHA-256 digests against `packaging/output/update_manifest.json` (generated at build time). Windows SmartScreen may prompt on first launch until you sign the `.exe` with a code-signing certificate.
- **Android OS Restrictions:**
  - Android 10+ blocks silent background clipboard reads; SNOW must be in the foreground to read Android clipboard contents.
  - Background app/URL launches on Android post an actionable notification rather than stealing foreground focus, and camera/screen capture require explicit runtime/MediaProjection consent.
  - Background sockets remain subject to Android Doze and OEM battery savers; SNOW runs a Foreground Service with exponential backoff reconnection, not guaranteed uninterrupted sockets.
- **Relay Caps & Free-Tier Sleep:** Remote Relay transfers are capped at **100 MiB** per file (`SNOW_RELAY_MAX_QUOTA` defaults to 100 MiB/hour rolling quota), and relayed screen share is throttled to **`<= 512 KiB` per frame, `<= 5 FPS`, max 1280px long edge**. If hosted on Render's `free` plan ([render.yaml](render.yaml)), the hub sleeps after idle periods and takes a few seconds to wake on first request.

---

## Verified Snapshot (`v7.1.0` on `master_snow`)

| Check / Metric | Verified Result (`commit a657ad5`) |
| :--- | :--- |
| **Python Test Suite** | `1,331` tests passed (`0` failures, `0` skipped) via `python -m unittest discover -s tests -v` |
| **Android JVM Unit Tests & Lint** | `480` tests across `71` suites passed (`0` failures, `0` skipped); `lintDebug` & `assembleRelease` succeeded |
| **Diagnostics (`snow doctor --json`)** | `READY` — `70/70` MCP tools verified (`v7.1.0`) |
| **Resource Benchmark (`benchmark_phase21_resources.py`)** | Core daemon: `0.225 s` startup, `34.92 MB` RSS, `0.0 %` idle CPU; MCP server: `1.716 s` startup, `65.02 MB` RSS |

---

## Documentation Map

- [ARCHITECTURE.md](ARCHITECTURE.md) — System topology, port map, transport switching, E2E security model, MCP/workflow design, and packaging pipeline.
- [ROADMAP.md](ROADMAP.md) — Shipped `v7.1.0` summary, planned `v8.0.0` MCP v2 / workflow automation, and future unscheduled ideas.
- [CHANGELOG.md](CHANGELOG.md) — Release history from `v1.0.0` through `v7.1.0`.
- [android/README.md](android/README.md) — Android Kotlin/Compose client architecture, permissions, security storage, and Gradle build commands.
- [docs/MCP_HOSTING_GUIDE.md](docs/MCP_HOSTING_GUIDE.md) & [docs/AI_HOST_COMPATIBILITY_MATRIX.md](docs/AI_HOST_COMPATIBILITY_MATRIX.md) — Connecting local and remote AI assistants (`stdio` and Streamable HTTP).
- [docs/PUBLIC_MCP_HOSTING.md](docs/PUBLIC_MCP_HOSTING.md) & [docs/DISTRIBUTION_GUIDE.md](docs/DISTRIBUTION_GUIDE.md) — Self-hosting the gateway/relay and building Windows/Android installers.
- [docs/CONNECTIVITY_TEST_RESULTS.md](docs/CONNECTIVITY_TEST_RESULTS.md) & [docs/VIVA_DEFENSE_GUIDE.md](docs/VIVA_DEFENSE_GUIDE.md) — Physical hardware connectivity records and academic viva reference.
