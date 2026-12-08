# SNOW Distribution, Packaging & Onboarding Guide

Applies to `v7.1.4` on branch `master_snow` (Android `versionCode = 10`).

---

## Build Pipeline

`packaging/windows/build_release.py` coordinates standalone packaging:

1. PyInstaller (`packaging/windows/snow.spec`) builds `dist/snow/` (`snow.exe`, `snow-tray.exe`, Web UI static assets, and runtime dependencies).
2. Inno Setup 6 (`packaging/windows/snow_setup.iss`) compiles `packaging/output/SNOW-Setup-7.1.4.exe` for per-user installation under `%LOCALAPPDATA%\Programs\SNOW` (stops running `snow-tray.exe` / daemon processes in `PrepareToInstall`).
3. Release APK sync copies `android/app/build/outputs/apk/release/app-release.apk` to `packaging/output/SNOW-Mobile-7.1.4.apk`.
4. Web UI packager archives static assets (`index.html`, `app.js`, `app.css`, `tokens.css`, `theme-init.js`) into `packaging/output/snow-web-ui-7.1.4.zip` for hot-swap updates in `~/.snow/web_override`.
5. `update_manifest.json` records `version`, download URLs, `size_bytes`, and `sha256` checksums for `desktop`, `web_ui`, and `android`.

```powershell
# 1. Build signed Android APK (from android/)
Push-Location android
.\gradlew.bat assembleRelease --no-daemon --console=plain
Pop-Location

# 2. Optional dry-run check
.\.venv\Scripts\python.exe packaging\windows\build_release.py --dry-run

# 3. Full release build
.\.venv\Scripts\python.exe packaging\windows\build_release.py
```

`SNOW-Mobile-7.1.4.apk` is signed with APK Signature Scheme v2 using `android/keystore.properties` or `SNOW_KEYSTORE_*` environment variables. `SNOW-Setup-7.1.4.exe` is currently unsigned for Authenticode (`NotSigned`), so `src/snow/updater.py` validates it via PE header checks and SHA-256 matching against `update_manifest.json`.

---

## Windows System Tray (`snow-tray.exe`)

- Pure Python `ctypes` tray app (`src/snow/tray/app.py`) using a single-instance Win32 mutex.
- Shows live daemon readiness in the tooltip (`Running` vs `Stopped`), opens `http://127.0.0.1:8769`, launches pairing, starts/stops the Core daemon, toggles `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` autostart, and cleans up autostart entries on uninstall.
- Supports `snow tray --headless --no-auto-start` for automated test runs.

---

## Local APK Delivery

Phones on the same network can install the APK directly over LAN:
- **Web Dashboard (`:8769`):** `GET /api/app/apk-info` creates a short-lived token and QR SVG pointing to `/api/app/download-apk?token=...` (or `/api/install/android-apk`).
- **HTTPS Transfer Server (`:8766`):** `GET /api/v1/app/apk` serves the staged APK with `.apk` extension and canonical path-containment checks (`SNOW_ANDROID_APK_PATH` override supported).

---

## Onboarding & Account Discovery

- First-run Web Dashboard setup configures the network namespace (`SNW-NET-XXXXXXXX`), shows zero-PIN QR v2 + optional 6-digit PIN + `SNOW ID` pairing, and surfaces `snow setup` / Remote AI Link links.
- Optional OIDC account discovery (`src/snow/network/account_discovery.py`) stays disabled by default (`RS256` / `ES256`, rejects `none` alg, validates `exp`/`nbf`/`iss`/`aud`/`sub`) and never bypasses TLS fingerprint pinning or pairing.
