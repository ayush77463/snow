# SNOW — Distribution, Packaging & Onboarding Guide (`v7.1.0`)

**Branch:** `master_snow` (`a657ad5`)<br/>
**Release Version:** `7.1.0` (Android `versionCode = 6`)

---

## 1. Distribution Pipeline Overview

```text
                       `packaging/windows/build_release.py`
                                         |
   +-------------------+-----------------+-----------------+-------------------+
   v                   v                 v                 v                   v
`dist/snow/`    `SNOW-Setup-7.1.0.exe` `SNOW-Mobile-7.1.0.apk` `snow-web-ui-7.1.0.zip` `update_manifest.json`
PyInstaller    Inno Setup 6 user-scope Signed Release APK    Web UI OTA asset zip    Sizes + SHA-256
(`snow.exe`,   (`%LOCALAPPDATA%\       (APK Signature         (atomic rollback in    digests
 `snow-tray`)   Programs\SNOW`)         Scheme v2)             `~/.snow/web_override`)
```

---

## 2. Building Windows & Web UI Release Artifacts

Build the release APK first (or ensure `android/app/build/outputs/apk/release/app-release.apk` is up to date), then run the release builder with Python 3.13:

```powershell
# 1. Build signed Android APK (from android/)
Push-Location android
.\gradlew.bat assembleRelease --no-daemon --console=plain
Pop-Location

# 2. Optional dry-run check
.\.venv\Scripts\python.exe packaging\windows\build_release.py --dry-run

# 3. Full release build (PyInstaller + Inno Setup + APK sync + Web UI zip + manifest)
.\.venv\Scripts\python.exe packaging\windows\build_release.py
```

Outputs land in `packaging/output/`:
- **`SNOW-Setup-7.1.0.exe`:** Per-user Inno Setup 6 installer targeting `%LOCALAPPDATA%\Programs\SNOW` (stops running `snow-tray.exe` / daemon processes cleanly via `PrepareToInstall`). *Honest status:* currently **not Authenticode-signed** (`NotSigned`); `src/snow/updater.py` verifies its PE header and matches SHA-256 against `update_manifest.json`.
- **`SNOW-Mobile-7.1.0.apk`:** Copied from signed `app-release.apk` (APK Signature Scheme v2). Fail-closed signing reads `android/keystore.properties` or `SNOW_KEYSTORE_PATH` / `SNOW_KEYSTORE_PASSWORD` / `SNOW_KEYSTORE_ALIAS` / `SNOW_KEY_PASSWORD`.
- **`snow-web-ui-7.1.0.zip`:** Static assets (`index.html`, `app.js`, `app.css`, `tokens.css`, `theme-init.js`) validated against extension allowlists for atomic hot-swap updates.
- **`update_manifest.json`:** Records `version`, download URLs, `size_bytes`, and `sha256` digests for `desktop`, `web_ui`, and `android`.

---

## 3. Win32 System Tray Companion (`snow-tray.exe`)

- Pure Python `ctypes` notification tray app (`src/snow/tray/app.py`) enforcing a single-instance Win32 mutex and sharing resources cleanly (`snow_icon`).
- Provides live daemon readiness tooltips, **Open Dashboard** (`http://127.0.0.1:8769`), **Pair New Device (QR)**, daemon start/stop, HKCU autostart toggle (`Software\Microsoft\Windows\CurrentVersion\Run`), and clean uninstaller cleanup (`snow.tray.autostart.remove_autostart()`).
- Run via `snow tray` (`--headless --no-auto-start` supported for automated tests).

---

## 4. Local Android APK Delivery Endpoints

Phones on the local network can install the APK directly without USB or cloud hosting:
- **Web Dashboard UI (`:8769`):** `GET /api/app/apk-info` issues a short-lived download token and QR SVG pointing to `/api/app/download-apk?token=...` (also `/api/install/android-apk`).
- **HTTPS Transfer Server (`:8766`):** `GET /api/v1/app/apk` serves the staged APK with strict `.apk` canonical containment checks (`SNOW_ANDROID_APK_PATH` override supported).

---

## 5. Guided Web Onboarding & Optional Account Discovery

- First-run Web UI onboarding creates your network namespace (`SNW-NET-XXXXXXXX`), shows live zero-PIN QR v2 + optional 6-digit PIN + `SNOW ID` pairing, and surfaces `snow setup --host ...` / Remote AI Link setup.
- Optional OIDC account discovery (`src/snow/network/account_discovery.py`) remains opt-in (`RS256` / `ES256`, rejects `none` alg, validates `exp`/`nbf`/`iss`/`aud`/`sub`) and never bypasses TLS pinning or cryptographic device pairing.
