# SNOW Android Client (`v7.1.0`)

Native Kotlin & Jetpack Compose Android application for **SNOW**, supporting both paired PC↔Phone / Phone↔Phone device control and standalone **Android Native MCP** (`OAuth 2.1 + PKCE S256`) over the Render Relay Hub.

---

## 1. Specifications & Environment

- **App Version:** `7.1.0` (`versionCode = 6`)
- **Language / Build Tools:** Kotlin `1.9.22`, Android Gradle Plugin `8.2.2`, Gradle `8.5`
- **Compile / Target / Min SDK:** `compileSdk = 34`, `targetSdk = 34`, `minSdk = 26` (Android 8.0 Oreo+)
- **Java Target:** Java `17`
- **UI Framework:** Jetpack Compose Material 3 (`SnowTheme` Light/Dark, `MainActivity`, `SnowApp`, 4 bottom tabs: `Home`, `Tools`, `Devices`, `Settings` + 5-pill `HorizontalPager` inside `Tools`: `Files`, `Apps`, `Media`, `Terminal`, `Screen`)
- **Unit Test Baseline (`v7.1.0`):** `480` JVM unit tests across `71` suites (`0` failures, `lintDebug` clean)

---

## 2. Package Architecture (`android/app/src/main/java/org/snow/`)

- `protocol/` — Immutable **SNOW Device Protocol v1** models (`SnowMessage`, `SnowError`), JSON serialization enforcing the Clean Serialization Invariant (null fields omitted), and strict validation (`ProtocolValidator`).
- `network/` — Transport & connectivity stack:
  - `SnowWebSocketClient.kt` & `TransportOrchestrator.kt` (`USB -> Hotspot -> Wi-Fi LAN -> Remote Relay`, Make-Before-Break switching, `15s` heartbeats / `45s` timeout, `BackoffPolicy`)
  - `RelayClient.kt` & `E2eRelayTunnel.kt` (Ed25519 Render Hub session, multiplexed `ONLINE_RELAYED` per-peer E2E TLS 1.3 `SSLEngine` tunnels, `SNOW_FILE_CHUNK\0`, `SNOW_MEDIA_JPG\0`)
  - `AndroidPeerHostManager.kt`, `AndroidPeerHostServer.kt`, `AndroidPeerMediaServer.kt` (Android↔Android mesh hosting on WSS `:8767` and TLS Peer Media `:8769`)
  - `DiscoveryManager.kt` & `DeviceNode.kt` (UDP beacons advertising `SNW-XXXX-XXXX`)
- `capabilities/` — Device handlers (`AndroidCapabilityDispatcher`, `AndroidFileHandler`, `AndroidSmartFilesHandler`, `AndroidWorkflowEngine`, `LiveScreenStreamHandler`, `ScreenCaptureHandler`, `CameraCaptureHandler`, `ClipboardHandler`, `AppLauncherHandler`, `BatteryHandler`, `DndHandler`, `LinkShareHandler`, `MediaControlHandler`, `MessagingHandler`, `RingerHandler`, `ScreenshotObserver`, `SystemStatusHandler`, `WhatsAppHandler`, `ActionNotificationHelper`).
- `mcp/` — Standalone native MCP over Relay Hub (`/u/<PHONE_SNOW_ID>/mcp`): `AndroidMcpResponder.kt` (**65** tools + **3** resources + canonical JSON approval hashing), `AndroidOAuthManager.kt` (`snow:read`, `snow:write`, `snow:execute`, `snow:mesh`), `AndroidMcpRelayForwarder.kt`, `AndroidRemoteMcpController.kt`.
- `security/` — `DeviceKeyManager.kt` / `DeviceKeyIdentity.kt` (BouncyCastle pure-Java Ed25519 `SNW-XXXX-XXXX`), `KeyStoreManager.kt` & `TokenStorage.kt` (hardware-backed Android Keystore `AES/GCM/NoPadding`; zero `EncryptedSharedPreferences`), `TlsConfig.kt` (`SnowTrustManager` + `EncryptedCertPinStorage`), `AndroidSelfSignedCertGenerator.kt`, `PairingFlow.kt`.
- `service/` — `SnowForegroundService.kt` (`connectedDevice` foreground service with disconnect notification) & `SnowNotificationListenerService.kt` (in-memory only max 50 items, banking/OTP/authenticator denylist).
- `transfer/` — `FileTransferClient.kt` (chunked HTTPS streaming on `:8766` / `:8769` with SHA-256 verification and byte-range resume).
- `ui/` — Jetpack Compose screens (`home/`, `tools/`, `devices/`, `settings/`, `files/`, `dashboard/`, `connect/`, `components/`, `navigation/`, `shell/`, `theme/`), `SnowUiRepository.kt`, `SafeStagingManager.kt`, `ClipSyncActivity.kt`, `ShareActivity.kt`, `PortraitCaptureActivity.kt`.

---

## 3. Android Platform & Security Realities

- **Cleartext Policy:** Release builds enforce `cleartextTrafficPermitted="false"` (`res/xml/network_security_config.xml`); debug builds allow local development `ws://` (`app/src/debug/res/xml/network_security_config.xml`).
- **Storage Boundaries:**
  - `AI_MCP` requests are always confined to the user-selected **Transfer Folder (SAF)**. `AndroidSmartFilesHandler` checks Zip-Slip paths, rejects encrypted ZIPs (`bit 0`), rejects Unix symlinks (`S_IFLNK`), caps extraction at `500` entries / `250 MiB`, and never silently overwrites or auto-deletes.
  - `OWNER_MANUAL` interactions in the Android UI can additionally use `MANAGE_EXTERNAL_STORAGE` only if explicitly granted by the user.
- **OS Execution Restrictions:**
  - Android 10+ prevents background clipboard reads (only works when SNOW holds active foreground focus).
  - Camera and `MediaProjection` screen sharing require explicit user/OS consent dialogs.
  - Background app/URL opens fall back to tap-to-launch notifications (`ActionNotificationHelper`) instead of background activity takeovers.
  - Foreground Services elevate process priority but remain subject to Deep Doze and OEM battery policies; `SnowWebSocketClient` and `RelayClient` rely on backoff reconnection rather than claiming permanent background uptime.

---

## 4. Build, Test, Lint & Signed Release Commands

From `android/` in PowerShell:

```powershell
# Run all JVM unit tests
.\gradlew.bat testDebugUnitTest --max-workers=2 --console=plain

# Run Android Lint + Build Debug APK
.\gradlew.bat lintDebug assembleDebug --max-workers=2 --console=plain

# Build release-signed APK (fail-closed if keystore config is missing)
.\gradlew.bat assembleRelease --no-daemon --console=plain
```

**Fail-Closed Release Signing (`build.gradle.kts`):** `assembleRelease` requires either `android/keystore.properties` (`storeFile`, `storePassword`, `keyAlias`, `keyPassword`) or environment variables (`SNOW_KEYSTORE_PATH`, `SNOW_KEYSTORE_PASSWORD`, `SNOW_KEYSTORE_ALIAS`, `SNOW_KEY_PASSWORD`). Verified release APKs are synced by `packaging/windows/build_release.py` to `packaging/output/SNOW-Mobile-7.1.0.apk`.
