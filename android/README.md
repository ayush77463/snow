# SNOW Android Client

Native Kotlin and Jetpack Compose Android client (`v7.1.0`, `versionCode = 6`) for SNOW. Connects to Windows Desktop Core or peer Android devices over WSS/HTTPS/Relay and hosts its own native Streamable HTTP MCP endpoint (`OAuth 2.1 + PKCE S256`) through the Relay Hub.

---

## Specifications & Environment

- Version: `7.1.0` (`versionCode = 6`)
- Toolchain: Kotlin `1.9.22`, Android Gradle Plugin `8.2.2`, Gradle `8.5`, Java `17`
- SDK levels: `compileSdk = 34`, `targetSdk = 34`, `minSdk = 26` (Android 8.0+)
- UI: Jetpack Compose Material 3 (`SnowTheme` Light/Dark, `MainActivity`, `SnowApp`) with four main tabs (`Home`, `Tools`, `Devices`, `Settings`) and a five-tab pager inside `Tools` (`Files`, `Apps`, `Media`, `Terminal`, `Screen`)

---

## Package Structure (`android/app/src/main/java/org/snow/`)

- `protocol/`: SNOW Device Protocol v1 models (`SnowMessage`, `SnowError`), wire JSON serialization omitting null fields, and strict envelope validation (`ProtocolValidator`).
- `network/`: WebSocket client (`SnowWebSocketClient`), transport priority orchestration (`TransportOrchestrator`), multiplexed Relay Client (`RelayClient`, `E2eRelayTunnel`), Android Peer Host servers (`AndroidPeerHostManager`, `AndroidPeerHostServer` on `:8767`, `AndroidPeerMediaServer` on `:8769`), and UDP beacons (`DiscoveryManager`).
- `capabilities/`: Device handlers (`AndroidCapabilityDispatcher`, `AndroidFileHandler`, `AndroidSmartFilesHandler`, `AndroidWorkflowEngine`, `LiveScreenStreamHandler`, `ScreenCaptureHandler`, `CameraCaptureHandler`, `ClipboardHandler`, `AppLauncherHandler`, `BatteryHandler`, `DndHandler`, `LinkShareHandler`, `MediaControlHandler`, `MessagingHandler`, `RingerHandler`, `ScreenshotObserver`, `SystemStatusHandler`, `WhatsAppHandler`, `ActionNotificationHelper`).
- `mcp/`: Standalone native MCP over the Relay Hub (`/u/<PHONE_SNOW_ID>/mcp`): `AndroidMcpResponder` (65 tools, 3 resources, canonical JSON approval hashing), `AndroidOAuthManager`, `AndroidMcpRelayForwarder`, and `AndroidRemoteMcpController`.
- `security/`: Pure-Java Ed25519 identity (`DeviceKeyManager`, `DeviceKeyIdentity`), hardware-backed Android Keystore `AES/GCM/NoPadding` storage (`KeyStoreManager`, `TokenStorage`), pinned certificate trust manager (`TlsConfig`, `AndroidSelfSignedCertGenerator`), and pairing controller (`PairingFlow`).
- `service/`: `SnowForegroundService` (`connectedDevice` foreground service with ongoing disconnect notification) and `SnowNotificationListenerService` (in-memory only up to 50 notifications, filtering banking, OTP, and authenticator packages).
- `transfer/`: `FileTransferClient` (chunked HTTPS transfers on `:8766` / `:8769` with SHA-256 verification and `Range` resume).
- `ui/`: Compose screens (`home/`, `tools/`, `devices/`, `settings/`, `files/`, `dashboard/`, `connect/`, `components/`, `navigation/`, `shell/`, `theme/`), `SnowUiRepository`, `SafeStagingManager`, and helper activities (`ClipSyncActivity`, `ShareActivity`, `PortraitCaptureActivity`).

---

## Android Constraints & Security Boundaries

- Release builds block cleartext `ws://` traffic (`res/xml/network_security_config.xml`); debug builds allow local development cleartext (`app/src/debug/res/xml/network_security_config.xml`).
- `AI_MCP` file calls stay inside the user-selected Transfer Folder (SAF). `AndroidSmartFilesHandler` checks for Zip-Slip paths, rejects encrypted ZIPs (`bit 0`), rejects Unix symlinks (`S_IFLNK`), caps extraction at `500` entries and `250 MiB`, and never silently overwrites or auto-deletes files. `OWNER_MANUAL` actions in the app UI can use `MANAGE_EXTERNAL_STORAGE` if granted.
- Android 10+ restricts background clipboard reads, so reading the Android clipboard only runs when SNOW is in the foreground. Camera and `MediaProjection` screen capture prompt for OS consent, background app/URL launches post a notification (`ActionNotificationHelper`), and Deep Doze can drop idle sockets until exponential backoff reconnects.

---

## Build, Test & Signing Commands

Run from `android/` in PowerShell:

```powershell
# Run JVM unit tests
.\gradlew.bat testDebugUnitTest --max-workers=2 --console=plain

# Run Android Lint and build the debug APK
.\gradlew.bat lintDebug assembleDebug --max-workers=2 --console=plain

# Build the signed release APK (fails closed if keystore config is missing)
.\gradlew.bat assembleRelease --no-daemon --console=plain
```

`build.gradle.kts` requires either `android/keystore.properties` (`storeFile`, `storePassword`, `keyAlias`, `keyPassword`) or environment variables (`SNOW_KEYSTORE_PATH`, `SNOW_KEYSTORE_PASSWORD`, `SNOW_KEYSTORE_ALIAS`, `SNOW_KEY_PASSWORD`) for `assembleRelease`. Running `packaging/windows/build_release.py` copies the signed APK to `packaging/output/SNOW-Mobile-7.1.0.apk`.
