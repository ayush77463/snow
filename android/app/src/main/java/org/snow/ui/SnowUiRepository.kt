package org.snow.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.provider.MediaStore
import android.widget.Toast
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import org.snow.capabilities.CameraCaptureHandler
import org.snow.capabilities.ClipboardHandler
import org.snow.capabilities.LiveScreenStreamHandler
import org.snow.capabilities.RingerHandler
import org.snow.capabilities.ScreenTargetEndpoint
import org.snow.capabilities.ScreenshotObserver
import org.snow.network.AuthState
import org.snow.network.ConnectionState
import org.snow.network.DiscoveredPeer
import org.snow.network.DiscoveryManager
import org.snow.network.PeerAuthEvent
import org.snow.network.SnowWebSocketClient
import org.snow.security.DeviceIdentity
import org.snow.security.EncryptedCertPinStorage
import org.snow.security.PairingFlow
import org.snow.security.PairingState
import org.snow.security.SafeLog
import org.snow.security.SharedPreferencesTokenStorage
import org.snow.service.SnowForegroundService
import org.snow.transfer.FileTransferClient
import org.snow.ui.files.SafFolderManager
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

fun formatApplyClipboardFeedback(success: Boolean, msg: String?): String {
    return if (success) {
        msg?.trim()?.takeIf { it.isNotEmpty() } ?: "Applied to clipboard!"
    } else {
        "Failed: ${msg?.trim()?.takeIf { it.isNotEmpty() } ?: "Unknown error"}"
    }
}

/**
 * Central state and capability repository for the SNOW UI layer.
 *
 * Exposes observable StateFlows for connection, discovery, telemetry, transfers,
 * and terminal state while isolating the UI from raw WebSocket lifecycle details.
 */
class SnowUiRepository private constructor(private val appContext: Context) {

    companion object {
        private const val TAG = "SnowUiRepository"
        const val MAX_CONNECT_RETRIES = 3
        const val PREFS_SETTINGS = "snow_settings"
        const val PREF_KEY_INSTANT_SYNC = "instant_clipboard_sync"
        const val PREF_KEY_AUTO_SYNC_SCREENSHOTS = "auto_sync_screenshots"
        const val PREF_KEY_AUTO_CONNECT_ENABLED = "auto_connect_nearby"
        const val PREF_KEY_REMOTE_RELAY_ENABLED = "remote_relay_enabled"
        const val PREF_KEY_REMOTE_RELAY_ENDPOINT = "remote_relay_endpoint"
        const val PREF_KEY_ADOPTED_NETWORK_ID = "adopted_network_id"
        const val PREF_KEY_PERMISSION_PROFILE = "permission_profile"
        const val PREFS_CLIPBOARD_ACK = "snow_clipboard_ack_prefs"
        const val PREF_KEY_CLIP_LAST_ACKED_SEQ = "clip_last_acked_seq"
        const val PREF_KEY_CLIP_LAST_COMMITTED_EVENT = "clip_last_committed_event_id"
        const val PREF_KEY_CLIP_LAST_COMMITTED_SEQ = "clip_last_committed_seq"
        const val MAX_CLIPBOARD_ITEMS = 15
        const val MAX_CLIPBOARD_TEXT_BYTES = 64 * 1024
        const val MAX_CLIPBOARD_IMAGE_BYTES = 15L * 1024L * 1024L
        const val MAX_CLIPBOARD_FILE_BYTES = 15L * 1024L * 1024L
        const val MAX_CLIPBOARD_BUNDLE_BYTES = 15L * 1024L * 1024L
        const val MAX_CLIPBOARD_BUNDLE_FILES = 5
        const val CLIPBOARD_OFFLINE_MAX_RETRIES = 3
        const val CLIPBOARD_OFFLINE_TTL_MS = 60_000L
        const val RELAY_SCREEN_STALE_MS = 8_000L
        private val PERMANENT_CLIPBOARD_ERRORS = setOf(
            "UNSUPPORTED_ACTION",
            "INVALID_PAYLOAD",
            "PERMISSION_DENIED",
            "UNAUTHORIZED",
            "OVERSIZED_CLIPBOARD"
        )
        private val SHA256_HEX_REGEX = Regex("^[0-9a-fA-F]{64}$")

        fun parseClipboardFileManifest(rawList: Any?): List<ClipboardFileEntryDto> {
            val list = rawList as? List<*> ?: return emptyList()
            val out = mutableListOf<ClipboardFileEntryDto>()
            for ((idx, item) in list.withIndex()) {
                val map = item as? Map<*, *> ?: continue
                val rawName = (map["name"] as? String) ?: (map["file_name"] as? String) ?: continue
                val safeName = try {
                    org.snow.capabilities.ClipboardHandler.sanitizeClipboardFileName(rawName)
                } catch (_: IllegalArgumentException) {
                    continue
                }
                val size = (map["size_bytes"] as? Number)?.toLong()
                    ?: (map["size"] as? Number)?.toLong() ?: 0L
                if (size < 0L || size > MAX_CLIPBOARD_FILE_BYTES) continue
                val sha = (map["sha256"] as? String)?.trim()?.lowercase() ?: ""
                if (!SHA256_HEX_REGEX.matches(sha)) continue
                val mime = (map["mime_type"] as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: "application/octet-stream"
                val entryIdx = (map["index"] as? Number)?.toInt() ?: idx
                val transferId = (map["transfer_id"] as? String)?.trim()?.takeIf { it.isNotBlank() }
                val transferPort = (map["transfer_port"] as? Number)?.toInt() ?: 8766
                out.add(
                    ClipboardFileEntryDto(
                        index = entryIdx,
                        name = safeName,
                        sizeBytes = size,
                        mimeType = mime,
                        sha256 = sha,
                        transferId = transferId,
                        transferPort = transferPort
                    )
                )
            }
            return out
        }

        fun validateIncomingFileBundlePayload(rawList: Any?): Result<List<ClipboardFileEntryDto>> {
            val list = rawList as? List<*>
                ?: return Result.failure(IllegalArgumentException("Missing files manifest list."))
            if (list.isEmpty() || list.size > MAX_CLIPBOARD_BUNDLE_FILES) {
                return Result.failure(
                    IllegalArgumentException("Clipboard bundle must contain 1 to $MAX_CLIPBOARD_BUNDLE_FILES files.")
                )
            }
            val parsed = mutableListOf<ClipboardFileEntryDto>()
            var totalBytes = 0L
            for ((idx, rawEntry) in list.withIndex()) {
                val map = rawEntry as? Map<*, *>
                    ?: return Result.failure(IllegalArgumentException("Invalid file manifest entry at index $idx."))
                val rawName = (map["name"] as? String) ?: (map["file_name"] as? String)
                    ?: return Result.failure(IllegalArgumentException("Missing file name at index $idx."))
                val safeName = org.snow.capabilities.ClipboardHandler.sanitizeClipboardFileName(rawName)
                val size = (map["size_bytes"] as? Number)?.toLong()
                    ?: (map["size"] as? Number)?.toLong() ?: -1L
                if (size < 0L || size > MAX_CLIPBOARD_FILE_BYTES) {
                    return Result.failure(
                        IllegalArgumentException("File '$safeName' exceeds 15 MiB clipboard file limit.")
                    )
                }
                totalBytes += size
                if (totalBytes > MAX_CLIPBOARD_BUNDLE_BYTES) {
                    return Result.failure(
                        IllegalArgumentException("Clipboard bundle aggregate size exceeds 15 MiB limit.")
                    )
                }
                val sha = (map["sha256"] as? String)?.trim()?.lowercase() ?: ""
                if (!SHA256_HEX_REGEX.matches(sha)) {
                    return Result.failure(
                        IllegalArgumentException("File '$safeName' has invalid SHA-256 digest.")
                    )
                }
                val transferId = (map["transfer_id"] as? String)?.trim()
                if (transferId.isNullOrBlank()) {
                    return Result.failure(
                        IllegalArgumentException("File '$safeName' is missing transfer_id.")
                    )
                }
                val mime = (map["mime_type"] as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: "application/octet-stream"
                val transferPort = (map["transfer_port"] as? Number)?.toInt() ?: 8766
                parsed.add(
                    ClipboardFileEntryDto(
                        index = (map["index"] as? Number)?.toInt() ?: idx,
                        name = safeName,
                        sizeBytes = size,
                        mimeType = mime,
                        sha256 = sha,
                        transferId = transferId,
                        transferPort = transferPort
                    )
                )
            }
            return Result.success(parsed)
        }

        fun parseClipboardBufferItems(rawItems: List<*>): List<ClipboardItemDto> {
            return rawItems.mapNotNull { itemMap ->
                (itemMap as? Map<*, *>)?.let { map ->
                    val contentType = (map["content_type"] as? String)
                        ?: (map["type"] as? String) ?: "text"
                    val originId = (map["origin_device_id"] as? String)
                        ?: (map["source_device_id"] as? String)
                        ?: (map["source_device"] as? String)
                        ?: "pc"
                    val manifest = if (contentType == "file" || contentType == "file_bundle") {
                        parseClipboardFileManifest(map["file_manifest"])
                    } else {
                        emptyList()
                    }
                    ClipboardItemDto(
                        itemId = map["item_id"] as? String ?: "",
                        type = contentType,
                        sourceDevice = map["source_device"] as? String ?: originId,
                        previewText = map["preview_text"] as? String
                            ?: (map["preview"] as? String ?: (map["text_content"] as? String ?: "")),
                        sizeBytes = (map["size_bytes"] as? Number)?.toLong() ?: 0L,
                        timestamp = (map["timestamp"] as? Number)?.toDouble() ?: 0.0,
                        isPinned = (map["is_pinned"] as? Boolean) ?: (map["pinned"] as? Boolean) ?: false,
                        eventId = map["event_id"] as? String ?: "",
                        seq = (map["seq"] as? Number)?.toLong() ?: 0L,
                        originDeviceId = originId,
                        sha256 = (map["sha256"] as? String) ?: "",
                        mimeType = (map["mime_type"] as? String) ?: "",
                        fileManifest = manifest
                    )
                }
            }.filter { it.itemId.isNotBlank() }
                .sortedWith(compareByDescending<ClipboardItemDto> { it.seq }.thenByDescending { it.timestamp })
                .take(MAX_CLIPBOARD_ITEMS)
        }

        fun shouldApplyRemoteClipboardEvent(
            originDeviceId: String?,
            selfDeviceId: String,
            eventId: String?,
            seq: Long,
            lastAckedSeq: Long
        ): Boolean {
            val cleanOrigin = originDeviceId?.trim()
            if (!cleanOrigin.isNullOrBlank() && cleanOrigin == selfDeviceId.trim()) {
                return false
            }
            if (seq > 0L && seq <= lastAckedSeq) {
                return false
            }
            return true
        }

        data class BatteryIntentSpec(
            val action: String,
            val dataUri: String? = null
        )

        data class ShareCodeAvailability(
            val allowed: Boolean,
            val reason: String? = null
        )

        fun createBatteryOptimizationIntentSpecs(packageName: String): List<BatteryIntentSpec> {
            val cleanPkg = packageName.trim()
            val specs = mutableListOf(
                BatteryIntentSpec(
                    action = android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS,
                    dataUri = null
                )
            )
            if (cleanPkg.isNotEmpty()) {
                specs.add(
                    BatteryIntentSpec(
                        action = android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                        dataUri = "package:$cleanPkg"
                    )
                )
            }
            return specs
        }

        @Volatile
        internal var batteryIntentLauncherForTest: ((Context, BatteryIntentSpec, Intent) -> Unit)? = null

        fun openBatteryOptimizationSettings(context: Context): Boolean {
            val specs = createBatteryOptimizationIntentSpecs(context.packageName)
            val customLauncher = batteryIntentLauncherForTest
            for (spec in specs) {
                try {
                    val intent = Intent(spec.action).apply {
                        spec.dataUri?.let { data = Uri.parse(it) }
                        if (context !is android.app.Activity) {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        }
                    }
                    if (customLauncher != null) {
                        customLauncher.invoke(context, spec, intent)
                    } else {
                        context.startActivity(intent)
                    }
                    return true
                } catch (_: Exception) {
                    // Fall through to safer App Info settings fallback
                }
            }
            try {
                Toast.makeText(
                    context,
                    "Open Settings -> Apps -> SNOW -> Battery to manage background battery usage.",
                    Toast.LENGTH_LONG
                ).show()
            } catch (_: Exception) {
            }
            return false
        }

        fun evaluateShareCodeEligibility(
            connectionState: ConnectionState,
            authState: AuthState,
            supportedCapabilities: Set<String>? = null
        ): ShareCodeAvailability {
            if (connectionState != ConnectionState.CONNECTED) {
                return ShareCodeAvailability(false, "Connect to your paired device before generating a Share Code.")
            }
            if (authState !is AuthState.Authenticated) {
                return ShareCodeAvailability(false, "Authenticate your session before generating a Share Code.")
            }
            val normTier = normalizeTrustTier(authState.trustTier)
            if (normTier != "owner") {
                return ShareCodeAvailability(false, "Owner trust is required to generate a Share Code.")
            }
            if (supportedCapabilities != null &&
                supportedCapabilities.isNotEmpty() &&
                "federation" !in supportedCapabilities &&
                "federation_create_invite" !in supportedCapabilities
            ) {
                return ShareCodeAvailability(false, "Connected peer does not support cross-network Share Codes.")
            }
            return ShareCodeAvailability(true, null)
        }

        fun normalizeTrustTier(raw: String?): String {
            return when (raw?.trim()?.lowercase()) {
                "owner", "owner_manual" -> "owner"
                else -> "peer"
            }
        }

        fun isExplicitPermissionProfileToken(raw: String?): Boolean {
            return when (raw?.trim()?.lowercase()) {
                "full_control", "full control", "full",
                "files_and_clipboard", "files & clipboard", "files & clip",
                "files_only", "files only",
                "clipboard_only", "clipboard only", "read_only", "clip only",
                "not_allowed", "not allowed", "none", "blocked", "deny" -> true
                else -> false
            }
        }

        /**
         * Migrate legacy SavedDevice trustTier/permissionProfile fields safely.
         * Never converts OWNER/PEER trust tiers or missing permission data into full_control.
         */
        fun resolveSeparatedTrustAndProfile(
            rawTrustTier: String?,
            rawPermissionProfile: String?
        ): Pair<String, String> {
            val cleanProfile = rawPermissionProfile?.trim().orEmpty()
            if (cleanProfile.isNotEmpty()) {
                return normalizeTrustTier(rawTrustTier) to normalizeAccessProfile(cleanProfile)
            }
            if (isExplicitPermissionProfileToken(rawTrustTier)) {
                return "peer" to normalizeAccessProfile(rawTrustTier!!)
            }
            return normalizeTrustTier(rawTrustTier) to "not_allowed"
        }

        fun normalizeAccessProfile(raw: String): String {
            return when (raw.trim().lowercase()) {
                "full_control", "full control", "full" -> "full_control"
                "files_and_clipboard", "files & clipboard", "files & clip" -> "files_and_clipboard"
                "files_only", "files only" -> "files_only"
                "clipboard_only", "clipboard only", "read_only", "clip only" -> "clipboard_only"
                "not_allowed", "not allowed", "none", "blocked", "deny" -> "not_allowed"
                else -> "not_allowed" // Trust tiers (OWNER/PEER) and unknown tokens fail closed
            }
        }

        internal fun normalizeCertFingerprint(fp: String?): String? {
            val cleaned = fp?.trim()?.replace(":", "")?.replace(" ", "")?.lowercase().orEmpty()
            return cleaned.takeIf { it.isNotEmpty() }
        }

        internal fun isWeakSyntheticDeviceId(deviceId: String?): Boolean {
            val clean = deviceId?.trim()?.lowercase().orEmpty()
            return clean.isEmpty() ||
                clean == "paired-desktop-legacy" ||
                clean.startsWith("peer-")
        }

        internal fun canMergeSavedDevices(a: SavedDevice, b: SavedDevice): Boolean {
            val aSnow = a.snowId?.trim()?.uppercase()?.takeIf { it.isNotEmpty() }
            val bSnow = b.snowId?.trim()?.uppercase()?.takeIf { it.isNotEmpty() }
            val aStrongId = a.deviceId.trim().takeIf { !isWeakSyntheticDeviceId(it) }
            val bStrongId = b.deviceId.trim().takeIf { !isWeakSyntheticDeviceId(it) }
            val aFp = normalizeCertFingerprint(a.certFingerprint)
            val bFp = normalizeCertFingerprint(b.certFingerprint)

            // Reject explicit identity conflicts first
            if (aSnow != null && bSnow != null && aSnow != bSnow) return false
            if (aStrongId != null && bStrongId != null && !aStrongId.equals(bStrongId, ignoreCase = true)) return false
            if (aFp != null && bFp != null && aFp != bFp) return false

            // 1. Canonical SNOW ID
            if (aSnow != null && bSnow != null && aSnow == bSnow) return true
            // 2. Canonical strong deviceId
            if (aStrongId != null && bStrongId != null && aStrongId.equals(bStrongId, ignoreCase = true)) return true
            // 3. Normalized certFingerprint
            if (aFp != null && bFp != null && aFp == bFp) return true

            // 4. Cautious host:port fallback ONLY when neither record has a stronger identifier
            val aHasStrong = aSnow != null || aStrongId != null || aFp != null
            val bHasStrong = bSnow != null || bStrongId != null || bFp != null
            if (!aHasStrong && !bHasStrong) {
                val hostA = a.host.trim().lowercase()
                val hostB = b.host.trim().lowercase()
                if (hostA.isNotEmpty() && hostA == hostB && a.port == b.port) {
                    return true
                }
                if (hostA.isEmpty() && hostB.isEmpty() &&
                    a.deviceId.trim().isNotEmpty() &&
                    a.deviceId.trim() == b.deviceId.trim()
                ) {
                    return true
                }
            }
            return false
        }

        internal fun mergeSavedDevices(primary: SavedDevice, duplicate: SavedDevice): SavedDevice {
            val preferredDeviceId = when {
                !isWeakSyntheticDeviceId(primary.deviceId) -> primary.deviceId.trim()
                !isWeakSyntheticDeviceId(duplicate.deviceId) -> duplicate.deviceId.trim()
                else -> primary.deviceId.trim().ifBlank { duplicate.deviceId.trim() }
            }
            val mergedSnowId = primary.snowId?.trim()?.uppercase()?.takeIf { it.isNotEmpty() }
                ?: duplicate.snowId?.trim()?.uppercase()?.takeIf { it.isNotEmpty() }
            val mergedFp = primary.certFingerprint?.trim()?.takeIf { it.isNotEmpty() }
                ?: duplicate.certFingerprint?.trim()?.takeIf { it.isNotEmpty() }
            val primaryHost = primary.host.trim()
            val dupHost = duplicate.host.trim()
            val mergedHost = when {
                primaryHost.isNotEmpty() && primaryHost != "127.0.0.1" -> primaryHost
                dupHost.isNotEmpty() && dupHost != "127.0.0.1" -> dupHost
                else -> primaryHost.ifEmpty { dupHost }
            }
            val mergedPort = if (primary.port in 1..65535) primary.port else duplicate.port
            val mergedName = primary.deviceName.trim().takeIf {
                it.isNotEmpty() && !it.equals("Desktop Core", ignoreCase = true)
            } ?: duplicate.deviceName.trim().ifEmpty { primary.deviceName }

            val combinedEps = mutableListOf<DeviceEndpoint>()
            for (ep in primary.recentEndpoints + duplicate.recentEndpoints) {
                val h = ep.host.trim()
                if (h.isEmpty()) continue
                val existingEpIdx = combinedEps.indexOfFirst { it.host == h && it.port == ep.port }
                if (existingEpIdx >= 0) {
                    val prev = combinedEps[existingEpIdx]
                    if (ep.lastSuccessTimestamp > prev.lastSuccessTimestamp) {
                        combinedEps[existingEpIdx] = ep
                    }
                } else {
                    combinedEps.add(DeviceEndpoint(h, ep.port, ep.lastSuccessTimestamp))
                }
            }
            val pProfile = normalizeAccessProfile(primary.permissionProfile)
            val dProfile = normalizeAccessProfile(duplicate.permissionProfile)
            val mergedProfile = if (pProfile != "not_allowed") pProfile else dProfile

            return primary.copy(
                deviceId = preferredDeviceId,
                deviceName = mergedName,
                host = mergedHost,
                port = mergedPort,
                lastSeen = primary.lastSeen?.takeIf { it.isNotBlank() } ?: duplicate.lastSeen,
                trustTier = normalizeTrustTier(primary.trustTier),
                certFingerprint = mergedFp,
                recentEndpoints = combinedEps.take(5),
                connectionMode = primary.connectionMode.ifBlank { duplicate.connectionMode },
                snowId = mergedSnowId,
                deviceType = primary.deviceType.ifBlank { duplicate.deviceType },
                permissionProfile = mergedProfile
            )
        }

        fun deduplicateSavedDevices(devices: List<SavedDevice>): List<SavedDevice> {
            val result = mutableListOf<SavedDevice>()
            for (raw in devices) {
                val (normTier, normProfile) = resolveSeparatedTrustAndProfile(
                    raw.trustTier,
                    raw.permissionProfile
                )
                val clean = raw.copy(
                    trustTier = normTier,
                    permissionProfile = normProfile
                )
                val matchIdx = result.indexOfFirst { canMergeSavedDevices(it, clean) }
                if (matchIdx >= 0) {
                    result[matchIdx] = mergeSavedDevices(result[matchIdx], clean)
                } else {
                    result.add(clean)
                }
            }
            return result
        }

        fun resolveUiConnectionState(transport: ConnectionState, auth: AuthState): ConnectionState {
            return when {
                transport == ConnectionState.CONNECTED && auth is AuthState.Authenticated -> ConnectionState.CONNECTED
                transport == ConnectionState.CONNECTED && (
                    auth is AuthState.ConnectedUnauthenticated || auth is AuthState.Connecting
                ) -> ConnectionState.CONNECTING
                transport == ConnectionState.CONNECTED -> ConnectionState.DISCONNECTED
                auth is AuthState.AuthFailed ||
                    auth is AuthState.FingerprintConfirmationRequired ||
                    auth is AuthState.FingerprintMismatch -> ConnectionState.DISCONNECTED
                else -> transport
            }
        }

        fun isSessionTrulyConnected(transport: ConnectionState, auth: AuthState): Boolean {
            return transport == ConnectionState.CONNECTED && auth is AuthState.Authenticated
        }

        fun parseSemverTuple(raw: String): Triple<Int, Int, Int>? {
            val cleaned = raw.trim().removePrefix("v").removePrefix("V")
            val m = Regex("^(\\d+)\\.(\\d+)\\.(\\d+)$").matchEntire(cleaned) ?: return null
            val major = m.groupValues[1].toIntOrNull() ?: return null
            val minor = m.groupValues[2].toIntOrNull() ?: return null
            val patch = m.groupValues[3].toIntOrNull() ?: return null
            return Triple(major, minor, patch)
        }

        fun compareSemver(a: Triple<Int, Int, Int>, b: Triple<Int, Int, Int>): Int {
            if (a.first != b.first) return a.first.compareTo(b.first)
            if (a.second != b.second) return a.second.compareTo(b.second)
            return a.third.compareTo(b.third)
        }

        fun isUpdateStrictlyNewer(
            remoteInfo: FileTransferClient.AppUpdateInfo?,
            installedVersionCode: Int,
            installedVersionName: String
        ): Boolean {
            if (remoteInfo == null || !remoteInfo.available) return false
            if (remoteInfo.versionCode <= 0 || remoteInfo.versionCode <= installedVersionCode) return false
            if (remoteInfo.sizeBytes <= 0L) return false
            val sha = remoteInfo.sha256.trim()
            if (sha.length != 64 || !sha.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return false
            val remoteVer = parseSemverTuple(remoteInfo.versionName) ?: return false
            val localVer = parseSemverTuple(installedVersionName)
            if (localVer != null && compareSemver(remoteVer, localVer) < 0) return false
            return true
        }

        @Volatile
        private var instance: SnowUiRepository? = null

        @Volatile
        private var lastCreatedInstance: SnowUiRepository? = null

        fun getInstance(context: Context): SnowUiRepository {
            return instance ?: synchronized(this) {
                instance ?: SnowUiRepository(context.applicationContext).also { created ->
                    val prev = lastCreatedInstance
                    if (prev != null && prev !== created) {
                        prev.cancelBackgroundJobsForReset()
                    }
                    lastCreatedInstance = created
                    instance = created
                }
            }
        }

        fun deriveCanonicalSnowId(seed: String): String {
            val digest = java.security.MessageDigest.getInstance("SHA-256")
            val hash = digest.digest(seed.toByteArray(Charsets.UTF_8))
            val hex = hash.joinToString("") { "%02X".format(it) }
            return "SNW-${hex.substring(0, 4)}-${hex.substring(4, 8)}"
        }

        const val DEFAULT_BUILTIN_HUB_URL = "https://snow-relay.onrender.com"

        /**
         * Validate a SNOW Hub HTTPS URL (or loopback HTTP under explicit dev mode).
         * Rejects embedded credentials, query strings, fragments, and unexpected paths.
         */
        fun validateHubUrl(raw: String, allowDevLoopback: Boolean = false): String {
            val clean = raw.trim()
            if (clean.isEmpty()) throw IllegalArgumentException("Hub URL cannot be empty.")
            if (clean.any { it.isWhitespace() || it.code < 32 }) {
                throw IllegalArgumentException("Hub URL contains invalid whitespace or control characters.")
            }
            val uri = java.net.URI(clean)
            val scheme = (uri.scheme ?: "").lowercase()
            if (uri.rawUserInfo != null || uri.rawAuthority?.contains("@") == true) {
                throw IllegalArgumentException("Hub URL must not contain embedded credentials.")
            }
            if (!uri.rawQuery.isNullOrEmpty() || !uri.rawFragment.isNullOrEmpty()) {
                throw IllegalArgumentException("Hub URL must not contain query parameters or fragments.")
            }
            val path = uri.path ?: ""
            if (path.isNotEmpty() && path != "/" && path != "/v1/tunnel") {
                throw IllegalArgumentException("Hub URL must be a root origin without unexpected paths.")
            }
            val host = (uri.host ?: "").trim().lowercase()
            val authority = uri.rawAuthority ?: ""
            if (host.isEmpty() || authority.isEmpty()) {
                throw IllegalArgumentException("Hub URL missing valid hostname.")
            }
            val isLoopback = host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]"
            when {
                scheme == "https" -> {}
                scheme == "http" && allowDevLoopback && isLoopback -> {}
                else -> throw IllegalArgumentException("Hub URL must use https://")
            }
            val portSuffix = if (uri.port != -1) ":${uri.port}" else ""
            val hostBracketed = if (host.contains(":") && !host.startsWith("[")) "[$host]" else host
            return "$scheme://$hostBracketed$portSuffix"
        }

        fun normalizeRelayUrl(raw: String): String {
            var s = raw.trim()
            if (s.isEmpty()) return ""
            if (s.startsWith("http://", ignoreCase = true)) {
                s = "ws://" + s.substring("http://".length)
            } else if (s.startsWith("https://", ignoreCase = true)) {
                s = "wss://" + s.substring("https://".length)
            } else if (!s.startsWith("ws://", ignoreCase = true) && !s.startsWith("wss://", ignoreCase = true)) {
                s = "wss://$s"
            }

            return try {
                val uri = java.net.URI(s)
                val scheme = uri.scheme ?: if (s.startsWith("ws://", ignoreCase = true)) "ws" else "wss"
                val host = uri.host ?: s.substringAfter("://").substringBefore("/").substringBefore(":")
                val port = uri.port
                val path = uri.path
                val hostPort = if (port != -1) "$host:$port" else host
                val cleanPath = if (path.isNullOrBlank() || path == "/") "/v1/tunnel" else path
                "$scheme://$hostPort$cleanPath"
            } catch (_: Exception) {
                val scheme = if (s.startsWith("ws://", ignoreCase = true)) "ws" else "wss"
                val body = s.substringAfter("://")
                val hostPort = body.substringBefore("/")
                val path = body.substringAfter("/", "")
                val cleanPath = if (path.isBlank()) "/v1/tunnel" else "/$path"
                "$scheme://$hostPort$cleanPath"
            }
        }
    }

    private val repoScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val savedDevicesLock = Any()
    private var serviceRef: SnowForegroundService? = null
    internal var clientForTest: SnowWebSocketClient? = null

    internal fun cancelBackgroundJobsForReset() {
        try {
            clientConnectionJob?.cancel()
            clientAuthJob?.cancel()
            discoveryJob?.cancel()
            androidMcpSyncJob?.cancel()
            (repoScope.coroutineContext[kotlinx.coroutines.Job])?.cancel()
        } catch (_: Throwable) {}
    }

    internal fun activeClient(): SnowWebSocketClient? = serviceRef?.client ?: clientForTest

    internal fun attachClientForTest(client: SnowWebSocketClient) {
        clientForTest = client
        observeClientFlows(client)
    }
    val screenshotObserver: ScreenshotObserver by lazy { ScreenshotObserver(appContext) }

    // Persistent storage helpers
    val identity: DeviceIdentity by lazy { DeviceIdentity.getOrCreate(appContext) }
    val canonicalSnowId: String
        get() {
            val livePerm = _permanentDeviceSnowId.value.trim().uppercase()
            if (org.snow.security.DeviceKeyIdentity.SNOW_ID_REGEX.matches(livePerm)) {
                return livePerm
            }
            return try {
                val dk = deviceKeyManager.getOrCreate()
                _permanentDeviceSnowId.value = dk.snowId
                dk.snowId
            } catch (_: Throwable) {
                deriveCanonicalSnowId(identity.deviceId)
            }
        }
    internal var deviceKeyProviderOverrideForTest: org.snow.security.SecretKeyProvider? = null
    val deviceKeyManager: org.snow.security.DeviceKeyManager by lazy {
        val kp = deviceKeyProviderOverrideForTest
            ?: org.snow.security.AndroidKeyStoreKeyProvider(org.snow.security.DeviceKeyManager.DEFAULT_KEYSTORE_ALIAS)
        org.snow.security.DeviceKeyManager(appContext, keyProvider = kp)
    }
    private val _permanentDeviceSnowId = MutableStateFlow("")
    val permanentDeviceSnowId: StateFlow<String> = _permanentDeviceSnowId.asStateFlow()
    private val _permanentDeviceMcpUrl = MutableStateFlow("")
    val permanentDeviceMcpUrl: StateFlow<String> = _permanentDeviceMcpUrl.asStateFlow()
    private val _identityError = MutableStateFlow<String?>(null)
    val identityError: StateFlow<String?> = _identityError.asStateFlow()

    private val _androidRemoteMcpEnabled = MutableStateFlow(
        appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
            .getBoolean(org.snow.mcp.AndroidRemoteMcpController.PREF_KEY_ANDROID_REMOTE_MCP_ENABLED, true)
    )
    val androidRemoteMcpEnabled: StateFlow<Boolean> = _androidRemoteMcpEnabled.asStateFlow()

    private val _androidMcpTunnelState = MutableStateFlow(
        org.snow.mcp.RelayMcpForwarderState(enabled = _androidRemoteMcpEnabled.value, connected = false)
    )
    val androidMcpTunnelState: StateFlow<org.snow.mcp.RelayMcpForwarderState> = _androidMcpTunnelState.asStateFlow()

    private val _authorizedOAuthClients = MutableStateFlow<List<org.snow.mcp.AuthorizedOAuthClientSummary>>(emptyList())
    val authorizedOAuthClients: StateFlow<List<org.snow.mcp.AuthorizedOAuthClientSummary>> = _authorizedOAuthClients.asStateFlow()

    @Volatile
    private var lastCorePendingApprovals: List<PendingApprovalItem> = emptyList()
    private var androidMcpSyncJob: kotlinx.coroutines.Job? = null
    val tokenStorage: SharedPreferencesTokenStorage by lazy { SharedPreferencesTokenStorage(appContext) }
    val certPinStorage: EncryptedCertPinStorage by lazy { EncryptedCertPinStorage(appContext) }
    internal var tokenStorageOverrideForTest: org.snow.security.TokenStorage? = null
    internal var certPinStorageOverrideForTest: org.snow.security.CertPinStorage? = null
    internal var peerHostCertStorageOverrideForTest: org.snow.security.PeerHostCertStorage? = null

    internal val activeTokenStorage: org.snow.security.TokenStorage
        get() = tokenStorageOverrideForTest ?: tokenStorage
    internal val activeCertPinStorage: org.snow.security.CertPinStorage
        get() = certPinStorageOverrideForTest ?: certPinStorage
    internal val activePeerHostCertStorage: org.snow.security.PeerHostCertStorage
        get() = peerHostCertStorageOverrideForTest ?: org.snow.security.EncryptedFilePeerHostCertStorage(appContext)

    val safFolderManager: SafFolderManager by lazy { SafFolderManager(appContext) }
    val pairingFlow: PairingFlow by lazy { PairingFlow(identity, activeTokenStorage) }

    // --- StateFlows ---

    private val _connectionState = MutableStateFlow(ConnectionState.DISCONNECTED)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _uiConnectionState = MutableStateFlow(ConnectionState.DISCONNECTED)
    val uiConnectionState: StateFlow<ConnectionState> = _uiConnectionState.asStateFlow()

    private val _connectedEndpoint = MutableStateFlow<String?>(null)
    val connectedEndpoint: StateFlow<String?> = _connectedEndpoint.asStateFlow()
    val currentTargetHost: String get() = connectedHost.ifBlank { serviceRef?.client?.currentTargetHost ?: "" }

    private val _authState = MutableStateFlow<AuthState>(AuthState.Disconnected)
    val authState: StateFlow<AuthState> = _authState.asStateFlow()

    private val _revocationNotice = MutableStateFlow<String?>(null)
    val revocationNotice: StateFlow<String?> = _revocationNotice.asStateFlow()

    fun clearRevocationNotice() {
        _revocationNotice.value = null
    }

    val pairingState: StateFlow<PairingState> get() = pairingFlow.state

    private val _discoveredPeers = MutableStateFlow<List<DiscoveredPeer>>(emptyList())
    val discoveredPeers: StateFlow<List<DiscoveredPeer>> = _discoveredPeers.asStateFlow()

    private val _savedDevices = MutableStateFlow<List<SavedDevice>>(emptyList())
    val savedDevices: StateFlow<List<SavedDevice>> = _savedDevices.asStateFlow()

    private val _selectedTargetDeviceId = MutableStateFlow<String?>(null)
    val selectedTargetDeviceId: StateFlow<String?> = _selectedTargetDeviceId.asStateFlow()

    private val _connectedPeerSessions = MutableStateFlow<Map<String, ConnectedPeerSession>>(emptyMap())
    val connectedPeerSessions: StateFlow<Map<String, ConnectedPeerSession>> = _connectedPeerSessions.asStateFlow()

    private val inboundPeerSessions = ConcurrentHashMap<String, ConnectedPeerSession>()

    fun selectTargetDevice(deviceId: String?) {
        val clean = deviceId?.trim()?.takeIf { it.isNotBlank() }
        _selectedTargetDeviceId.value = clean
    }

    fun activeSelectedDevice(): SavedDevice? {
        val selId = _selectedTargetDeviceId.value?.trim()?.takeIf { it.isNotBlank() }
        if (selId != null) {
            _savedDevices.value.firstOrNull {
                it.deviceId.equals(selId, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(selId, ignoreCase = true))
            }?.let { return it }
            _connectedPeerSessions.value.values.firstOrNull {
                it.deviceId.equals(selId, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(selId, ignoreCase = true))
            }?.let { sess ->
                return SavedDevice(
                    deviceId = sess.deviceId,
                    deviceName = sess.deviceName,
                    host = sess.host,
                    port = sess.port,
                    snowId = sess.snowId,
                    deviceType = normalizeSavedDeviceType(
                    rawType = sess.deviceType,
                    port = sess.port,
                    transferPort = sess.transferPort,
                    isInbound = sess.isInbound
                ) ?: "pc",
                    permissionProfile = "full_control",
                    transferPort = sess.transferPort,
                    networkId = sess.networkId
                )
            }
        }
        val activeClient = serviceRef?.client
        val activeAuth = _authState.value as? AuthState.Authenticated
        if (activeClient != null && activeClient.connectionState.value == ConnectionState.CONNECTED && activeAuth != null) {
            val authPeerId = activeAuth.peerDeviceId?.trim()?.takeIf { it.isNotBlank() } ?: activeClient.activeTargetDeviceId()
            val curHost = activeClient.currentTargetHost.takeIf { it.isNotBlank() } ?: connectedHost
            _savedDevices.value.firstOrNull { dev ->
                (!authPeerId.isNullOrBlank() && dev.deviceId.equals(authPeerId, ignoreCase = true)) ||
                    (!activeAuth.peerSnowId.isNullOrBlank() && dev.snowId.equals(activeAuth.peerSnowId, ignoreCase = true)) ||
                    (curHost.isNotBlank() && dev.host == curHost)
            }?.let { return it }
            if (authPeerId != null) {
                val isAndroid = activeAuth.peerDeviceType.equals("android", ignoreCase = true) ||
                    activeAuth.peerDeviceType.equals("phone", ignoreCase = true) ||
                    activeClient.currentTargetPort == org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT
                return SavedDevice(
                    deviceId = authPeerId,
                    deviceName = activeAuth.peerDeviceName ?: "Connected Device",
                    host = curHost,
                    port = activeClient.currentTargetPort,
                    snowId = activeAuth.peerSnowId,
                    deviceType = if (isAndroid) "android" else "pc",
                    permissionProfile = activeAuth.permissionProfile ?: "full_control",
                    transferPort = if (isAndroid) org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT else 8766,
                    networkId = activeAuth.peerNetworkId
                )
            }
        }
        _connectedPeerSessions.value.values.firstOrNull()?.let { sess ->
            _savedDevices.value.firstOrNull { it.deviceId.equals(sess.deviceId, ignoreCase = true) }?.let { return it }
            return SavedDevice(
                deviceId = sess.deviceId,
                deviceName = sess.deviceName,
                host = sess.host,
                port = sess.port,
                snowId = sess.snowId,
                deviceType = normalizeSavedDeviceType(
                    rawType = sess.deviceType,
                    port = sess.port,
                    transferPort = sess.transferPort,
                    isInbound = sess.isInbound
                ) ?: "pc",
                permissionProfile = "full_control",
                transferPort = sess.transferPort,
                networkId = sess.networkId
            )
        }
        return _savedDevices.value.firstOrNull()
    }

    fun resolveTargetDeviceType(
        device: SavedDevice? = activeSelectedDevice(),
        state: ConnectionState = _uiConnectionState.value
    ): TargetDeviceType {
        if (state != ConnectionState.CONNECTED) {
            return TargetDeviceType.NONE
        }
        if (device != null) {
            return if (device.isPhone || device.transferPort == org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT) {
                TargetDeviceType.ANDROID_PEER
            } else {
                TargetDeviceType.WINDOWS_PC
            }
        }
        val activeAuth = _authState.value as? AuthState.Authenticated
        if (activeAuth != null) {
            val dt = activeAuth.peerDeviceType?.trim()?.lowercase()
            return if (dt == "android" || dt == "phone") TargetDeviceType.ANDROID_PEER else TargetDeviceType.WINDOWS_PC
        }
        val firstConnected = _connectedPeerSessions.value.values.firstOrNull() ?: return TargetDeviceType.NONE
        return if (firstConnected.deviceType.equals("android", ignoreCase = true) ||
            firstConnected.deviceType.equals("phone", ignoreCase = true) ||
            firstConnected.transferPort == org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
        ) {
            TargetDeviceType.ANDROID_PEER
        } else {
            TargetDeviceType.WINDOWS_PC
        }
    }

    private val localTransportOrchestrator = org.snow.network.TransportOrchestrator()
    private val _transportSnapshots = MutableStateFlow<Map<String, org.snow.network.DeviceTransportSnapshot>>(emptyMap())
    val transportSnapshots: StateFlow<Map<String, org.snow.network.DeviceTransportSnapshot>> = _transportSnapshots.asStateFlow()
    private val _lastTransportError = MutableStateFlow<String?>(null)
    val lastTransportError: StateFlow<String?> = _lastTransportError.asStateFlow()

    @Volatile
    internal var relayActivationVerifierForTest: (suspend (endpoint: String, deviceId: String) -> Pair<Boolean, String>)? = null

    @Volatile
    internal var inboundRemoteSyncVerifierForTest: (suspend (peerId: String) -> Pair<Boolean, String>)? = null

    @Volatile
    internal var onInboundRemoteSyncCompletedForTest: ((peerId: String, ok: Boolean) -> Unit)? = null

    @Volatile
    internal var peerRequestDispatchOverrideForTest: ((action: String, data: Map<String, Any?>, onResponse: (org.snow.protocol.SnowMessage) -> Unit) -> Boolean)? = null

    fun activeTransportOrchestrator(): org.snow.network.TransportOrchestrator =
        serviceRef?.transportOrchestrator ?: localTransportOrchestrator

    fun resolveTransferFallbackTarget(
        failedHost: String,
        failedRoute: org.snow.network.TransportRoute,
        targetDeviceId: String? = null
    ): Pair<String, Int>? {
        val svc = serviceRef
        if (svc != null) {
            return svc.buildTransferFallbackTargets(failedHost, failedRoute, targetDeviceId)
        }
        val peerId = targetDeviceId?.trim()?.takeIf { it.isNotBlank() } ?: failedHost
        val orch = activeTransportOrchestrator()
        orch.selectTransferFallbackTarget(peerId, failedHost, failedRoute)?.let { return it }
        val mode = orch.getMode(peerId)
        if (mode.isSingleRouteOverride() && mode.targetRouteOrNull() == failedRoute) {
            return null
        }
        val dev = _savedDevices.value.firstOrNull { it.deviceId.equals(peerId, ignoreCase = true) } ?: return null
        val fallbackPort = dev.transferPort.takeIf { it in 1..65535 } ?: 8766
        val altHost = (listOf(dev.host) + dev.recentEndpoints.map { it.host })
            .map { it.trim() }
            .firstOrNull { h ->
                h.isNotBlank() &&
                    !h.equals(failedHost.trim(), ignoreCase = true) &&
                    !h.equals("relay", ignoreCase = true) &&
                    (failedRoute != org.snow.network.TransportRoute.USB || !org.snow.network.TransportClassifier.isLoopbackHost(h))
            }
        return altHost?.let { it to fallbackPort }
    }

    internal fun createConfiguredTransferClient(
        targetDeviceIdProviderOverride: (() -> String?)? = null
    ): FileTransferClient {
        val clientRef = serviceRef?.client
        val devIdProvider: () -> String? = targetDeviceIdProviderOverride ?: {
            val c = serviceRef?.client
            c?.activeTargetDeviceId()
                ?: (_authState.value as? AuthState.Authenticated)?.peerDeviceId?.trim()?.takeIf { it.isNotBlank() }
                ?: resolveTargetPeerContext()?.deviceId?.trim()?.takeIf { it.isNotBlank() }
        }
        return FileTransferClient(
            context = appContext,
            deviceId = identity.deviceId,
            certPinStorage = activeCertPinStorage,
            tokenStorage = activeTokenStorage,
            useTls = true,
            targetDeviceIdProvider = devIdProvider
        ).apply {
            transportOrchestrator = activeTransportOrchestrator()
            usbMappingVerifiedProvider = {
                val c = clientRef ?: serviceRef?.client
                c != null &&
                    org.snow.network.TransportClassifier.isLoopbackHost(c.currentTargetHost) &&
                    c.connectionState.value == ConnectionState.CONNECTED
            }
            fallbackTargetProvider = { failedHost, failedRoute ->
                resolveTransferFallbackTarget(failedHost, failedRoute, devIdProvider.invoke())
            }
            targetHostTokenLookup = { host ->
                resolveTransferTokenForHost(host)
            }
            targetHostDeviceLookup = { host ->
                resolveDeviceIdForHost(host)
            }
            onTransferSessionStarted = { tid, fname, dir, host ->
                onTransferSessionStartedFromClient(tid, fname, dir, host)
            }
        }
    }

    internal fun resolveDeviceIdForHost(serverHost: String): String? {
        val cleanHost = serverHost.trim()
        if (cleanHost.isEmpty()) return null
        _connectedPeerSessions.value.values.firstOrNull {
            it.host.equals(cleanHost, ignoreCase = true)
        }?.deviceId?.let { return it }
        _savedDevices.value.firstOrNull { dev ->
            dev.host.equals(cleanHost, ignoreCase = true) ||
                dev.recentEndpoints.any { ep -> ep.host.equals(cleanHost, ignoreCase = true) }
        }?.deviceId?.let { return it }
        _discoveredPeers.value.firstOrNull {
            it.ipAddress.equals(cleanHost, ignoreCase = true)
        }?.deviceId?.let { return it }
        return null
    }

    internal fun resolveTransferTokenForHost(serverHost: String): String? {
        val cleanHost = serverHost.trim()
        if (cleanHost.isEmpty()) return null
        val matchedSess = _connectedPeerSessions.value.values.firstOrNull {
            it.host.equals(cleanHost, ignoreCase = true)
        }
        val matchedSaved = _savedDevices.value.firstOrNull { dev ->
            dev.host.equals(cleanHost, ignoreCase = true) ||
                dev.recentEndpoints.any { ep -> ep.host.equals(cleanHost, ignoreCase = true) }
        }
        val devId = matchedSess?.deviceId ?: matchedSaved?.deviceId
        if (!devId.isNullOrBlank()) {
            activeTokenStorage.getTokenForDevice(devId)?.takeIf { it.isNotBlank() }?.let { return it }
            val peerHostTokens = SharedPreferencesTokenStorage(
                appContext,
                prefName = SharedPreferencesTokenStorage.PEER_HOST_PREFS_NAME
            )
            peerHostTokens.getTokenForDevice(devId)?.takeIf { it.isNotBlank() }?.let { return it }
        }
        return null
    }

    internal fun resolveOrCreateTransferClient(requireConnectedAuth: Boolean = true): FileTransferClient? {
        _fileTransferClient?.let { return it }
        serviceRef?.transferClient?.let { return it }
        if (requireConnectedAuth && !(_authState.value is AuthState.Authenticated && _connectionState.value == ConnectionState.CONNECTED)) {
            return null
        }
        return createConfiguredTransferClient().also { _fileTransferClient = it }
    }

    private val transferListLock = Any()
    private val _activeTransfers = MutableStateFlow<List<ActiveTransferInfo>>(emptyList())
    val activeTransfers: StateFlow<List<ActiveTransferInfo>> = _activeTransfers.asStateFlow()

    val activeTransferJobs = ConcurrentHashMap<String, Job>()

    private val _activeTransfer = MutableStateFlow<ActiveTransferInfo?>(null)
    val activeTransfer: StateFlow<ActiveTransferInfo?> = _activeTransfer.asStateFlow()

    private fun mutateActiveTransfers(transform: (List<ActiveTransferInfo>) -> List<ActiveTransferInfo>): List<ActiveTransferInfo> {
        synchronized(transferListLock) {
            val updated = transform(_activeTransfers.value)
            _activeTransfers.value = updated
            _activeTransfer.value = updated.firstOrNull {
                it.status == "IN_PROGRESS" || it.status == "STARTING"
            } ?: updated.lastOrNull()
            return updated
        }
    }

    internal fun onTransferSessionStartedFromClient(
        serverTransferId: String,
        fileName: String,
        direction: String,
        serverHost: String
    ) {
        if (serverTransferId.isBlank()) return
        mutateActiveTransfers { list ->
            var matched = false
            list.map { item ->
                if (!matched &&
                    item.serverTransferId == null &&
                    item.direction.equals(direction, ignoreCase = true) &&
                    item.fileName == fileName &&
                    (item.status == "IN_PROGRESS" || item.status == "STARTING")
                ) {
                    matched = true
                    item.copy(serverTransferId = serverTransferId)
                } else {
                    item
                }
            }
        }
    }

    private val _pendingApprovals = MutableStateFlow<List<PendingApprovalItem>>(emptyList())
    val pendingApprovals: StateFlow<List<PendingApprovalItem>> = _pendingApprovals.asStateFlow()

    private val _pendingApprovalsCount = MutableStateFlow(0)
    val pendingApprovalsCount: StateFlow<Int> = _pendingApprovalsCount.asStateFlow()

    private val _openApprovalsSheetSignal = MutableStateFlow(0L)
    val openApprovalsSheetSignal: StateFlow<Long> = _openApprovalsSheetSignal.asStateFlow()

    fun requestOpenApprovalsSheet() {
        refreshPendingApprovals(force = true)
        _openApprovalsSheetSignal.value = _openApprovalsSheetSignal.value + 1L
    }

    private val _pendingNetworkDecision = MutableStateFlow<PendingNetworkDecision?>(null)
    val pendingNetworkDecision: StateFlow<PendingNetworkDecision?> = _pendingNetworkDecision.asStateFlow()

    private val _networksState = MutableStateFlow<List<SnowNetworkSummary>>(emptyList())
    val networksState: StateFlow<List<SnowNetworkSummary>> = _networksState.asStateFlow()

    private val _pendingMembershipProposals = MutableStateFlow<List<PendingMembershipProposal>>(emptyList())
    val pendingMembershipProposals: StateFlow<List<PendingMembershipProposal>> = _pendingMembershipProposals.asStateFlow()

    private val _selectedPairingMode = MutableStateFlow("pair_only")
    val selectedPairingMode: StateFlow<String> = _selectedPairingMode.asStateFlow()

    private val _pendingJoinRequests = MutableStateFlow<List<org.snow.network.NetworkJoinRequestRecord>>(emptyList())
    val pendingJoinRequests: StateFlow<List<org.snow.network.NetworkJoinRequestRecord>> = _pendingJoinRequests.asStateFlow()

    private val _activeJoinInvite = MutableStateFlow<NetworkJoinInvite?>(null)
    val activeJoinInvite: StateFlow<NetworkJoinInvite?> = _activeJoinInvite.asStateFlow()

    fun clearActiveJoinInvite() {
        _activeJoinInvite.value = null
    }

    private val _joinNetworkStatus = MutableStateFlow<String?>(null)
    val joinNetworkStatus: StateFlow<String?> = _joinNetworkStatus.asStateFlow()

    private val _activeBridgeInvite = MutableStateFlow<org.snow.network.FederationBridgeCode?>(null)
    val activeBridgeInvite: StateFlow<org.snow.network.FederationBridgeCode?> = _activeBridgeInvite.asStateFlow()

    private val _federationGrants = MutableStateFlow<List<Map<String, Any?>>>(emptyList())
    val federationGrants: StateFlow<List<Map<String, Any?>>> = _federationGrants.asStateFlow()

    private val fallbackConsentEngine by lazy { org.snow.network.NetworkConsentEngine(identity.deviceId) }
    private val fallbackFederationManager by lazy { org.snow.network.FederationBridgeManager() }

    internal var hubRoutingRefreshHookForTest: (() -> Unit)? = null
    internal var customJoinNetworkExecutorForTest: ((networkId: String, pin: String?, qrJson: String?, onComplete: (Boolean, String, String?) -> Unit) -> Unit)? = null
    internal var customFederationHandshakeExecutorForTest: ((targetNetworkId: String, code: String, tier: String, onComplete: (Boolean, Map<String, Any?>?, String?) -> Unit) -> Unit)? = null

    internal fun activeConsentEngine(): org.snow.network.NetworkConsentEngine =
        serviceRef?.peerHostManager?.getOrInitConsentEngine(identity.deviceId) ?: fallbackConsentEngine

    internal fun activeFederationManager(): org.snow.network.FederationBridgeManager =
        serviceRef?.peerHostManager?.federationBridgeManager ?: fallbackFederationManager

    fun setSelectedPairingMode(mode: String) {
        val norm = when (mode.trim().lowercase()) {
            "pair_only", "join_network", "invite_peers", "merge_network" -> mode.trim().lowercase()
            else -> "pair_only"
        }
        _selectedPairingMode.value = norm
    }

    private val completedRelayDownloads = ConcurrentHashMap<String, File>()
    private val stagedIncomingClipRelayFiles = ConcurrentHashMap<String, Pair<File, String>>()

    private val approvalsFetchInFlight = java.util.concurrent.atomic.AtomicBoolean(false)
    private val approvalsPendingQueued = java.util.concurrent.atomic.AtomicBoolean(false)
    private val approvalsEpoch = java.util.concurrent.atomic.AtomicLong(0L)

    private val _phoneTelemetry = MutableStateFlow(PhoneTelemetry.UNAVAILABLE)
    val phoneTelemetry: StateFlow<PhoneTelemetry> = _phoneTelemetry.asStateFlow()

    private val _pcTelemetry = MutableStateFlow(PcTelemetry.UNAVAILABLE)
    val pcTelemetry: StateFlow<PcTelemetry> = _pcTelemetry.asStateFlow()

    private val _terminalState = MutableStateFlow(TerminalExecutionState())
    val terminalState: StateFlow<TerminalExecutionState> = _terminalState.asStateFlow()

    private val _logs = MutableStateFlow<List<UiLogEntry>>(emptyList())
    val logs: StateFlow<List<UiLogEntry>> = _logs.asStateFlow()

    // Phase 26A & Stage 6C Live Screen Sharing state (outbound & multi-sender incoming viewer)
    data class IncomingScreenStream(
        val senderId: String,
        val senderName: String,
        val senderPlatform: String,
        val sessionId: String,
        val frameSeq: Long,
        val width: Int,
        val height: Int,
        val fps: Float,
        val routeBadge: String,
        val timestampMs: Long,
        val frameBytes: ByteArray
    )

    data class ScreenShareTarget(
        val deviceId: String,
        val deviceName: String,
        val platform: String,
        val routeBadge: String
    )

    private val _screenShareState = MutableStateFlow(LiveScreenStreamHandler.StreamState.IDLE)
    val screenShareState: StateFlow<LiveScreenStreamHandler.StreamState> = _screenShareState.asStateFlow()

    private val _incomingScreenStreams = MutableStateFlow<Map<String, IncomingScreenStream>>(emptyMap())
    val incomingScreenStreams: StateFlow<Map<String, IncomingScreenStream>> = _incomingScreenStreams.asStateFlow()

    private val _selectedIncomingSenderId = MutableStateFlow<String?>(null)
    val selectedIncomingSenderId: StateFlow<String?> = _selectedIncomingSenderId.asStateFlow()

    private val _pendingScreenShareTargets = MutableStateFlow<List<String>>(emptyList())
    val pendingScreenShareTargets: StateFlow<List<String>> = _pendingScreenShareTargets.asStateFlow()

    private val _selectedScreenQuality = MutableStateFlow(org.snow.capabilities.ScreenQualityProfile.BALANCED)
    val selectedScreenQuality: StateFlow<org.snow.capabilities.ScreenQualityProfile> = _selectedScreenQuality.asStateFlow()

    fun setScreenQualityProfile(profile: org.snow.capabilities.ScreenQualityProfile) {
        _selectedScreenQuality.value = profile
    }

    private var incomingStreamPollJob: Job? = null
    private var relayScreenExpiryJob: Job? = null
    @Volatile
    internal var screenClockMsProvider: () -> Long = { System.currentTimeMillis() }

    // Phase 26A Camera Delivery State Machine
    enum class CameraDeliveryStatus {
        IDLE,
        CAPTURING,
        UPLOADING,
        DELIVERED,
        FAILED
    }

    data class CameraDeliveryInfo(
        val status: CameraDeliveryStatus = CameraDeliveryStatus.IDLE,
        val fileName: String? = null,
        val error: String? = null
    )

    private val _cameraDelivery = MutableStateFlow(CameraDeliveryInfo())
    val cameraDelivery: StateFlow<CameraDeliveryInfo> = _cameraDelivery.asStateFlow()

    // Phase 26B / V7 Shared Clipboard Buffer DTO & State
    data class ClipboardFileEntryDto(
        val index: Int = 0,
        val name: String,
        val sizeBytes: Long,
        val mimeType: String,
        val sha256: String,
        val transferId: String? = null,
        val transferPort: Int = 8766
    )

    data class ClipboardItemDto(
        val itemId: String,
        val type: String,
        val sourceDevice: String,
        val previewText: String,
        val sizeBytes: Long,
        val timestamp: Double,
        val isPinned: Boolean,
        val eventId: String = "",
        val seq: Long = 0L,
        val originDeviceId: String = "",
        val sha256: String = "",
        val mimeType: String = "",
        val fileManifest: List<ClipboardFileEntryDto> = emptyList()
    )

    private val _clipboardBufferItems = MutableStateFlow<List<ClipboardItemDto>>(emptyList())
    val clipboardBufferItems: StateFlow<List<ClipboardItemDto>> = _clipboardBufferItems.asStateFlow()
    private val localClipboardFullTextById = java.util.concurrent.ConcurrentHashMap<String, String>()

    // Desktop Wallpaper Preview StateFlow
    private val _desktopWallpaper = MutableStateFlow<android.graphics.Bitmap?>(null)
    val desktopWallpaper: StateFlow<android.graphics.Bitmap?> = _desktopWallpaper.asStateFlow()

    // Phase 27 Direct Phone-to-Phone Peer Host state
    private val _peerHostState = MutableStateFlow(org.snow.network.PeerHostState())
    val peerHostState: StateFlow<org.snow.network.PeerHostState> = _peerHostState.asStateFlow()
    private val _adoptedNetworkId = MutableStateFlow(
        appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
            .getString(PREF_KEY_ADOPTED_NETWORK_ID, null)
            ?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
    )
    val adoptedNetworkId: StateFlow<String?> = _adoptedNetworkId.asStateFlow()
    private val _permissionProfileState = MutableStateFlow("full_control")
    val permissionProfileState: StateFlow<String> = _permissionProfileState.asStateFlow()
    private var peerHostJob: Job? = null
    private var snowIdResolveJob: Job? = null

    fun adoptNetworkId(networkId: String?) {
        val clean = networkId?.trim()?.uppercase()?.takeIf {
            it.matches(Regex("^SNW-NET-[A-Z0-9]{8}$"))
        } ?: return
        appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
            .edit().putString(PREF_KEY_ADOPTED_NETWORK_ID, clean).apply()
        _adoptedNetworkId.value = clean
        serviceRef?.peerHostManager?.setConfiguredNetworkId(clean)
    }

    fun getEffectiveNetworkId(): String? = _adoptedNetworkId.value

    fun getAllEffectiveNetworkIds(): List<String> {
        val regex = Regex("^SNW-NET-[A-Z0-9]{8}$")
        val ids = LinkedHashSet<String>()
        _adoptedNetworkId.value?.trim()?.uppercase()?.takeIf { regex.matches(it) }?.let { ids.add(it) }
        val prefs = appContext.getSharedPreferences("snow_network_memberships", Context.MODE_PRIVATE)
        prefs.getString("network_ids_csv", "")?.split(",")?.forEach { raw ->
            val clean = raw.trim().uppercase()
            if (regex.matches(clean)) ids.add(clean)
        }
        _networksState.value.forEach { summary ->
            val clean = summary.networkId.trim().uppercase()
            if (regex.matches(clean)) ids.add(clean)
        }
        _savedDevices.value.forEach { dev ->
            if (!dev.relationship.equals("direct_peer", ignoreCase = true) &&
                !dev.relationship.equals("external_network", ignoreCase = true)
            ) {
                dev.networkId?.trim()?.uppercase()?.takeIf { regex.matches(it) }?.let { ids.add(it) }
            }
        }
        return ids.toList()
    }

    /**
     * Collect canonical uppercase SNW-XXXX-XXXX identifiers across ALL paired devices
     * (including direct_peer and federated peers) so Render Hub always registers bilateral
     * pair_<A>_<B> routing groups even when one device is in a network and another is standalone.
     */
    fun getAllEffectivePeerSnowIds(additionalSnowIds: Collection<String> = emptyList()): List<String> {
        val selfSnowId = runCatching { getPermanentDeviceKeyIdentity().snowId }.getOrNull().orEmpty()
        val raw = mutableListOf<String>()
        _savedDevices.value.forEach { dev ->
            dev.snowId?.takeIf { it.isNotBlank() }?.let { raw.add(it) }
            if (org.snow.security.DeviceKeyIdentity.SNOW_ID_REGEX.matches(dev.deviceId.trim().uppercase())) {
                raw.add(dev.deviceId)
            }
        }
        _connectedPeerSessions.value.values.forEach { sess ->
            sess.snowId?.takeIf { it.isNotBlank() }?.let { raw.add(it) }
        }
        raw.addAll(additionalSnowIds)
        return org.snow.security.DeviceKeyIdentity.normalizePeerSnowIds(raw, selfSnowId = selfSnowId)
    }

    private fun persistNetworkIdsSet(networkIds: Collection<String>) {
        val regex = Regex("^SNW-NET-[A-Z0-9]{8}$")
        val clean = networkIds.map { it.trim().uppercase() }.filter { regex.matches(it) }.distinct()
        appContext.getSharedPreferences("snow_network_memberships", Context.MODE_PRIVATE)
            .edit().putString("network_ids_csv", clean.joinToString(",")).apply()
    }

    private fun persistNetworksSnapshot(summaries: List<SnowNetworkSummary>) {
        val arr = org.json.JSONArray()
        for (s in summaries) {
            val obj = org.json.JSONObject().apply {
                put("network_id", s.networkId)
                put("network_name", s.networkName)
                put("approval_policy", s.approvalPolicy)
                put("head_device_id", s.headDeviceId)
                put("head_snow_id", s.headSnowId)
                put("head_device_name", s.headDeviceName)
                put("join_policy", s.joinPolicy)
                put("member_ids", org.json.JSONArray(s.memberDeviceIds))
                val mArr = org.json.JSONArray()
                for (m in s.members) {
                    mArr.put(org.json.JSONObject().apply {
                        put("device_id", m.deviceId)
                        put("snow_id", m.snowId)
                        put("device_name", m.deviceName)
                        put("device_type", m.deviceType)
                        put("is_head", m.isHead)
                        put("role", m.role)
                    })
                }
                put("members", mArr)
            }
            arr.put(obj)
        }
        appContext.getSharedPreferences("snow_network_memberships", Context.MODE_PRIVATE)
            .edit().putString("networks_json", arr.toString()).apply()
    }

    private fun loadPersistedNetworks() {
        val prefs = appContext.getSharedPreferences("snow_network_memberships", Context.MODE_PRIVATE)
        val raw = prefs.getString("networks_json", null)
        if (raw.isNullOrBlank()) return
        try {
            val arr = org.json.JSONArray(raw)
            val eng = activeConsentEngine()
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val nid = obj.optString("network_id").trim().uppercase()
                if (!nid.matches(Regex("^SNW-NET-[A-Z0-9]{8}$"))) continue
                val membersList = mutableListOf<Map<String, Any?>>()
                val mArr = obj.optJSONArray("members")
                if (mArr != null) {
                    for (j in 0 until mArr.length()) {
                        val mo = mArr.optJSONObject(j) ?: continue
                        membersList.add(
                            mapOf(
                                "device_id" to mo.optString("device_id"),
                                "snow_id" to mo.optString("snow_id"),
                                "device_name" to mo.optString("device_name"),
                                "device_type" to mo.optString("device_type", "android")
                            )
                        )
                    }
                }
                val idList = mutableListOf<String>()
                obj.optJSONArray("member_ids")?.let { idArr ->
                    for (j in 0 until idArr.length()) {
                        idArr.optString(j).trim().takeIf { it.isNotEmpty() }?.let { idList.add(it) }
                    }
                }
                eng.applyRosterSync(
                    senderDeviceId = null,
                    rosterMap = mapOf(
                        "network_id" to nid,
                        "network_name" to obj.optString("network_name", "SNOW Network"),
                        "head_device_id" to obj.optString("head_device_id"),
                        "head_snow_id" to obj.optString("head_snow_id"),
                        "head_device_name" to obj.optString("head_device_name"),
                        "join_policy" to obj.optString("join_policy", "head_only"),
                        "members" to membersList,
                        "member_ids" to idList
                    )
                )
            }
        } catch (_: Exception) {}
    }

    private fun persistFederationGrantsSnapshot() {
        val raw = activeFederationManager().exportGrantsJson()
        appContext.getSharedPreferences("snow_federation_state", Context.MODE_PRIVATE)
            .edit().putString("grants_json", raw).apply()
        _federationGrants.value = activeFederationManager().listGrants(activeOnly = false).map { it.toMap() }
    }

    private fun loadPersistedFederationGrants() {
        val raw = appContext.getSharedPreferences("snow_federation_state", Context.MODE_PRIVATE)
            .getString("grants_json", null)
        if (!raw.isNullOrBlank()) {
            activeFederationManager().importGrantsJson(raw)
        }
        _federationGrants.value = activeFederationManager().listGrants(activeOnly = false).map { it.toMap() }
    }

    fun getActiveFederatedNetworkIds(): List<String> =
        activeFederationManager().getActiveFederatedNetworkIds()

    fun refreshRoutingOnHub() {
        appContext.getSharedPreferences("snow_relay_security", Context.MODE_PRIVATE)
            .edit().remove("relay_hub_token_routing_sig").apply()
        hubRoutingRefreshHookForTest?.invoke()
        serviceRef?.triggerHubRoutingRefresh()
    }

    fun getStoredApprovalPolicy(networkId: String): String {
        return org.snow.network.NetworkConsentEngine.POLICY_ALL_MEMBERS
    }

    private fun toSnowNetworkSummary(raw: Map<*, *>): SnowNetworkSummary? {
        val nid = (raw["network_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() } ?: return null
        val netName = (raw["network_name"] as? String)?.trim()?.ifBlank { "SNOW Network" } ?: "SNOW Network"
        val headId = ((raw["head_device_id"] as? String) ?: (raw["owner_device_id"] as? String))?.trim().orEmpty()
        val headSnow = (raw["head_snow_id"] as? String)?.trim()?.uppercase().orEmpty()
        val headName = (raw["head_device_name"] as? String)?.trim().orEmpty()
        val joinPol = (raw["join_policy"] as? String)?.trim()?.lowercase()?.ifBlank { "head_only" } ?: "head_only"
        val localSnow = runCatching { getPermanentDeviceKeyIdentity().snowId }.getOrNull().orEmpty()
        val rawMembers = raw["members"] as? List<*>
        val memberSummaries = mutableListOf<SnowNetworkMemberSummary>()
        val memberIds = linkedSetOf<String>()
        rawMembers?.forEach { entry ->
            when (entry) {
                is Map<*, *> -> {
                    val did = (entry["device_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: return@forEach
                    memberIds.add(did)
                    val mSnow = (entry["snow_id"] as? String)?.trim()?.uppercase().orEmpty()
                    val mName = (entry["device_name"] as? String)?.trim()?.ifBlank { did }
                        ?: _savedDevices.value.firstOrNull { it.deviceId.equals(did, true) }?.deviceName
                        ?: if (did == identity.deviceId) identity.deviceName else did
                    val mType = (entry["device_type"] as? String)?.trim()?.lowercase()?.ifBlank { "android" } ?: "android"
                    val isHeadMem = (entry["is_head"] as? Boolean) == true ||
                        (entry["role"] as? String)?.equals("head", ignoreCase = true) == true ||
                        (entry["role"] as? String)?.equals("owner", ignoreCase = true) == true ||
                        (headId.isNotBlank() && did == headId)
                    memberSummaries.add(
                        SnowNetworkMemberSummary(
                            deviceId = did,
                            snowId = mSnow.ifBlank { if (did == identity.deviceId) localSnow else "" },
                            deviceName = mName,
                            deviceType = mType,
                            isHead = isHeadMem,
                            role = if (isHeadMem) "head" else "member"
                        )
                    )
                }
                else -> {
                    val did = entry?.toString()?.trim()?.takeIf { it.isNotEmpty() } ?: return@forEach
                    memberIds.add(did)
                    val isH = headId.isNotBlank() && did == headId
                    val savedMatch = _savedDevices.value.firstOrNull { it.deviceId.equals(did, true) }
                    memberSummaries.add(
                        SnowNetworkMemberSummary(
                            deviceId = did,
                            snowId = savedMatch?.snowId.orEmpty(),
                            deviceName = savedMatch?.deviceName ?: if (did == identity.deviceId) identity.deviceName else did,
                            deviceType = savedMatch?.deviceType ?: "android",
                            isHead = isH,
                            role = if (isH) "head" else "member"
                        )
                    )
                }
            }
        }
        val rawIds = raw["member_ids"] as? List<*>
        rawIds?.forEach { item ->
            val did = item?.toString()?.trim()?.takeIf { it.isNotEmpty() } ?: return@forEach
            if (memberIds.add(did)) {
                val isH = headId.isNotBlank() && did == headId
                val savedMatch = _savedDevices.value.firstOrNull { it.deviceId.equals(did, true) }
                memberSummaries.add(
                    SnowNetworkMemberSummary(
                        deviceId = did,
                        snowId = savedMatch?.snowId.orEmpty(),
                        deviceName = savedMatch?.deviceName ?: if (did == identity.deviceId) identity.deviceName else did,
                        deviceType = savedMatch?.deviceType ?: "android",
                        isHead = isH,
                        role = if (isH) "head" else "member"
                    )
                )
            }
        }
        val effHead = headId.ifBlank { memberSummaries.firstOrNull { it.isHead }?.deviceId ?: memberIds.firstOrNull().orEmpty() }
        val effHeadName = headName.ifBlank {
            memberSummaries.firstOrNull { it.deviceId == effHead }?.deviceName
                ?: if (effHead == identity.deviceId) identity.deviceName else effHead
        }
        val effHeadSnow = headSnow.ifBlank {
            memberSummaries.firstOrNull { it.deviceId == effHead }?.snowId
                ?: if (effHead == identity.deviceId) localSnow else ""
        }
        val normalizedMembers = memberSummaries.map { m ->
            val isH = effHead.isNotBlank() && m.deviceId == effHead
            m.copy(isHead = isH, role = if (isH) "head" else "member")
        }
        val isLocalHead = effHead.isNotBlank() && effHead.equals(identity.deviceId, ignoreCase = true)
        return SnowNetworkSummary(
            networkId = nid,
            approvalPolicy = (raw["approval_policy"] as? String)?.trim()?.lowercase()
                ?: org.snow.network.NetworkConsentEngine.POLICY_ALL_MEMBERS,
            memberDeviceIds = memberIds.toList(),
            networkName = netName,
            headDeviceId = effHead,
            headSnowId = effHeadSnow,
            headDeviceName = effHeadName,
            isLocalHead = isLocalHead,
            members = normalizedMembers,
            joinPolicy = joinPol
        )
    }

    fun syncNetworksStateFromLocalData() {
        val hostNets = activeConsentEngine().listNetworksForDevice(identity.deviceId).map { it.toMap() }
        val hostByNetId = linkedMapOf<String, SnowNetworkSummary>()
        for (raw in hostNets) {
            val summary = toSnowNetworkSummary(raw) ?: continue
            hostByNetId[summary.networkId] = summary
        }
        val memberDeviceNets = _savedDevices.value.filter {
            it.relationship.equals("member", true) &&
                !it.networkId.isNullOrBlank()
        }.mapNotNull { it.networkId?.trim()?.uppercase() }.distinct()
        val adopted = _adoptedNetworkId.value?.trim()?.uppercase()?.takeIf {
            it.matches(Regex("^SNW-NET-[A-Z0-9]{8}$"))
        }
        val allIds = (hostByNetId.keys + memberDeviceNets + listOfNotNull(adopted)).distinct()
        persistNetworkIdsSet(allIds)
        val localSnow = runCatching { getPermanentDeviceKeyIdentity().snowId }.getOrNull().orEmpty()
        val summaries = allIds.map { netId ->
            val existingHost = hostByNetId[netId]
            if (existingHost != null) {
                existingHost
            } else {
                val fromDevices = _savedDevices.value.filter {
                    it.relationship.equals("member", true) && it.networkId.equals(netId, ignoreCase = true)
                }
                val memberIds = (fromDevices.map { it.deviceId } + listOf(identity.deviceId)).filter { it.isNotBlank() }.distinct()
                val guessHead = fromDevices.firstOrNull { it.trustTier.equals("owner", true) }
                val headId = guessHead?.deviceId ?: identity.deviceId
                val headName = guessHead?.deviceName ?: identity.deviceName
                val headSnow = guessHead?.snowId ?: if (headId == identity.deviceId) localSnow else ""
                val members = memberIds.map { mid ->
                    val sd = fromDevices.firstOrNull { it.deviceId == mid }
                    val isH = mid == headId
                    SnowNetworkMemberSummary(
                        deviceId = mid,
                        snowId = sd?.snowId ?: if (mid == identity.deviceId) localSnow else "",
                        deviceName = sd?.deviceName ?: if (mid == identity.deviceId) identity.deviceName else mid,
                        deviceType = sd?.deviceType ?: "android",
                        isHead = isH,
                        role = if (isH) "head" else "member"
                    )
                }
                SnowNetworkSummary(
                    networkId = netId,
                    approvalPolicy = org.snow.network.NetworkConsentEngine.POLICY_ALL_MEMBERS,
                    memberDeviceIds = memberIds,
                    networkName = "SNOW Network",
                    headDeviceId = headId,
                    headSnowId = headSnow,
                    headDeviceName = headName,
                    isLocalHead = headId == identity.deviceId,
                    members = members,
                    joinPolicy = "head_only"
                )
            }
        }
        _networksState.value = summaries
        persistNetworksSnapshot(summaries)
    }

    private fun broadcastNetworkActionToMembers(
        memberIds: Collection<String>,
        action: String,
        payload: Map<String, Any?>
    ) {
        val targets = memberIds.map { it.trim() }
            .filter { it.isNotEmpty() && !it.equals(identity.deviceId, ignoreCase = true) }
            .distinct()
        if (targets.isEmpty()) return
        serviceRef?.peerHostManager?.broadcastControlActionToPeers(targets, action, payload)
        targets.forEach { tid ->
            val poolCli = serviceRef?.getConnectedPoolClient(tid)
            if (poolCli != null) {
                poolCli.sendRequest(action, payload) { _ -> }
                return@forEach
            }
            val mainCli = serviceRef?.client
            val mainAuth = mainCli?.authState?.value as? AuthState.Authenticated
            if (mainCli != null && mainCli.connectionState.value == ConnectionState.CONNECTED &&
                mainAuth != null && (mainAuth.peerDeviceId.equals(tid, true) || mainCli.activeTargetDeviceId().equals(tid, true))
            ) {
                mainCli.sendRequest(action, payload) { _ -> }
                return@forEach
            }
            val rc = serviceRef?.relayClient
            if (rc != null && rc.isHubAuthenticated() && rc.isPeerTunnelEstablished(tid)) {
                rc.sendRequest(tid, action, payload) { _ -> }
            }
        }
    }

    @JvmOverloads
    fun createNetwork(
        name: String,
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, SnowNetworkSummary?, String?) -> Unit)? = null
    ) {
        val localSnow = runCatching { getPermanentDeviceKeyIdentity().snowId }.getOrNull().orEmpty()
        val res = activeConsentEngine().createExplicitNetwork(
            name = name,
            headDeviceId = identity.deviceId,
            headSnowId = localSnow,
            headDeviceName = identity.deviceName,
            headDeviceType = "android",
            principal = principal
        )
        if (!res.success || res.network == null) {
            onComplete?.invoke(false, null, res.errorMessage ?: "Failed creating network.")
            return
        }
        val net = res.network
        adoptNetworkId(net.networkId)
        persistNetworkIdsSet((getAllEffectiveNetworkIds() + net.networkId).distinct())
        syncNetworksStateFromLocalData()
        val summary = _networksState.value.firstOrNull { it.networkId == net.networkId } ?: toSnowNetworkSummary(net.toMap())
        broadcastNetworkActionToMembers(net.memberDeviceIds, "network_roster_sync", net.toMap())
        refreshRoutingOnHub()
        appendLog("INFO", TAG, "Created network '${net.networkName}' (${net.networkId}) with local device as Network Head.")
        onComplete?.invoke(true, summary, "Created network '${net.networkName}' (${net.networkId}).")
    }

    @JvmOverloads
    fun transferNetworkHead(
        networkId: String,
        targetDeviceId: String,
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        val cleanNet = networkId.trim().uppercase(Locale.ROOT)
        val cleanTarget = targetDeviceId.trim()
        val targetSaved = _savedDevices.value.firstOrNull { it.deviceId.equals(cleanTarget, ignoreCase = true) }
        val res = activeConsentEngine().transferHead(
            networkId = cleanNet,
            actingDeviceId = identity.deviceId,
            targetDeviceId = cleanTarget,
            targetSnowId = targetSaved?.snowId.orEmpty(),
            targetDeviceName = targetSaved?.deviceName.orEmpty(),
            principal = principal
        )
        if (!res.success || res.network == null) {
            onComplete?.invoke(false, res.errorMessage ?: "Failed transferring Network Head role.")
            return
        }
        val rosterPayload = res.network.toMap().toMutableMap().apply {
            put("event", "network_head_transfer")
        }
        syncNetworksStateFromLocalData()
        broadcastNetworkActionToMembers(res.network.memberDeviceIds, "network_roster_sync", rosterPayload)
        refreshRoutingOnHub()
        appendLog("INFO", TAG, "Transferred Network Head for $cleanNet to $cleanTarget.")
        onComplete?.invoke(true, "Transferred Network Head to ${res.network.headDeviceName.ifBlank { cleanTarget }}.")
    }

    @JvmOverloads
    fun leaveNetwork(
        networkId: String,
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        val cleanNet = networkId.trim().uppercase(Locale.ROOT)
        val eng = activeConsentEngine()
        val beforeMembers = eng.getNetwork(cleanNet)?.memberDeviceIds?.toList().orEmpty()
        val wasLocalHead = eng.isHead(cleanNet, identity.deviceId)
        val res = eng.removeOrLeaveMember(
            networkId = cleanNet,
            actingDeviceId = identity.deviceId,
            targetDeviceId = identity.deviceId,
            principal = principal
        )
        if (!res.success) {
            onComplete?.invoke(false, res.errorMessage ?: "Failed leaving network.")
            return
        }
        if (!wasLocalHead) {
            val headId = eng.getNetwork(cleanNet)?.effectiveHeadId()
                ?: _networksState.value.firstOrNull { it.networkId == cleanNet }?.headDeviceId
            if (!headId.isNullOrBlank() && headId != identity.deviceId) {
                sendToActivePeerOrRelay(
                    "network_member_remove",
                    mapOf("network_id" to cleanNet, "member_id" to identity.deviceId),
                    targetDeviceId = headId
                ) { _ -> }
            }
        }
        val rosterPayload = (res.network?.toMap() ?: mapOf(
            "network_id" to cleanNet,
            "dissolved" to true,
            "removed_device_id" to identity.deviceId
        )).toMutableMap().apply { put("event", "network_member_remove") }
        if (wasLocalHead) {
            broadcastNetworkActionToMembers(beforeMembers, "network_roster_sync", rosterPayload)
        }
        if (_adoptedNetworkId.value.equals(cleanNet, ignoreCase = true)) {
            val remainingNet = eng.listNetworksForDevice(identity.deviceId).firstOrNull()?.networkId
            applyHostNegotiatedNetworkId(remainingNet)
        }
        // Revert saved devices belonging exclusively to this network back to direct_peer
        synchronized(savedDevicesLock) {
            val updated = _savedDevices.value.map { dev ->
                if (dev.networkId.equals(cleanNet, ignoreCase = true)) {
                    dev.copy(relationship = "direct_peer", networkId = null)
                } else {
                    dev
                }
            }
            _savedDevices.value = updated
            appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
                .edit().putString("devices_json", serializeSavedDevices(updated)).apply()
        }
        _pendingJoinRequests.value = _pendingJoinRequests.value.filterNot { it.networkId.equals(cleanNet, true) }
        syncNetworksStateFromLocalData()
        refreshRoutingOnHub()
        onComplete?.invoke(true, if (res.dissolved) "Left and dissolved network $cleanNet." else "Left network $cleanNet.")
    }

    @JvmOverloads
    fun removeNetworkMember(
        networkId: String,
        memberId: String,
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        val cleanNet = networkId.trim().uppercase(Locale.ROOT)
        val cleanMem = memberId.trim()
        val eng = activeConsentEngine()
        val beforeMembers = eng.getNetwork(cleanNet)?.memberDeviceIds?.toList().orEmpty()
        val res = eng.removeOrLeaveMember(
            networkId = cleanNet,
            actingDeviceId = identity.deviceId,
            targetDeviceId = cleanMem,
            principal = principal
        )
        if (!res.success) {
            onComplete?.invoke(false, res.errorMessage ?: "Failed removing network member.")
            return
        }
        val rosterPayload = (res.network?.toMap() ?: mapOf(
            "network_id" to cleanNet,
            "dissolved" to true,
            "removed_device_id" to cleanMem
        )).toMutableMap().apply { put("event", "network_member_remove") }
        broadcastNetworkActionToMembers(beforeMembers, "network_roster_sync", rosterPayload)
        synchronized(savedDevicesLock) {
            val updated = _savedDevices.value.map { dev ->
                if (dev.deviceId.equals(cleanMem, true) && dev.networkId.equals(cleanNet, true)) {
                    dev.copy(relationship = "direct_peer", networkId = null)
                } else {
                    dev
                }
            }
            _savedDevices.value = updated
            appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
                .edit().putString("devices_json", serializeSavedDevices(updated)).apply()
        }
        if (cleanMem == identity.deviceId && _adoptedNetworkId.value.equals(cleanNet, true)) {
            applyHostNegotiatedNetworkId(eng.listNetworksForDevice(identity.deviceId).firstOrNull()?.networkId)
        }
        syncNetworksStateFromLocalData()
        refreshRoutingOnHub()
        onComplete?.invoke(true, "Removed $cleanMem from $cleanNet.")
    }

    fun onInboundNetworkRosterSynced(senderId: String?, outcome: org.snow.network.NetworkConsentEngine.NetworkMutationResult) {
        val netId = outcome.networkId ?: outcome.network?.networkId
        if (outcome.dissolved || outcome.removedLocal) {
            if (!netId.isNullOrBlank()) {
                if (_adoptedNetworkId.value.equals(netId, ignoreCase = true)) {
                    val nextNet = activeConsentEngine().listNetworksForDevice(identity.deviceId).firstOrNull()?.networkId
                    applyHostNegotiatedNetworkId(nextNet)
                }
                synchronized(savedDevicesLock) {
                    val updated = _savedDevices.value.map { dev ->
                        if (dev.networkId.equals(netId, true)) dev.copy(relationship = "direct_peer", networkId = null) else dev
                    }
                    _savedDevices.value = updated
                    appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
                        .edit().putString("devices_json", serializeSavedDevices(updated)).apply()
                }
            }
        } else if (outcome.network != null) {
            val net = outcome.network
            if (identity.deviceId in net.memberDeviceIds) {
                applyNonConflictingNetworkAdoption(net.networkId)
                synchronized(savedDevicesLock) {
                    val updated = _savedDevices.value.map { dev ->
                        if (dev.deviceId in net.memberDeviceIds) {
                            dev.copy(
                                relationship = "member",
                                networkId = net.networkId,
                                trustTier = if (dev.deviceId == net.effectiveHeadId()) "owner" else "peer"
                            )
                        } else {
                            dev
                        }
                    }
                    _savedDevices.value = updated
                    appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
                        .edit().putString("devices_json", serializeSavedDevices(updated)).apply()
                }
            }
        }
        syncNetworksStateFromLocalData()
        refreshRoutingOnHub()
    }

    fun onInboundNetworkJoinRequest(req: org.snow.network.NetworkJoinRequestRecord) {
        val cur = _pendingJoinRequests.value.filterNot { it.requestId == req.requestId }
        _pendingJoinRequests.value = listOf(req) + cur
        appendLog("INFO", TAG, "Pending Head join request from ${req.requesterName} (${req.requesterDeviceId}) for ${req.networkId}")
    }

    fun onInboundNetworkJoinDecision(payload: Map<String, Any?>) {
        val status = (payload["status"] as? String)?.trim()?.uppercase().orEmpty()
        val netId = (payload["network_id"] as? String)?.trim()?.uppercase().orEmpty()
        if (status == "JOINED" || status == "APPROVED") {
            _joinNetworkStatus.value = "Joined network $netId!"
            if (netId.isNotBlank()) {
                adoptNetworkId(netId)
            }
            syncNetworksStateFromLocalData()
            refreshRoutingOnHub()
        } else {
            val reason = (payload["message"] as? String)?.takeIf { it.isNotBlank() }
                ?: "Join request for $netId was declined by the Network Head."
            _joinNetworkStatus.value = reason
        }
    }

    @JvmOverloads
    fun generateNetworkJoinCode(
        networkId: String,
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, NetworkJoinInvite?, String?) -> Unit)? = null
    ) {
        if (org.snow.network.FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            onComplete?.invoke(false, null, "${org.snow.network.FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from generating Network Join codes.")
            return
        }
        val cleanNet = networkId.trim().uppercase(Locale.ROOT)
        val eng = activeConsentEngine()
        val net = eng.getNetwork(cleanNet)
        if (net == null) {
            onComplete?.invoke(false, null, "NETWORK_NOT_FOUND: Network '$cleanNet' not found.")
            return
        }
        if (net.effectiveHeadId() != identity.deviceId) {
            onComplete?.invoke(false, null, "${org.snow.network.NetworkConsentEngine.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can generate Join PIN/QR.")
            return
        }
        val localSnow = runCatching { getPermanentDeviceKeyIdentity().snowId }.getOrNull().orEmpty()
        val hostMgr = serviceRef?.peerHostManager
        val hubBase = runCatching { getDefaultHubUrl(allowDevLoopback = allowDevLoopbackForTest) }.getOrNull()
        val invite = if (hostMgr != null) {
            val pair = hostMgr.generateNetworkJoinPinAndQr(
                networkId = cleanNet,
                networkName = net.networkName,
                headDeviceId = identity.deviceId,
                headSnowId = localSnow,
                hubUrl = hubBase,
                ttlMs = 120_000L
            ) ?: run {
                onComplete?.invoke(false, null, "Failed generating Network Join credentials.")
                return
            }
            val (cred, initialQr, _) = pair
            serviceRef?.ensureStandbyRelayForPairing()
            NetworkJoinInvite(
                networkId = cleanNet,
                networkName = net.networkName,
                pin = cred.pin,
                handshakeToken = cred.handshakeToken,
                qrJson = initialQr,
                rendezvousId = cred.rendezvousId,
                expiresAtMs = cred.expiresAtMs,
                ttlSeconds = 120L
            )
        } else {
            val now = System.currentTimeMillis()
            val pinVal = String.format("%06d", java.security.SecureRandom().nextInt(1_000_000))
            val tok = java.util.UUID.randomUUID().toString().replace("-", "")
            val qr = org.json.JSONObject().apply {
                put("v", 2)
                put("kind", "network_join")
                put("network_id", cleanNet)
                put("network_name", net.networkName)
                put("head_device_id", identity.deviceId)
                if (localSnow.isNotBlank()) put("head_snow_id", localSnow)
                put("pin", pinVal)
                put("handshake_token", tok)
                put("ips", org.json.JSONArray())
                put("port", org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT)
                hubBase?.let { put("hub_url", it) }
                put("exp", (now + 120_000L) / 1000L)
            }.toString()
            NetworkJoinInvite(
                networkId = cleanNet,
                networkName = net.networkName,
                pin = pinVal,
                handshakeToken = tok,
                qrJson = qr,
                rendezvousId = null,
                expiresAtMs = now + 120_000L,
                ttlSeconds = 120L
            )
        }
        _activeJoinInvite.value = invite
        if (hostMgr != null) {
            repoScope.launch(Dispatchers.IO) {
                val rdvId = hostMgr.openRendezvousSlotForNetworkJoinSync(
                    networkId = cleanNet,
                    pin = invite.pin,
                    handshakeToken = invite.handshakeToken,
                    ttlSeconds = 120L
                )
                if (!rdvId.isNullOrBlank()) {
                    val updatedQr = runCatching {
                        org.json.JSONObject(invite.qrJson).put("rdv_id", rdvId).toString()
                    }.getOrNull() ?: invite.qrJson
                    val updated = invite.copy(rendezvousId = rdvId, qrJson = updatedQr)
                    _activeJoinInvite.value = updated
                    withContext(Dispatchers.Main) {
                        onComplete?.invoke(true, updated, null)
                    }
                } else {
                    withContext(Dispatchers.Main) {
                        onComplete?.invoke(true, invite, null)
                    }
                }
            }
        } else {
            onComplete?.invoke(true, invite, null)
        }
    }

    @JvmOverloads
    fun joinNetwork(
        networkId: String,
        pin: String? = null,
        qrJson: String? = null,
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, String, String?) -> Unit)? = null
    ) {
        if (org.snow.network.FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            onComplete?.invoke(false, org.snow.network.FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP, "AI_MCP is forbidden from joining networks.")
            return
        }
        var targetNetId = networkId.trim().uppercase(Locale.ROOT)
        var effectivePin = pin?.trim()?.takeIf { it.isNotBlank() }
        var effectiveHtok: String? = null
        var qrHeadDevId = ""
        var qrHeadSnowId = ""
        var qrFp = ""
        var qrPort = org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT
        var qrHubUrl = ""
        var qrRdvId = ""
        val qrIps = mutableListOf<String>()

        if (!qrJson.isNullOrBlank()) {
            val obj = runCatching { org.json.JSONObject(qrJson) }.getOrNull()
            if (obj == null) {
                onComplete?.invoke(false, "INVALID_QR", "Malformed Network Join QR payload.")
                return
            }
            val exp = obj.optLong("exp", 0L)
            if (exp > 0L && (System.currentTimeMillis() / 1000L) > exp) {
                onComplete?.invoke(false, "PIN_EXPIRED", "Network Join QR has expired. Generate a fresh code on the Network Head.")
                return
            }
            if (targetNetId.isBlank()) targetNetId = obj.optString("network_id").trim().uppercase(Locale.ROOT)
            if (effectivePin.isNullOrBlank()) effectivePin = obj.optString("pin").trim().takeIf { it.isNotBlank() }
            effectiveHtok = obj.optString("handshake_token").trim().takeIf { it.isNotBlank() }
            qrHeadDevId = obj.optString("head_device_id").trim()
            qrHeadSnowId = obj.optString("head_snow_id").trim().uppercase(Locale.ROOT)
            qrFp = obj.optString("fp").replace(":", "").replace(" ", "").trim().uppercase(Locale.ROOT)
            qrPort = obj.optInt("port", org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT)
            qrHubUrl = obj.optString("hub_url").trim()
            qrRdvId = obj.optString("rdv_id").trim()
            obj.optJSONArray("ips")?.let { arr ->
                for (i in 0 until arr.length()) {
                    arr.optString(i).trim().takeIf { it.isNotEmpty() }?.let { qrIps.add(it) }
                }
            }
        }

        if (!targetNetId.matches(Regex("^SNW-NET-[A-F0-9]{8}$"))) {
            onComplete?.invoke(false, "INVALID_NETWORK_ID", "Enter a valid canonical SNOW Network ID (SNW-NET-XXXXXXXX).")
            return
        }

        val testHook = customJoinNetworkExecutorForTest
        if (testHook != null) {
            testHook.invoke(targetNetId, effectivePin, qrJson) { ok, status, msg ->
                _joinNetworkStatus.value = msg
                if (ok && status == "JOINED") {
                    adoptNetworkId(targetNetId)
                    syncNetworksStateFromLocalData()
                    refreshRoutingOnHub()
                }
                onComplete?.invoke(ok, status, msg)
            }
            return
        }

        val hasJoinSecret = !effectivePin.isNullOrBlank() || !effectiveHtok.isNullOrBlank()
        val localSnow = runCatching { getPermanentDeviceKeyIdentity().snowId }.getOrNull().orEmpty()
        val localFp = _peerHostState.value.certFingerprint.replace(":", "").replace(" ", "").trim().uppercase(Locale.ROOT)
            .takeIf { it.length == 64 } ?: runCatching {
            org.snow.security.AndroidSelfSignedCertGenerator.loadOrCreate(activePeerHostCertStorage).fingerprint
                .replace(":", "").replace(" ", "").trim().uppercase(Locale.ROOT)
        }.getOrNull().orEmpty()
        val joinReqPayload = mutableMapOf<String, Any?>(
            "network_id" to targetNetId,
            "device_id" to identity.deviceId,
            "device_name" to identity.deviceName,
            "device_type" to "android",
            "snow_id" to localSnow,
            "cert_fingerprint" to localFp,
            "transfer_port" to (serviceRef?.peerHostManager?.activeMediaPort ?: org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT)
        ).apply {
            effectivePin?.let { put("pin", it) }
            effectiveHtok?.let { put("handshake_token", it) }
        }

        fun applyJoinedRosterPayload(respData: Map<String, Any?>, fallbackHostId: String, fallbackFp: String) {
            val authTok = (respData["auth_token"] as? String)?.trim()
            val headId = ((respData["head_device_id"] as? String) ?: fallbackHostId).trim()
            val headFp = ((respData["head_cert_fingerprint"] as? String) ?: fallbackFp)
                .replace(":", "").replace(" ", "").trim().uppercase(Locale.ROOT)
            if (headId.isNotBlank() && !authTok.isNullOrBlank()) {
                persistPairedPeerSymmetricCredentials(headId, authTok, headFp.takeIf { it.length == 64 })
            }
            @Suppress("UNCHECKED_CAST")
            val roster = (respData["roster"] as? Map<String, Any?>)
            if (roster != null) {
                val res = activeConsentEngine().applyRosterSync(headId.ifBlank { null }, roster)
                if (res.success && res.network != null) {
                    onInboundNetworkRosterSynced(headId.ifBlank { null }, res)
                }
            }
            adoptNetworkId(targetNetId)
            syncNetworksStateFromLocalData()
            refreshRoutingOnHub()
            _joinNetworkStatus.value = "Joined network $targetNetId!"
        }

        if (!hasJoinSecret) {
            // Path B (without PIN — paired peer requesting Head approval)
            val savedMatch = _savedDevices.value.firstOrNull {
                (qrHeadDevId.isNotBlank() && it.deviceId.equals(qrHeadDevId, true)) ||
                    it.networkId.equals(targetNetId, true)
            } ?: _networksState.value.firstOrNull { it.networkId == targetNetId }?.let { ns ->
                _savedDevices.value.firstOrNull { it.deviceId.equals(ns.headDeviceId, true) }
            }
            val headId = qrHeadDevId.ifBlank { savedMatch?.deviceId.orEmpty() }
            val headDisplay = savedMatch?.deviceName ?: headId.ifBlank { targetNetId }
            val liveSess = if (headId.isNotBlank()) resolveTargetPeerContext(headId) else null
            if (headId.isBlank() || (liveSess == null && _uiConnectionState.value != ConnectionState.CONNECTED)) {
                val offlineMsg = "Network Head ($headDisplay) is offline — connect or wake the Head device to approve joining."
                _joinNetworkStatus.value = offlineMsg
                onComplete?.invoke(false, "NETWORK_HEAD_OFFLINE", offlineMsg)
                return
            }
            val sent = sendToActivePeerOrRelay("network_join_request", joinReqPayload, headId) { resp ->
                repoScope.launch(Dispatchers.Main) {
                    if (!resp.isSuccess) {
                        val err = resp.error?.message ?: "Network Head offline or rejected join request."
                        val isOffline = err.contains("offline", true) || err.contains("unavailable", true) || err.contains("not connected", true)
                        val status = if (isOffline) "NETWORK_HEAD_OFFLINE" else "ERROR"
                        val outMsg = if (isOffline) "Network Head ($headDisplay) is offline — connect or wake the Head device to approve joining." else err
                        _joinNetworkStatus.value = outMsg
                        onComplete?.invoke(false, status, outMsg)
                    } else {
                        val body = (resp.payload?.get("data") as? Map<*, *>)?.entries?.associate { it.key.toString() to it.value }
                            ?: resp.payload ?: emptyMap()
                        val st = (body["status"] as? String)?.trim()?.uppercase().orEmpty()
                        if (st == "JOINED") {
                            applyJoinedRosterPayload(body, headId, "")
                            onComplete?.invoke(true, "JOINED", "Joined network $targetNetId!")
                        } else {
                            val waitMsg = "Waiting for Network Head approval..."
                            _joinNetworkStatus.value = waitMsg
                            onComplete?.invoke(true, "PENDING_HEAD_APPROVAL", waitMsg)
                        }
                    }
                }
            }
            if (!sent) {
                val offlineMsg = "Network Head ($headDisplay) is offline — connect or wake the Head device to approve joining."
                _joinNetworkStatus.value = offlineMsg
                onComplete?.invoke(false, "NETWORK_HEAD_OFFLINE", offlineMsg)
            }
            return
        }

        // Path A (With Head Join PIN or Join QR): try already-connected Head -> LAN -> Render Hub rendezvous E2E tunnel
        val existingLiveHead = if (qrHeadDevId.isNotBlank()) resolveTargetPeerContext(qrHeadDevId) else null
        if (existingLiveHead != null) {
            sendToActivePeerOrRelay("network_join_request", joinReqPayload, existingLiveHead.deviceId) { resp ->
                repoScope.launch(Dispatchers.Main) {
                    if (resp.isSuccess) {
                        val body = (resp.payload?.get("data") as? Map<*, *>)?.entries?.associate { it.key.toString() to it.value }
                            ?: resp.payload ?: emptyMap()
                        applyJoinedRosterPayload(body, existingLiveHead.deviceId, qrFp)
                        onComplete?.invoke(true, "JOINED", "Joined network $targetNetId!")
                    } else {
                        val err = resp.error?.message ?: "Failed joining $targetNetId."
                        _joinNetworkStatus.value = err
                        onComplete?.invoke(false, resp.error?.code ?: "ERROR", err)
                    }
                }
            }
            return
        }

        repoScope.launch(Dispatchers.IO) {
            val reachableLanIp = qrIps.firstOrNull { ip ->
                probeTcpReachable(ip, qrPort, qrLanProbeTimeoutMs.coerceIn(200L, 1500L))
            }
            if (reachableLanIp != null && qrHeadDevId.isNotBlank() && qrFp.length == 64) {
                activeCertPinStorage.pinFingerprintForDevice(qrHeadDevId, qrFp)
                val tempClient = org.snow.network.SnowWebSocketClient(
                    scope = repoScope,
                    certPinStorage = activeCertPinStorage,
                    tokenStorage = activeTokenStorage,
                    identity = identity,
                    useTls = true,
                    context = appContext
                ).apply { autoReconnectEnabled = false }
                tempClient.connect(reachableLanIp, qrPort, qrHeadDevId, org.snow.network.ConnectionHandshakeMode.EXPLICIT_PAIRING_INITIATOR)
                val deadline = System.currentTimeMillis() + 5_000L
                while (System.currentTimeMillis() < deadline && tempClient.connectionState.value != ConnectionState.CONNECTED) {
                    kotlinx.coroutines.delay(40L)
                }
                if (tempClient.connectionState.value == ConnectionState.CONNECTED) {
                    val def = kotlinx.coroutines.CompletableDeferred<org.snow.protocol.SnowMessage>()
                    tempClient.sendRequest("network_join_request", joinReqPayload) { def.complete(it) }
                    val reply = kotlinx.coroutines.withTimeoutOrNull(8_000L) { def.await() }
                    tempClient.disconnect()
                    if (reply != null && reply.isSuccess) {
                        val body = (reply.payload?.get("data") as? Map<*, *>)?.entries?.associate { it.key.toString() to it.value }
                            ?: reply.payload ?: emptyMap()
                        withContext(Dispatchers.Main) {
                            applyJoinedRosterPayload(body, qrHeadDevId, qrFp)
                            onComplete?.invoke(true, "JOINED", "Joined network $targetNetId!")
                        }
                        return@launch
                    } else if (reply != null) {
                        val err = reply.error?.message ?: "Join request rejected."
                        withContext(Dispatchers.Main) {
                            _joinNetworkStatus.value = err
                            onComplete?.invoke(false, reply.error?.code ?: "ERROR", err)
                        }
                        return@launch
                    }
                } else {
                    tempClient.disconnect()
                }
            }

            // Pivot to Render Hub rendezvous E2E TLS tunnel
            var lookupSnow = qrHeadSnowId
            if (lookupSnow.isBlank() && qrRdvId.isBlank()) {
                val bearer = hubBearerTokenProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }
                val hubBase = runCatching { getDefaultHubUrl(allowDevLoopback = allowDevLoopbackForTest) }.getOrNull().orEmpty()
                if (bearer != null && hubBase.isNotBlank()) {
                    runCatching {
                        val req = okhttp3.Request.Builder()
                            .url("$hubBase/v1/directory/resolve/${java.net.URLEncoder.encode(targetNetId, "UTF-8")}")
                            .addHeader("Authorization", "Bearer $bearer")
                            .get().build()
                        okhttp3.OkHttpClient.Builder().callTimeout(4, java.util.concurrent.TimeUnit.SECONDS).build()
                            .newCall(req).execute().use { resp ->
                                if (resp.isSuccessful) {
                                    val obj = org.json.JSONObject(resp.body?.string().orEmpty())
                                    lookupSnow = obj.optString("head_snow_id").trim().uppercase(Locale.ROOT)
                                        .ifBlank {
                                            obj.optJSONArray("members")?.optJSONObject(0)?.optString("snow_id").orEmpty().trim().uppercase(Locale.ROOT)
                                        }
                                }
                            }
                    }
                }
            }

            joinRendezvousOnboarding(
                snowId = lookupSnow.takeIf { it.isNotBlank() },
                pin = if (effectiveHtok == null) effectivePin else null,
                handshakeToken = effectiveHtok,
                allowDevLoopback = allowDevLoopbackForTest,
                rendezvousId = qrRdvId.takeIf { it.isNotBlank() },
                hubUrlOverride = qrHubUrl.takeIf { it.isNotBlank() }
            ) { okRdv, rdvData, errRdv ->
                if (!okRdv || rdvData == null) {
                    val offlineMsg = errRdv ?: "Network Head is offline or rendezvous slot expired."
                    _joinNetworkStatus.value = offlineMsg
                    onComplete?.invoke(false, "NETWORK_HEAD_OFFLINE", offlineMsg)
                    return@joinRendezvousOnboarding
                }
                val rws = (rdvData["relay_ws_url"] as? String)?.trim().orEmpty()
                val hDevId = (rdvData["host_device_id"] as? String)?.trim().orEmpty()
                val hFp = ((rdvData["host_cert_fingerprint"] as? String)?.takeIf { it.isNotBlank() } ?: qrFp)
                    .replace(":", "").trim()
                val bTok = (rdvData["bootstrap_token"] as? String)?.trim().orEmpty()
                if (rws.isBlank() || hDevId.isBlank() || bTok.isBlank()) {
                    onComplete?.invoke(false, "NETWORK_HEAD_OFFLINE", "Incomplete rendezvous parameters for Network Head.")
                    return@joinRendezvousOnboarding
                }
                val usePub = rws.startsWith("wss://") && !rws.contains("127.0.0.1") && !rws.contains("localhost")
                val tunClient = org.snow.network.RelayClient(
                    relayUrl = rws,
                    deviceId = identity.deviceId,
                    groupId = targetNetId,
                    ticket = "",
                    targetPeerId = hDevId,
                    certPinStorage = activeCertPinStorage,
                    expectedPeerFingerprint = hFp.takeIf { it.length == 64 },
                    isClientMode = (identity.deviceId < hDevId),
                    scope = repoScope,
                    bootstrapToken = bTok,
                    networkId = targetNetId,
                    usePublicCaForOuterRelay = usePub
                ).apply {
                    keyManagers = runCatching {
                        org.snow.security.AndroidSelfSignedCertGenerator.loadOrCreate(activePeerHostCertStorage).keyManagers
                    }.getOrNull()
                }
                tunClient.onTunnelFailed = { tunErr ->
                    tunClient.disconnect()
                    repoScope.launch(Dispatchers.Main) {
                        _joinNetworkStatus.value = tunErr
                        onComplete?.invoke(false, "ERROR", tunErr)
                    }
                }
                tunClient.onTunnelEstablished = {
                    tunClient.sendRequest(hDevId, "network_join_request", joinReqPayload) { resp ->
                        tunClient.disconnect()
                        repoScope.launch(Dispatchers.Main) {
                            if (resp.isSuccess) {
                                val body = (resp.payload?.get("data") as? Map<*, *>)?.entries?.associate { it.key.toString() to it.value }
                                    ?: resp.payload ?: emptyMap()
                                applyJoinedRosterPayload(body, hDevId, hFp)
                                onComplete?.invoke(true, "JOINED", "Joined network $targetNetId!")
                            } else {
                                val err = resp.error?.message ?: "Network Head rejected join request."
                                _joinNetworkStatus.value = err
                                onComplete?.invoke(false, resp.error?.code ?: "ERROR", err)
                            }
                        }
                    }
                }
                tunClient.connect()
            }
        }
    }

    @JvmOverloads
    fun resolveNetworkJoinRequest(
        requestId: String,
        approve: Boolean,
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        if (org.snow.network.FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            onComplete?.invoke(false, "${org.snow.network.FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from resolving join requests.")
            return
        }
        val cleanReqId = requestId.trim()
        val hostMgr = serviceRef?.peerHostManager
        val rec = hostMgr?.getNetworkJoinRequest(cleanReqId)
            ?: _pendingJoinRequests.value.firstOrNull { it.requestId == cleanReqId }
        if (rec == null) {
            onComplete?.invoke(false, "Join request '$cleanReqId' not found.")
            return
        }
        val eng = activeConsentEngine()
        val net = eng.getNetwork(rec.networkId)
        if (net == null || net.effectiveHeadId() != identity.deviceId) {
            onComplete?.invoke(false, "${org.snow.network.NetworkConsentEngine.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can approve or deny join requests.")
            return
        }
        hostMgr?.markNetworkJoinRequestResolved(cleanReqId, approve)
        _pendingJoinRequests.value = _pendingJoinRequests.value.filterNot { it.requestId == cleanReqId }
        if (!approve) {
            val denyPayload = mapOf(
                "request_id" to cleanReqId,
                "network_id" to net.networkId,
                "decision" to "deny",
                "status" to "REJECTED",
                "message" to "Join request declined by Network Head."
            )
            broadcastNetworkActionToMembers(listOf(rec.requesterDeviceId), "network_join_decision", denyPayload)
            onComplete?.invoke(true, "Declined join request from ${rec.requesterName}.")
            return
        }
        val admitRes = eng.admitMember(
            networkId = net.networkId,
            memberDeviceId = rec.requesterDeviceId,
            memberSnowId = rec.requesterSnowId,
            memberName = rec.requesterName,
            memberType = rec.requesterType
        )
        if (!admitRes.success || admitRes.network == null) {
            onComplete?.invoke(false, admitRes.errorMessage ?: "Failed admitting member.")
            return
        }
        val updatedNet = admitRes.network
        val rosterMap = updatedNet.toMap()
        val decisionPayload = mapOf(
            "request_id" to cleanReqId,
            "network_id" to updatedNet.networkId,
            "decision" to "approve",
            "status" to "JOINED",
            "roster" to rosterMap
        )
        onInboundNetworkRosterSynced(identity.deviceId, admitRes)
        broadcastNetworkActionToMembers(listOf(rec.requesterDeviceId), "network_join_decision", decisionPayload)
        broadcastNetworkActionToMembers(updatedNet.memberDeviceIds, "network_roster_sync", rosterMap)
        refreshRoutingOnHub()
        onComplete?.invoke(true, "Approved ${rec.requesterName} to join ${updatedNet.networkName}.")
    }

    fun setNetworkApprovalPolicy(
        networkId: String,
        policy: String = org.snow.network.NetworkConsentEngine.POLICY_ALL_MEMBERS,
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        val cleanNet = networkId.trim().uppercase()
        val normPolicy = org.snow.network.NetworkConsentEngine.POLICY_ALL_MEMBERS
        if (!cleanNet.matches(Regex("^SNW-NET-[A-Z0-9]{8}$"))) {
            onComplete?.invoke(false, "Invalid SNOW network ID.")
            return
        }
        appContext.getSharedPreferences("snow_network_memberships", Context.MODE_PRIVATE)
            .edit().putString("policy_$cleanNet", normPolicy).apply()
        syncNetworksStateFromLocalData()
        onComplete?.invoke(true, "Overlapping-member consent is active.")
    }

    fun createMembershipProposal(
        networkId: String,
        targetDeviceId: String,
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        val cleanNet = networkId.trim().uppercase()
        val cleanTarget = targetDeviceId.trim()
        if (cleanNet.isEmpty() || cleanTarget.isEmpty()) {
            onComplete?.invoke(false, "Network ID and target device are required.")
            return
        }
        val hostMgr = serviceRef?.peerHostManager
        val isLocalHostedNet = hostMgr?.isHostModeActive() == true &&
            hostMgr.listConsentNetworks().any { (it["network_id"] as? String)?.equals(cleanNet, ignoreCase = true) == true }
        if (isLocalHostedNet && hostMgr != null) {
            val savedTarget = _savedDevices.value.firstOrNull { it.deviceId.equals(cleanTarget, ignoreCase = true) }
            val prop = hostMgr.getOrInitConsentEngine(identity.deviceId).createOrReuseProposal(
                proposalType = "join_network",
                targetNetworkId = cleanNet,
                sourceNetworkId = null,
                candidateDeviceId = cleanTarget,
                candidateName = savedTarget?.deviceName ?: cleanTarget,
                candidateSnowId = savedTarget?.snowId,
                sponsorDeviceId = identity.deviceId,
                sponsorName = identity.deviceName
            )
            hostMgr.broadcastProposalEvent("proposal_created", prop)
            onInboundNetworkProposalEvent("proposal_created", prop.toMap())
            onComplete?.invoke(true, "Membership proposal sent.")
            return
        }
        sendToActivePeerOrRelay(
            "network_proposal_create",
            mapOf("network_id" to cleanNet, "target_network_id" to cleanNet, "candidate_device_id" to cleanTarget)
        ) { resp ->
            repoScope.launch(Dispatchers.Main) {
                if (resp.isSuccess) {
                    refreshNetworksAndProposals()
                    onComplete?.invoke(true, "Membership proposal sent.")
                } else {
                    onComplete?.invoke(false, resp.error?.message ?: "Failed proposing network membership.")
                }
            }
        }
    }

    private fun extractProposalStringList(map: Map<*, *>, vararg keys: String): List<String> {
        val out = linkedSetOf<String>()
        for (key in keys) {
            val raw = map[key] as? List<*> ?: continue
            raw.mapNotNull { it?.toString()?.trim()?.takeIf { s -> s.isNotEmpty() } }.forEach { out.add(it) }
        }
        return out.toList()
    }

    private fun hasLocalDeviceVotedOnProposal(map: Map<*, *>): Boolean {
        val hasVotedFlag = when (val hv = map["has_voted"]) {
            is Boolean -> hv
            is Number -> hv.toInt() != 0
            is String -> hv.trim().equals("true", ignoreCase = true) || hv.trim() == "1"
            else -> false
        }
        if (hasVotedFlag) return true
        val localId = identity.deviceId.trim()
        if (localId.isEmpty()) return false
        val approvers = extractProposalStringList(map, "approvers", "approvals")
        val rejectors = extractProposalStringList(map, "rejectors", "rejections")
        return (approvers + rejectors).any { it.equals(localId, ignoreCase = true) }
    }

    private fun toPendingMembershipProposalOrNull(rawMap: Map<*, *>): PendingMembershipProposal? {
        val unwrapped = (rawMap["proposal"] as? Map<*, *>) ?: rawMap
        val pid = (unwrapped["proposal_id"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: return null
        val status = (unwrapped["status"] as? String)?.trim()?.uppercase().orEmpty().ifBlank { "PENDING" }
        if (status != "PENDING" || hasLocalDeviceVotedOnProposal(unwrapped)) {
            return null
        }
        val candidateId = (unwrapped["candidate_device_id"] as? String)?.trim().orEmpty()
        val targetNet = ((unwrapped["target_network_id"] as? String) ?: (unwrapped["network_id"] as? String))
            ?.trim()?.uppercase().orEmpty()
        val candidateName = ((unwrapped["candidate_name"] as? String) ?: (unwrapped["candidate_device_name"] as? String))
            ?.trim().orEmpty().ifBlank { candidateId }
        val createdAt = ((unwrapped["created_at"] as? String) ?: (unwrapped["created_timestamp"] as? String)).orEmpty()
        val rawType = ((unwrapped["proposal_type"] as? String) ?: (unwrapped["action_type"] as? String))
            ?.trim()?.lowercase().orEmpty()
        val proposalType = if (rawType == "merge_networks") "merge_network" else rawType
        return PendingMembershipProposal(
            proposalId = pid,
            networkId = targetNet,
            candidateDeviceId = candidateId,
            candidateName = candidateName,
            candidateSnowId = (unwrapped["candidate_snow_id"] as? String)?.trim()?.uppercase().orEmpty(),
            sponsorDeviceId = (unwrapped["sponsor_device_id"] as? String)?.trim().orEmpty(),
            sponsorName = (unwrapped["sponsor_name"] as? String)?.trim().orEmpty(),
            approvalPolicy = (unwrapped["approval_policy"] as? String)?.trim()?.lowercase()
                ?: org.snow.network.NetworkConsentEngine.POLICY_ALL_MEMBERS,
            createdAt = createdAt,
            proposalType = proposalType
        )
    }

    fun voteMembershipProposal(
        proposalId: String,
        approve: Boolean,
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        val cleanId = proposalId.trim()
        if (cleanId.isEmpty()) {
            onComplete?.invoke(false, "Missing proposal_id")
            return
        }
        val hostMgr = serviceRef?.peerHostManager
        val isLocalProposal = hostMgr?.listPendingConsentProposals()?.any {
            (it["proposal_id"] as? String)?.equals(cleanId, ignoreCase = true) == true
        } == true
        if (isLocalProposal && hostMgr != null) {
            val outcome = hostMgr.voteLocalProposal(cleanId, approve)
            if (!outcome.success || outcome.proposal == null) {
                onComplete?.invoke(false, outcome.errorMessage ?: "Failed submitting local vote.")
                return
            }
            onInboundNetworkProposalEvent(outcome.eventName, outcome.proposal.toMap())
            onComplete?.invoke(true, if (approve) "Membership approved." else "Membership rejected.")
            return
        }
        val sent = sendToActivePeerOrRelay(
            "network_proposal_vote",
            mapOf(
                "proposal_id" to cleanId,
                "decision" to if (approve) "approve" else "reject",
                "approve" to approve
            )
        ) { resp ->
            repoScope.launch(Dispatchers.Main) {
                if (resp.isSuccess) {
                    val payloadData = (resp.payload?.get("data") as? Map<*, *>) ?: resp.payload
                    val unwrappedProp = (payloadData?.get("proposal") as? Map<*, *>) ?: payloadData
                    if (unwrappedProp != null) {
                        val propEntries = unwrappedProp.entries
                            .mapNotNull { (k, v) -> k?.toString()?.let { it to v } }
                            .toMap()
                        onInboundNetworkProposalEvent("vote_recorded", propEntries)
                    } else {
                        _pendingMembershipProposals.value = _pendingMembershipProposals.value.filterNot { it.proposalId == cleanId }
                        syncMergedPendingApprovals()
                        refreshNetworksAndProposals()
                    }
                    onComplete?.invoke(true, if (approve) "Membership approved." else "Membership rejected.")
                } else {
                    onComplete?.invoke(false, resp.error?.message ?: "Failed submitting vote.")
                }
            }
        }
        if (!sent) {
            onComplete?.invoke(false, "No active peer or relay connection.")
        }
    }

    fun onInboundNetworkProposalEvent(eventName: String, propMap: Map<String, Any?>) {
        val unwrapped: Map<*, *> = (propMap["proposal"] as? Map<*, *>) ?: propMap
        val pid = (unwrapped["proposal_id"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: return
        val status = (unwrapped["status"] as? String)?.trim()?.uppercase().orEmpty().ifBlank { "PENDING" }
        val candidateId = (unwrapped["candidate_device_id"] as? String)?.trim().orEmpty()
        val resultingNet = (unwrapped["resulting_network_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }

        if (status == "PENDING") {
            val item = toPendingMembershipProposalOrNull(unwrapped)
            if (item == null) {
                // Device already voted on this PENDING proposal -> remove from actionable prompts
                _pendingMembershipProposals.value = _pendingMembershipProposals.value.filterNot { it.proposalId == pid }
                syncMergedPendingApprovals()
                return
            }
            val alreadyKnown = _pendingMembershipProposals.value.any { it.proposalId == pid }
            _pendingMembershipProposals.value = (_pendingMembershipProposals.value.filterNot { it.proposalId == pid } + item)
            syncMergedPendingApprovals()
            if (!alreadyKnown) {
                val candLabel = item.candidateName.ifBlank { item.candidateDeviceId }
                appendLog("INFO", TAG, "Pending network consent proposal [$pid] for $candLabel")
            }
        } else {
            _pendingMembershipProposals.value = _pendingMembershipProposals.value.filterNot { it.proposalId == pid }
            if (status == "APPROVED_FULL" || status == "APPROVED_SUBSET") {
                if (!resultingNet.isNullOrBlank()) {
                    persistNetworkIdsSet((getAllEffectiveNetworkIds() + resultingNet).distinct())
                    val approvers = extractProposalStringList(unwrapped, "approvers", "approvals")
                    val members = (approvers + candidateId).filter { it.isNotBlank() }.distinct()
                    if (identity.deviceId in members || _adoptedNetworkId.value == null) {
                        applyNonConflictingNetworkAdoption(resultingNet)
                    }
                    if (status == "APPROVED_FULL" && candidateId.isNotBlank()) {
                        val updated = _savedDevices.value.map { dev ->
                            if (dev.deviceId.equals(candidateId, ignoreCase = true) ||
                                (!resultingNet.isNullOrBlank() && dev.networkId.equals(resultingNet, ignoreCase = true))
                            ) {
                                dev.copy(relationship = "member", networkId = resultingNet)
                            } else {
                                dev
                            }
                        }
                        _savedDevices.value = updated
                        appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
                            .edit().putString("devices_json", serializeSavedDevices(updated)).apply()
                    }
                }
            }
            syncNetworksStateFromLocalData()
            syncMergedPendingApprovals()
            refreshNetworksAndProposals()
        }
    }

    private fun persistPeerConnectionMode(peerId: String, normWire: String) {
        synchronized(savedDevicesLock) {
            val current = _savedDevices.value.toMutableList()
            val idx = current.indexOfFirst { it.deviceId.equals(peerId, ignoreCase = true) }
            if (idx >= 0) {
                current[idx] = current[idx].copy(connectionMode = normWire)
                _savedDevices.value = current
                appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
                    .edit().putString("devices_json", serializeSavedDevices(current)).apply()
            }
        }
    }

    fun onInboundTransportModeSync(
        fromDeviceId: String,
        targetDeviceId: String,
        mode: String,
        data: Map<String, Any?> = emptyMap()
    ) {
        val peerId = listOf(fromDeviceId, targetDeviceId)
            .map { it.trim() }
            .firstOrNull { it.isNotEmpty() && !it.equals(identity.deviceId, ignoreCase = true) }
            ?: return
        val normWire = when (mode.trim().lowercase()) {
            "remote", "remote_relay", "remote_only" -> "remote"
            "wifi", "wifi_lan" -> "wifi"
            "usb", "usb_adb" -> "usb"
            "hotspot" -> "hotspot"
            "local_only" -> "auto"
            else -> "auto"
        }
        val orch = activeTransportOrchestrator()
        if (normWire == "remote") {
            val svc = serviceRef
            val testVerifier = inboundRemoteSyncVerifierForTest
            if (svc == null && testVerifier == null) {
                val endpoint = getEffectiveRelayEndpointForHub()
                val parsedHost = runCatching { java.net.URI(endpoint).host }.getOrNull() ?: "relay"
                val parsedPort = runCatching { java.net.URI(endpoint).port }.getOrNull()?.takeIf { it > 0 } ?: 443
                orch.markVerified(peerId, org.snow.network.TransportRoute.REMOTE_RELAY, host = parsedHost, port = parsedPort, isActive = true)
                orch.setMode(peerId, org.snow.network.TransportMode.REMOTE_RELAY, "Bilateral sync to Remote • Uses Data")
                persistPeerConnectionMode(peerId, normWire)
                refreshTransportSnapshot(peerId)
                refreshUnifiedConnectedPeers()
                return
            }

            val prevMode = orch.getMode(peerId)
            orch.setSwitching(peerId, true, "Verifying Remote • Uses Data")
            refreshTransportSnapshot(peerId)
            repoScope.launch {
                var verifiedOk = false
                try {
                    val (ok, reason) = testVerifier?.invoke(peerId)
                        ?: svc!!.ensureHubConnectedAndPeerTunnel(peerId, 8_000L)
                    verifiedOk = ok
                    if (ok) {
                        val endpoint = getEffectiveRelayEndpointForHub()
                        val parsedHost = runCatching { java.net.URI(endpoint).host }.getOrNull() ?: "relay"
                        val parsedPort = runCatching { java.net.URI(endpoint).port }.getOrNull()?.takeIf { it > 0 } ?: 443
                        orch.markVerified(peerId, org.snow.network.TransportRoute.REMOTE_RELAY, host = parsedHost, port = parsedPort, isActive = true)
                        orch.setMode(peerId, org.snow.network.TransportMode.REMOTE_RELAY, "Bilateral sync to Remote • Uses Data")
                        svc?.disconnectLocalDirectWssForPeer(peerId, "Bilateral switch to E2E Relay")
                        persistPeerConnectionMode(peerId, "remote")
                        _lastTransportError.value = null
                    } else {
                        val err = reason.ifBlank { "E2E Relay tunnel unavailable; keeping active local connection." }
                        orch.markUnavailable(peerId, org.snow.network.TransportRoute.REMOTE_RELAY, err)
                        orch.setMode(peerId, prevMode, "Kept ${prevMode.wireName}: $err")
                        _lastTransportError.value = err
                        appendLog("WARN", TAG, "Bilateral transport_mode_sync('remote') failed closed for $peerId: $err")
                    }
                } catch (t: Throwable) {
                    val err = t.message?.takeIf { it.isNotBlank() } ?: "E2E Relay verification failed."
                    orch.markUnavailable(peerId, org.snow.network.TransportRoute.REMOTE_RELAY, err)
                    orch.setMode(peerId, prevMode, "Kept ${prevMode.wireName}: $err")
                    _lastTransportError.value = err
                    appendLog("WARN", TAG, "Bilateral transport_mode_sync('remote') failed closed for $peerId: $err")
                } finally {
                    orch.setSwitching(peerId, false)
                    refreshTransportSnapshot(peerId)
                    refreshUnifiedConnectedPeers()
                    onInboundRemoteSyncCompletedForTest?.invoke(peerId, verifiedOk)
                }
            }
            return
        } else {
            val tMode = org.snow.network.TransportMode.normalize(normWire) ?: org.snow.network.TransportMode.AUTO
            orch.setMode(peerId, tMode, "Bilateral sync to $normWire")
        }
        persistPeerConnectionMode(peerId, normWire)
        refreshTransportSnapshot(peerId)
        refreshUnifiedConnectedPeers()
    }

    fun refreshNetworksAndProposals() {
        syncNetworksStateFromLocalData()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && resolveTargetPeerContext() == null) {
            return
        }
        sendToActivePeerOrRelay("networks_list", emptyMap()) { resp ->
            if (resp.isSuccess) {
                val container = (resp.payload?.get("data") as? Map<*, *>) ?: resp.payload
                val rawNets = container?.get("networks") as? List<*> ?: emptyList<Any>()
                val parsedNets = rawNets.mapNotNull { entry ->
                    val m = entry as? Map<*, *> ?: return@mapNotNull null
                    val summary = toSnowNetworkSummary(m) ?: return@mapNotNull null
                    appContext.getSharedPreferences("snow_network_memberships", Context.MODE_PRIVATE)
                        .edit().putString("policy_${summary.networkId}", summary.approvalPolicy).apply()
                    summary
                }
                if (parsedNets.isNotEmpty()) {
                    persistNetworkIdsSet((getAllEffectiveNetworkIds() + parsedNets.map { it.networkId }).distinct())
                    val merged = (_networksState.value.associateBy { it.networkId } + parsedNets.associateBy { it.networkId }).values.toList()
                    _networksState.value = merged
                    persistNetworksSnapshot(merged)
                }
                if (container?.containsKey("pending_proposals") == true) {
                    val rawPending = container["pending_proposals"] as? List<*> ?: emptyList<Any>()
                    val parsedPending = rawPending.mapNotNull { entry ->
                        (entry as? Map<*, *>)?.let(::toPendingMembershipProposalOrNull)
                    }
                    _pendingMembershipProposals.value = parsedPending
                    syncMergedPendingApprovals()
                }
            }
        }
        sendToActivePeerOrRelay("network_proposals_list", emptyMap()) { resp ->
            if (resp.isSuccess) {
                val container = (resp.payload?.get("data") as? Map<*, *>) ?: resp.payload
                val rawProps = container?.get("proposals") as? List<*> ?: emptyList<Any>()
                val parsedProps = rawProps.mapNotNull { entry ->
                    (entry as? Map<*, *>)?.let(::toPendingMembershipProposalOrNull)
                }
                _pendingMembershipProposals.value = parsedProps
                syncMergedPendingApprovals()
            }
        }
    }

    internal fun applyNonConflictingNetworkAdoption(networkId: String?) {
        val clean = networkId?.trim()?.uppercase()?.takeIf {
            it.matches(Regex("^SNW-NET-[A-Z0-9]{8}$"))
        } ?: return
        val current = _adoptedNetworkId.value
        if (current == null || current.equals(clean, ignoreCase = true)) {
            adoptNetworkId(clean)
        }
    }

    fun applyHostNegotiatedNetworkId(networkId: String?) {
        val clean = networkId?.trim()?.uppercase()?.takeIf {
            it.matches(Regex("^SNW-NET-[A-Z0-9]{8}$"))
        }
        if (clean == null) {
            appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
                .edit().remove(PREF_KEY_ADOPTED_NETWORK_ID).apply()
            _adoptedNetworkId.value = null
            serviceRef?.peerHostManager?.setConfiguredNetworkId(null)
            return
        }
        adoptNetworkId(clean)
    }

    fun clearNetworkMembershipIfEmpty() {
        if (_savedDevices.value.none { it.relationship.equals("member", ignoreCase = true) }) {
            appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
                .edit().remove(PREF_KEY_ADOPTED_NETWORK_ID).apply()
            _adoptedNetworkId.value = null
            serviceRef?.peerHostManager?.setConfiguredNetworkId(null)
        }
    }

    internal fun applyNegotiatedNetworkOutcome(state: PairingState.Paired, fallbackNetworkId: String? = null) {
        val cleanRel = state.relationship.trim().lowercase().ifBlank { "member" }
        val act = state.networkAction?.trim()?.uppercase().orEmpty()
        if (cleanRel == "direct_peer" || act == "PAIR_ONLY" || act == "CONSENT_PENDING") {
            if (act == "CONSENT_PENDING") {
                refreshNetworksAndProposals()
            }
            return
        }
        val conflict = state.networkConflict ||
            act == "DECISION_REQUIRED" ||
            act == "MERGE_APPROVAL_REQUIRED"
        if (cleanRel == "external_network" || conflict) {
            val remoteNet = state.hostNetworkId ?: state.peerNetworkId ?: fallbackNetworkId
            val localNet = _adoptedNetworkId.value ?: state.clientNetworkId
            if (conflict && !state.mergeTxId.isNullOrBlank() && !localNet.isNullOrBlank() && !remoteNet.isNullOrBlank()) {
                _pendingNetworkDecision.value = PendingNetworkDecision(
                    txId = state.mergeTxId,
                    peerDeviceId = state.desktopId,
                    peerDeviceName = state.desktopName,
                    localNetworkId = localNet,
                    remoteNetworkId = remoteNet,
                    networkAction = state.networkAction ?: "DECISION_REQUIRED",
                    localApproved = state.networkAction == "MERGE_APPROVAL_REQUIRED"
                )
            }
            return
        }
        val negotiatedNet = (state.peerNetworkId ?: fallbackNetworkId)?.trim()?.uppercase()
        if (!negotiatedNet.isNullOrBlank()) {
            adoptNetworkId(negotiatedNet)
            persistNetworkIdsSet(getAllEffectiveNetworkIds() + negotiatedNet)
            syncNetworksStateFromLocalData()
        }
    }

    fun resolvePendingNetworkDecision(
        merge: Boolean,
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        val pending = _pendingNetworkDecision.value
        if (pending == null) {
            onComplete?.invoke(false, "No pending network merge decision.")
            return
        }
        val decision = if (merge) "merge" else "keep_separate"
        val onMergeResult: (Boolean, Map<String, Any?>?, String?) -> Unit = { ok, data, err ->
            if (!ok) {
                onComplete?.invoke(false, err ?: "Failed updating network decision.")
            } else {
                val action = (data?.get("network_action") as? String)?.trim()?.uppercase()
                val committed = (data?.get("committed") as? Boolean) == true || action == "MERGED"
                val resultNetId = (data?.get("network_id") as? String)?.trim()?.uppercase()
                if (!merge || action == "KEEP_SEPARATE") {
                    _pendingNetworkDecision.value = null
                    onComplete?.invoke(true, "Kept networks separate.")
                } else if (committed && !resultNetId.isNullOrBlank()) {
                    adoptNetworkId(resultNetId)
                    persistNetworkIdsSet(getAllEffectiveNetworkIds() + resultNetId)
                    val updatedList = _savedDevices.value.map { dev ->
                        if (dev.deviceId.equals(pending.peerDeviceId, ignoreCase = true) ||
                            dev.networkId.equals(pending.remoteNetworkId, ignoreCase = true)
                        ) {
                            dev.copy(relationship = "member", networkId = resultNetId)
                        } else {
                            dev
                        }
                    }
                    _savedDevices.value = updatedList
                    appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
                        .edit().putString("devices_json", serializeSavedDevices(updatedList)).apply()
                    _pendingNetworkDecision.value = null
                    syncNetworksStateFromLocalData()
                    if (serviceRef?.relayClient != null && isRemoteRelayEnabled()) {
                        val ep = getEffectiveRelayEndpointForHub()
                        if (ep.isNotBlank()) serviceRef?.startRelay(ep)
                    }
                    onComplete?.invoke(true, "Networks merged into $resultNetId.")
                } else {
                    _pendingNetworkDecision.value = pending.copy(
                        networkAction = action ?: "MERGE_APPROVAL_REQUIRED",
                        localApproved = true
                    )
                    onComplete?.invoke(true, "Merge approval recorded; waiting for peer owner approval.")
                }
            }
        }
        val client = activeClient()
        if (client != null && client.connectionState.value == ConnectionState.CONNECTED) {
            pairingFlow.sendNetworkMergeDecision(pending.txId, decision, client) { ok, data, err ->
                onMergeResult(ok, data, err)
            }
        } else if (_uiConnectionState.value == ConnectionState.CONNECTED) {
            sendToActivePeerOrRelay(
                "network_merge_decision",
                mapOf("tx_id" to pending.txId, "decision" to decision),
                pending.peerDeviceId
            ) { resp ->
                if (resp.isSuccess) {
                    val dataMap = ((resp.payload?.get("data") as? Map<*, *>) ?: resp.payload)?.entries?.associate {
                        it.key.toString() to it.value
                    }
                    onMergeResult(true, dataMap, null)
                } else {
                    onMergeResult(false, null, resp.error?.message ?: "Failed updating network decision.")
                }
            }
        } else {
            onComplete?.invoke(false, "Not connected to peer host.")
        }
    }

    fun getPermanentDeviceKeyIdentity(): org.snow.security.DeviceKeyIdentity =
        deviceKeyManager.getOrCreate()

    fun refreshPermanentIdentityState() {
        try {
            val dk = deviceKeyManager.getOrCreate()
            _permanentDeviceSnowId.value = dk.snowId
            val hubBase = getDefaultHubUrl(allowDevLoopback = false).trimEnd('/')
            _permanentDeviceMcpUrl.value = org.snow.security.DeviceKeyManager.formatPermanentMcpUrl(hubBase, dk.snowId)
            _identityError.value = null
        } catch (e: org.snow.security.DeviceKeyCorruptException) {
            _identityError.value = e.message ?: "Device cryptographic identity is corrupted; explicit recovery required."
        } catch (e: Throwable) {
            _identityError.value = e.message ?: "Unable to initialize permanent device identity."
        }
    }

    fun getPermanentDeviceMcpUrl(): String {
        val cached = _permanentDeviceMcpUrl.value
        if (cached.isNotBlank()) return cached
        return try {
            val dk = deviceKeyManager.getOrCreate()
            val url = org.snow.security.DeviceKeyManager.formatPermanentMcpUrl(getDefaultHubUrl(allowDevLoopback = false), dk.snowId)
            _permanentDeviceSnowId.value = dk.snowId
            _permanentDeviceMcpUrl.value = url
            url
        } catch (_: Throwable) {
            ""
        }
    }

    fun exportDeviceRecoveryKeyWithConsent(confirmed: Boolean): Pair<Boolean, String> {
        if (!confirmed) {
            return false to "Explicit owner confirmation is required to reveal your device recovery key."
        }
        return try {
            val dk = deviceKeyManager.getOrCreate()
            val keyStr = org.snow.security.DeviceKeyManager.exportRecoveryKey(dk)
            appendLog("INFO", TAG, "Owner exported device recovery key reference for [${dk.snowId}]")
            true to keyStr
        } catch (e: Exception) {
            false to (e.message ?: "Unable to export device recovery key.")
        }
    }

    fun exportEncryptedIdentityBackupToSaf(uri: android.net.Uri, passphrase: String): Pair<Boolean, String> {
        return try {
            val dk = deviceKeyManager.getOrCreate()
            val jsonPayload = org.snow.security.DeviceKeyManager.exportEncryptedBackup(dk, passphrase)
            val stream = appContext.contentResolver.openOutputStream(uri)
                ?: return false to "Could not open selected Transfer Folder for writing."
            stream.use { out ->
                out.write((jsonPayload + "\n").toByteArray(Charsets.UTF_8))
                out.flush()
            }
            appendLog("INFO", TAG, "Saved AES-GCM encrypted identity backup for [${dk.snowId}] to Transfer Folder")
            true to "Encrypted backup saved (${dk.snowId})."
        } catch (e: Exception) {
            false to (e.message ?: "Failed saving encrypted backup.")
        }
    }

    fun restoreDeviceIdentityFromRecovery(
        recoveryOrBackupInput: String,
        passphrase: String? = null,
        confirmReplace: Boolean = true
    ): Pair<Boolean, String> {
        if (!confirmReplace) {
            return false to "Explicit confirmation is required to restore identity and wipe prior trust."
        }
        return try {
            val trimmed = recoveryOrBackupInput.trim()
            var partialResetError: String? = null
            val restored = try {
                if (trimmed.startsWith("{")) {
                    deviceKeyManager.restoreFromEncryptedBackup(trimmed, passphrase.orEmpty())
                } else {
                    deviceKeyManager.restoreFromRecoveryKey(trimmed)
                }
            } catch (resetErr: org.snow.security.DeviceRecoveryTrustResetException) {
                partialResetError = resetErr.message ?: "Post-recovery trust cleanup failed."
                deviceKeyManager.getOrCreate()
            }
            // Disengage any active sessions & clear in-memory trust without re-pairing automatically
            disconnectAll()
            _savedDevices.value = emptyList()
            _adoptedNetworkId.value = null
            _pendingNetworkDecision.value = null
            _permanentDeviceSnowId.value = restored.snowId
            val url = org.snow.security.DeviceKeyManager.formatPermanentMcpUrl(
                getDefaultHubUrl(allowDevLoopback = false),
                restored.snowId
            )
            _permanentDeviceMcpUrl.value = url
            _identityError.value = null
            serviceRef?.androidRemoteMcpController?.onDeviceIdentityRecovered()
            if (partialResetError != null) {
                appendLog("ERROR", TAG, "Restored [${restored.snowId}], but trust reset reported errors: $partialResetError")
                false to partialResetError
            } else {
                appendLog("WARN", TAG, "Device identity restored as [${restored.snowId}]; prior peer trust & OAuth sessions wiped.")
                true to "Restored identity ${restored.snowId}. Re-pair peers and re-approve AI clients explicitly."
            }
        } catch (e: Exception) {
            false to (e.message ?: "Recovery failed.")
        }
    }

    fun getRemoteAiLinkDiagnostics(): Pair<String?, String> {
        val netId = _adoptedNetworkId.value?.trim()?.takeIf { it.isNotBlank() }
        if (netId != null) {
            val hubBase = getDefaultHubUrl().trimEnd('/')
            return "$hubBase/u/$netId/mcp" to "Linked PC network MCP endpoint (active when PC host is online)"
        }
        return if (isPeerHostEnabled() || isPeerHostActive()) {
            null to "Not linked to a PC host yet (Peer Host mode only)"
        } else {
            null to "Not linked to a PC host yet"
        }
    }

    // Bounded retries tracking
    private var connectionAttemptCount = 0
    private var activeDownloadJob: Job? = null
    private var clientConnectionJob: Job? = null
    private var clientAuthJob: Job? = null
    private var discoveryJob: Job? = null
    private var screenShareJob: Job? = null
    private var _fileTransferClient: FileTransferClient? = null
    private val _clipboardThumbnailVersion = MutableStateFlow(0)
    val clipboardThumbnailVersion: StateFlow<Int> = _clipboardThumbnailVersion.asStateFlow()
    private val inFlightThumbnails = java.util.Collections.synchronizedSet(mutableSetOf<String>())
    var connectedHost: String = ""
        private set

    init {
        pairingFlow.localNetworkIdProvider = { getEffectiveNetworkId() }
        pairingFlow.localSnowIdProvider = {
            _permanentDeviceSnowId.value.takeIf { it.isNotBlank() }
                ?: runCatching { getPermanentDeviceKeyIdentity().snowId }.getOrNull()
        }
        pairingFlow.localPeerHostFingerprintProvider = {
            _peerHostState.value.certFingerprint.takeIf { it.isNotBlank() && it != "--" }
                ?: runCatching {
                    org.snow.security.AndroidSelfSignedCertGenerator.loadOrCreate(
                        activePeerHostCertStorage
                    ).fingerprint
                }.getOrNull()
        }
        pairingFlow.localTransferPortProvider = {
            serviceRef?.peerHostManager?.activeMediaPort?.takeIf { it in 1..65535 }
                ?: org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
        }
        loadSavedDevices()
        loadPersistedNetworks()
        syncNetworksStateFromLocalData()
        loadPersistedFederationGrants()
        refreshPhoneTelemetry()
        refreshPermanentIdentityState()
        _permissionProfileState.value = activePermissionProfile
    }

    /**
     * Bind active background service instance to this repository.
     */
    fun bindService(service: SnowForegroundService) {
        serviceRef = service
        val mgr = service.peerHostManager
        val mgrEng = mgr.getOrInitConsentEngine(identity.deviceId)
        fallbackConsentEngine.listNetworksForDevice(identity.deviceId).forEach { net ->
            mgrEng.seedNetwork(
                networkId = net.networkId,
                ownerDeviceId = net.effectiveHeadId(),
                memberDeviceIds = net.memberDeviceIds,
                networkName = net.networkName,
                headDeviceId = net.effectiveHeadId(),
                headSnowId = net.headSnowId,
                headDeviceName = net.headDeviceName,
                joinPolicy = net.joinPolicy
            )
        }
        fallbackFederationManager.listGrants(activeOnly = false).forEach { grant ->
            mgr.federationBridgeManager.upsertGrant(grant)
        }
        mgr.certPinStorageForJoin = activeCertPinStorage
        mgr.onNetworkRosterSynced = { senderId, outcome ->
            onInboundNetworkRosterSynced(senderId, outcome)
        }
        mgr.onNetworkJoinRequestReceived = { req ->
            onInboundNetworkJoinRequest(req)
        }
        mgr.onNetworkJoinDecisionReceived = { payload ->
            onInboundNetworkJoinDecision(payload)
        }
        mgr.onFederationGrantUpdated = { act, data ->
            onInboundFederationGrantEvent(act, data)
        }
        mgr.activeFederationBridgeActiveProvider = {
            _activeBridgeInvite.value != null
        }
        observeClientFlows(service.client)
        observeDiscoveryFlow(service.discoveryManager)
        androidMcpSyncJob?.cancel()
        androidMcpSyncJob = repoScope.launch {
            val ctrl = service.androidRemoteMcpController
            launch { ctrl.enabled.collect { _androidRemoteMcpEnabled.value = it } }
            launch { ctrl.tunnelState.collect { _androidMcpTunnelState.value = it } }
            launch { ctrl.authorizedClients.collect { _authorizedOAuthClients.value = it } }
        }
        syncMergedPendingApprovals()

        screenShareJob?.cancel()
        screenShareJob = repoScope.launch {
            service.liveScreenHandler.streamState.collectLatest { s ->
                _screenShareState.value = s
            }
        }

        peerHostJob?.cancel()
        peerHostJob = repoScope.launch {
            service.peerHostManager.hostState.collectLatest { s ->
                _peerHostState.value = s
                refreshUnifiedConnectedPeers()
            }
        }
        refreshUnifiedConnectedPeers()
    }

    fun unbindService() {
        clientConnectionJob?.cancel()
        clientConnectionJob = null
        clientAuthJob?.cancel()
        clientAuthJob = null
        discoveryJob?.cancel()
        discoveryJob = null
        screenShareJob?.cancel()
        screenShareJob = null
        peerHostJob?.cancel()
        peerHostJob = null
        inboundPeerSessions.clear()
        refreshUnifiedConnectedPeers()
        closeIncomingViewer()
        _screenShareState.value = LiveScreenStreamHandler.StreamState.IDLE
        _peerHostState.value = org.snow.network.PeerHostState()
        serviceRef = null
    }

    internal fun normalizeSavedDeviceType(
        rawType: String?,
        port: Int = 0,
        transferPort: Int = 0,
        isInbound: Boolean = false
    ): String? {
        val clean = rawType?.trim()?.lowercase(Locale.ROOT)
        return when {
            clean in setOf("android", "phone", "mobile") -> "android"
            clean in setOf("pc", "windows", "desktop", "laptop", "linux", "macos", "mac") -> "pc"
            port == org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT ||
                transferPort == org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT -> "android"
            clean == "peer" || clean.isNullOrBlank() -> if (isInbound) "android" else null
            else -> "pc"
        }
    }

    internal fun resolveIsAndroidPeer(
        deviceId: String? = null,
        dtype: String? = null,
        port: Int = 8765,
        isInbound: Boolean = false
    ): Boolean {
        val cleanType = dtype?.trim()?.lowercase(Locale.ROOT)
        if (cleanType in setOf("android", "phone", "mobile")) return true
        if (cleanType in setOf("pc", "windows", "desktop", "laptop", "linux", "macos", "mac")) return false

        val cleanId = deviceId?.trim()?.takeIf { it.isNotBlank() }
        if (cleanId != null) {
            val saved = _savedDevices.value.firstOrNull {
                it.deviceId.equals(cleanId, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(cleanId, ignoreCase = true))
            }
            if (saved != null) {
                if (saved.isPhone || saved.transferPort == org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT ||
                    saved.port == org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT
                ) {
                    return true
                }
                val savedNorm = normalizeSavedDeviceType(saved.deviceType, saved.port, saved.transferPort)
                if (savedNorm == "pc") return false
            }

            val sess = _connectedPeerSessions.value.values.firstOrNull {
                it.deviceId.equals(cleanId, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(cleanId, ignoreCase = true))
            }
            if (sess != null) {
                val sessNorm = normalizeSavedDeviceType(sess.deviceType, sess.port, sess.transferPort, sess.isInbound)
                if (sessNorm != null) return sessNorm == "android"
            }

            val selected = activeSelectedDevice()
            if (selected != null && (selected.deviceId.equals(cleanId, ignoreCase = true) ||
                    (!selected.snowId.isNullOrBlank() && selected.snowId.equals(cleanId, ignoreCase = true)))
            ) {
                val targetType = resolveTargetDeviceType(selected, _uiConnectionState.value)
                if (targetType == TargetDeviceType.ANDROID_PEER) return true
                if (targetType == TargetDeviceType.WINDOWS_PC) return false
            }
        }
        return port == org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT ||
            (isInbound && cleanType !in setOf("pc", "windows", "desktop", "laptop", "linux", "macos", "mac"))
    }

    fun onInboundPeerAuthenticated(event: PeerAuthEvent) {
        val cleanId = event.peerDeviceId.trim()
        if (cleanId.isEmpty()) return
        val existingTok = activeTokenStorage.getTokenForDevice(cleanId)
        val peerHostTokenStore = SharedPreferencesTokenStorage(
            appContext,
            prefName = SharedPreferencesTokenStorage.PEER_HOST_PREFS_NAME
        )
        if (!event.authToken.isNullOrBlank()) {
            if (existingTok.isNullOrBlank() || event.isNewPairing) {
                activeTokenStorage.saveTokenForDevice(cleanId, event.authToken)
            }
            if (peerHostTokenStore.getTokenForDevice(cleanId).isNullOrBlank() || event.isNewPairing) {
                peerHostTokenStore.saveTokenForDevice(cleanId, event.authToken)
            }
        }
        serviceRef?.peerHostManager?.getMediaServer()?.unrevokeDevice(cleanId)
        persistPairedPeerSymmetricCredentials(cleanId, event.authToken, event.peerCertFingerprint)
        val resolvedType = normalizeSavedDeviceType(
            rawType = event.peerDeviceType,
            port = event.peerPort,
            transferPort = event.transferPort,
            isInbound = true
        ) ?: "android"
        val isPhone = resolvedType == "android"
        val effTransferPort = if (event.transferPort > 0) {
            event.transferPort
        } else if (isPhone) {
            org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
        } else {
            8766
        }
        val session = ConnectedPeerSession(
            deviceId = cleanId,
            deviceName = event.peerDeviceName.ifBlank { cleanId },
            deviceType = resolvedType,
            snowId = event.peerSnowId?.trim()?.uppercase()?.takeIf { it.isNotBlank() },
            host = event.peerHost?.trim().orEmpty(),
            port = event.peerPort,
            transferPort = effTransferPort,
            networkId = event.networkId?.trim()?.uppercase()?.takeIf { it.isNotBlank() },
            transportKind = "peer_host",
            isInbound = true
        )
        inboundPeerSessions[cleanId] = session
        val existingSaved = _savedDevices.value.firstOrNull {
            it.deviceId.equals(cleanId, ignoreCase = true) ||
                (!session.snowId.isNullOrBlank() && it.snowId.equals(session.snowId, ignoreCase = true))
        }
        val effectiveRel = event.relationship?.trim()?.lowercase()?.takeIf {
            it in setOf("member", "direct_peer", "external_network")
        } ?: existingSaved?.relationship?.trim()?.lowercase()?.takeIf {
            it in setOf("member", "direct_peer", "external_network")
        } ?: "member"
        if (effectiveRel == "member") {
            applyNonConflictingNetworkAdoption(session.networkId)
        }
        val existingProfile = existingSaved?.permissionProfile
        val effectiveProfile = existingProfile?.takeIf { isExplicitPermissionProfileToken(it) && it != "not_allowed" }
            ?: if (event.isNewPairing) "full_control" else "full_control"

        recordSuccessfulConnection(
            host = session.host,
            port = session.port,
            sessionId = "inbound-$cleanId",
            tier = "owner",
            peerDeviceName = session.deviceName,
            peerDeviceType = session.deviceType,
            peerDeviceId = cleanId,
            peerSnowId = session.snowId,
            peerPermissionProfile = effectiveProfile,
            peerNetworkId = if (effectiveRel == "direct_peer") null else session.networkId,
            peerTransferPort = session.transferPort,
            peerRelationship = effectiveRel
        )
        if (_selectedTargetDeviceId.value.isNullOrBlank()) {
            _selectedTargetDeviceId.value = cleanId
        }
        refreshUnifiedConnectedPeers()
        refreshTransportSnapshot(cleanId)
        replayOfflineClipboardForPeer(cleanId)
        appendLog("INFO", TAG, "Inbound peer authenticated: ${session.deviceName} [$cleanId] (${session.deviceType})")
    }

    fun onInboundPeerDisconnected(peerDeviceId: String) {
        val cleanId = peerDeviceId.trim()
        if (cleanId.isEmpty()) return
        inboundPeerSessions.keys.filter { it.equals(cleanId, ignoreCase = true) }.forEach {
            inboundPeerSessions.remove(it)
        }
        refreshUnifiedConnectedPeers()
        appendLog("INFO", TAG, "Inbound peer disconnected: $cleanId")
    }

    internal fun refreshUnifiedConnectedPeers() {
        val map = LinkedHashMap<String, ConnectedPeerSession>()

        // 1. Outbound WebSocket client session
        val activeClient = serviceRef?.client
        val clientConn = _connectionState.value
        val clientAuth = _authState.value as? AuthState.Authenticated
        if (clientConn == ConnectionState.CONNECTED && clientAuth != null) {
            val outId = clientAuth.peerDeviceId?.trim()?.takeIf { it.isNotBlank() }
                ?: activeClient?.activeTargetDeviceId()?.takeIf { it.isNotBlank() }
                ?: activeClient?.currentTargetHost?.takeIf { it.isNotBlank() }
                ?: "desktop-core"
            val savedMatch = _savedDevices.value.firstOrNull {
                it.deviceId.equals(outId, ignoreCase = true) ||
                    (!clientAuth.peerSnowId.isNullOrBlank() && it.snowId.equals(clientAuth.peerSnowId, ignoreCase = true))
            }
            val resolvedType = normalizeSavedDeviceType(
                rawType = clientAuth.peerDeviceType ?: savedMatch?.deviceType,
                port = activeClient?.currentTargetPort ?: savedMatch?.port ?: 8765,
                transferPort = savedMatch?.transferPort ?: 0,
                isInbound = false
            ) ?: "pc"
            val isPhone = resolvedType == "android"
            val tPort = savedMatch?.transferPort?.takeIf { it > 0 }
                ?: if (isPhone) org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT else 8766
            val activeOutHost = activeClient?.currentTargetHost?.takeIf { it.isNotBlank() } ?: savedMatch?.host ?: connectedHost
            map[outId] = ConnectedPeerSession(
                deviceId = outId,
                deviceName = clientAuth.peerDeviceName?.takeIf { it.isNotBlank() } ?: savedMatch?.deviceName ?: "Connected Host",
                deviceType = resolvedType,
                snowId = clientAuth.peerSnowId ?: savedMatch?.snowId,
                host = activeOutHost,
                port = activeClient?.currentTargetPort ?: savedMatch?.port ?: 8765,
                transferPort = tPort,
                networkId = clientAuth.peerNetworkId ?: savedMatch?.networkId ?: getEffectiveNetworkId(),
                transportKind = if (org.snow.network.TransportClassifier.isLoopbackHost(activeOutHost)) "usb" else "outbound",
                isInbound = false
            )
        }

        // 1b. Additional pooled outbound multi-peer sessions
        serviceRef?.peerClients?.forEach { (pid, poolCli) ->
            val poolAuth = poolCli.authState.value as? AuthState.Authenticated
            if (poolCli.connectionState.value == ConnectionState.CONNECTED && poolAuth != null) {
                val outId = poolAuth.peerDeviceId?.trim()?.takeIf { it.isNotBlank() } ?: pid
                val savedMatch = _savedDevices.value.firstOrNull { it.deviceId.equals(outId, ignoreCase = true) }
                val resolvedType = normalizeSavedDeviceType(
                    rawType = poolAuth.peerDeviceType ?: savedMatch?.deviceType,
                    port = poolCli.currentTargetPort,
                    transferPort = savedMatch?.transferPort ?: 0,
                    isInbound = false
                ) ?: "pc"
                val isPhone = resolvedType == "android"
                val poolHost = poolCli.currentTargetHost.takeIf { it.isNotBlank() } ?: savedMatch?.host.orEmpty()
                map.putIfAbsent(
                    outId,
                    ConnectedPeerSession(
                        deviceId = outId,
                        deviceName = poolAuth.peerDeviceName?.takeIf { it.isNotBlank() } ?: savedMatch?.deviceName ?: outId,
                        deviceType = resolvedType,
                        snowId = poolAuth.peerSnowId ?: savedMatch?.snowId,
                        host = poolHost,
                        port = poolCli.currentTargetPort,
                        transferPort = savedMatch?.transferPort?.takeIf { it > 0 }
                            ?: if (isPhone) org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT else 8766,
                        networkId = poolAuth.peerNetworkId ?: savedMatch?.networkId ?: getEffectiveNetworkId(),
                        transportKind = if (org.snow.network.TransportClassifier.isLoopbackHost(poolHost)) "usb" else "outbound",
                        isInbound = false
                    )
                )
            }
        }

        // 2. Inbound authenticated peers connected to AndroidPeerHostServer
        serviceRef?.peerHostManager?.listAuthenticatedPeerInfos()?.forEach { ev ->
            val saved = _savedDevices.value.firstOrNull { it.deviceId.equals(ev.peerDeviceId, ignoreCase = true) }
            val resolvedType = normalizeSavedDeviceType(
                rawType = ev.peerDeviceType.takeIf { it.isNotBlank() } ?: saved?.deviceType,
                port = if (ev.peerPort > 0) ev.peerPort else saved?.port ?: org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT,
                transferPort = ev.transferPort.takeIf { it > 0 } ?: saved?.transferPort ?: 0,
                isInbound = true
            ) ?: "android"
            val isPhone = resolvedType == "android"
            map.putIfAbsent(
                ev.peerDeviceId,
                ConnectedPeerSession(
                    deviceId = ev.peerDeviceId,
                    deviceName = ev.peerDeviceName.ifBlank { saved?.deviceName ?: ev.peerDeviceId },
                    deviceType = resolvedType,
                    snowId = ev.peerSnowId ?: saved?.snowId,
                    host = ev.peerHost?.takeIf { it.isNotBlank() } ?: saved?.host.orEmpty(),
                    port = if (ev.peerPort > 0) ev.peerPort else saved?.port ?: org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT,
                    transferPort = if (ev.transferPort > 0) ev.transferPort else if (isPhone) org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT else 8766,
                    networkId = ev.networkId ?: saved?.networkId,
                    transportKind = "peer_host",
                    isInbound = true
                )
            )
        }
        inboundPeerSessions.values.forEach { sess ->
            map.putIfAbsent(sess.deviceId, sess)
        }

        // 3. Verified remote relay peers (multiplexed N>1 E2E tunnels + active target fallback)
        val rc = serviceRef?.relayClient
        if (rc != null && rc.isSessionAndTunnelVerified()) {
            val relayPeerIds = LinkedHashSet<String>()
            rc.targetPeerId.trim().takeIf { it.isNotBlank() && rc.isPeerTunnelEstablished(it) }?.let { relayPeerIds.add(it) }
            _savedDevices.value.forEach { dev ->
                if (rc.isPeerTunnelEstablished(dev.deviceId)) {
                    relayPeerIds.add(dev.deviceId)
                }
            }
            if (relayPeerIds.isEmpty() && rc.targetPeerId.isNotBlank()) {
                relayPeerIds.add(rc.targetPeerId.trim())
            }
            for (rPeerId in relayPeerIds) {
                val saved = _savedDevices.value.firstOrNull { it.deviceId.equals(rPeerId, ignoreCase = true) }
                val resolvedType = normalizeSavedDeviceType(
                    rawType = saved?.deviceType,
                    port = saved?.port ?: 443,
                    transferPort = saved?.transferPort ?: 0,
                    isInbound = false
                ) ?: "pc"
                val isPhone = resolvedType == "android"
                map.putIfAbsent(
                    rPeerId,
                    ConnectedPeerSession(
                        deviceId = rPeerId,
                        deviceName = saved?.deviceName ?: rPeerId,
                        deviceType = resolvedType,
                        snowId = saved?.snowId,
                        host = rc.relayUrl,
                        port = saved?.port ?: 443,
                        transferPort = saved?.transferPort?.takeIf { it > 0 }
                            ?: if (isPhone) org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT else 8766,
                        networkId = rc.networkId.takeIf { it.isNotBlank() } ?: saved?.networkId,
                        transportKind = "relay",
                        isInbound = false
                    )
                )
            }
        }

        _connectedPeerSessions.value = map
        val curSel = _selectedTargetDeviceId.value
        if (curSel.isNullOrBlank() || (map.isNotEmpty() && !map.keys.any { it.equals(curSel, ignoreCase = true) } && _savedDevices.value.none { it.deviceId.equals(curSel, ignoreCase = true) })) {
            _selectedTargetDeviceId.value = map.keys.firstOrNull()
        }
        _uiConnectionState.value = recomputeEffectiveUiConnectionState(_connectionState.value, _authState.value)
    }

    internal fun recomputeEffectiveUiConnectionState(
        transport: ConnectionState = _connectionState.value,
        auth: AuthState = _authState.value
    ): ConnectionState {
        val base = resolveUiConnectionState(transport, auth)
        if (base == ConnectionState.CONNECTED) return ConnectionState.CONNECTED
        val hasInbound = inboundPeerSessions.isNotEmpty() ||
            (serviceRef?.peerHostManager?.listAuthenticatedPeers()?.isNotEmpty() == true)
        val hasPooled = serviceRef?.peerClients?.values?.any {
            it.connectionState.value == ConnectionState.CONNECTED && it.authState.value is AuthState.Authenticated
        } == true
        val hasRelay = serviceRef?.relayClient?.isSessionAndTunnelVerified() == true
        return if (hasInbound || hasPooled || hasRelay) ConnectionState.CONNECTED else base
    }

    internal fun onPooledPeerStateChanged(peerId: String, poolClient: org.snow.network.SnowWebSocketClient) {
        val clean = peerId.trim()
        val auth = poolClient.authState.value as? AuthState.Authenticated
        val isConn = poolClient.connectionState.value == ConnectionState.CONNECTED
        val resolvedPeerId = auth?.peerDeviceId?.trim()?.takeIf { it.isNotBlank() } ?: clean
        if (isConn && auth != null) {
            val host = poolClient.currentTargetHost.takeIf { it.isNotBlank() }
                ?: _savedDevices.value.firstOrNull { it.deviceId.equals(resolvedPeerId, ignoreCase = true) }?.host.orEmpty()
            val port = poolClient.currentTargetPort
            val existingDev = _savedDevices.value.find {
                it.deviceId.equals(resolvedPeerId, ignoreCase = true) ||
                    (!auth.peerSnowId.isNullOrBlank() && it.snowId.equals(auth.peerSnowId, ignoreCase = true))
            }
            val existingRel = existingDev?.relationship?.trim()?.lowercase() ?: "member"
            if (existingRel == "member") {
                applyNonConflictingNetworkAdoption(auth.peerNetworkId)
            }
            if (host.isNotBlank()) {
                recordSuccessfulConnection(
                    host = host,
                    port = port,
                    sessionId = auth.sessionId,
                    tier = auth.trustTier,
                    peerDeviceName = auth.peerDeviceName,
                    peerDeviceType = auth.peerDeviceType,
                    peerDeviceId = resolvedPeerId,
                    peerSnowId = auth.peerSnowId,
                    peerPermissionProfile = auth.permissionProfile,
                    peerNetworkId = auth.peerNetworkId,
                    peerRelationship = existingRel
                )
            }
        }
        refreshUnifiedConnectedPeers()
        if (isConn && auth != null && !poolClient.currentTargetHost.isNullOrBlank()) {
            syncActiveTransportState(
                peerId = resolvedPeerId,
                host = poolClient.currentTargetHost,
                port = poolClient.currentTargetPort,
                isPrimaryClient = false
            )
        } else {
            if (resolvedPeerId.isNotBlank()) {
                refreshTransportSnapshot(resolvedPeerId)
            }
            if (clean.isNotBlank() && !clean.equals(resolvedPeerId, ignoreCase = true)) {
                refreshTransportSnapshot(clean)
            }
        }
        if (isConn && auth != null) {
            val replayId = resolvedPeerId.ifBlank { clean }
            if (replayId.isNotBlank()) {
                replayOfflineClipboardForPeer(replayId)
            }
            refreshNetworksAndProposals()
        }
    }

    internal fun resolveTargetPeerContext(explicitTargetId: String? = null): ConnectedPeerSession? {
        val sessions = _connectedPeerSessions.value
        val desiredId = explicitTargetId?.trim()?.takeIf { it.isNotBlank() }
            ?: _selectedTargetDeviceId.value?.trim()?.takeIf { it.isNotBlank() }

        if (desiredId != null) {
            sessions.values.firstOrNull {
                it.deviceId.equals(desiredId, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(desiredId, ignoreCase = true))
            }?.let { return it }
        }

        val activeClient = serviceRef?.client
        val activeAuth = _authState.value as? AuthState.Authenticated
        if (activeClient != null && activeClient.connectionState.value == ConnectionState.CONNECTED && activeAuth != null) {
            val id = activeAuth.peerDeviceId?.takeIf { it.isNotBlank() } ?: activeClient.activeTargetDeviceId() ?: "desktop-core"
            val resolvedType = normalizeSavedDeviceType(
                rawType = activeAuth.peerDeviceType,
                port = activeClient.currentTargetPort,
                isInbound = false
            ) ?: "pc"
            val isPhone = resolvedType == "android"
            val activeHost = activeClient.currentTargetHost.takeIf { it.isNotBlank() } ?: connectedHost
            return ConnectedPeerSession(
                deviceId = id,
                deviceName = activeAuth.peerDeviceName ?: "Connected Host",
                deviceType = resolvedType,
                snowId = activeAuth.peerSnowId,
                host = activeHost,
                port = activeClient.currentTargetPort,
                transferPort = if (isPhone) org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT else 8766,
                networkId = activeAuth.peerNetworkId ?: getEffectiveNetworkId(),
                transportKind = if (org.snow.network.TransportClassifier.isLoopbackHost(activeHost)) "usb" else "outbound",
                isInbound = false
            )
        }

        return sessions.values.firstOrNull()
    }

    internal fun syncActiveTransportState(
        peerId: String?,
        host: String,
        port: Int,
        route: org.snow.network.TransportRoute? = null,
        isPrimaryClient: Boolean = true
    ) {
        val cleanHost = host.trim()
        val resolvedPeerId = peerId?.trim()?.takeIf { it.isNotBlank() }
            ?: (_authState.value as? AuthState.Authenticated)?.peerDeviceId?.trim()?.takeIf { it.isNotBlank() }
            ?: serviceRef?.client?.activeTargetDeviceId()?.trim()?.takeIf { it.isNotBlank() }
            ?: if (cleanHost.isNotBlank()) resolveDeviceIdForHost(cleanHost) else null
            ?: _selectedTargetDeviceId.value?.trim()?.takeIf { it.isNotBlank() }

        val resolvedRoute = route ?: org.snow.network.TransportClassifier.classifyRoute(host = cleanHost)
        if (isPrimaryClient && cleanHost.isNotBlank()) {
            connectedHost = cleanHost
            _connectedEndpoint.value = "$cleanHost:$port"
        }

        val orch = activeTransportOrchestrator()
        if (resolvedPeerId != null && cleanHost.isNotBlank()) {
            val tPort = resolveActiveTransferPort(resolvedPeerId)
            orch.markVerified(
                deviceId = resolvedPeerId,
                route = resolvedRoute,
                host = cleanHost,
                port = port,
                transferPort = tPort,
                isActive = true
            )
            val updatedSessions = _connectedPeerSessions.value.toMutableMap()
            val prevSess = updatedSessions.entries.firstOrNull {
                it.key.equals(resolvedPeerId, ignoreCase = true) || it.value.deviceId.equals(resolvedPeerId, ignoreCase = true)
            }
            if (prevSess != null) {
                updatedSessions[prevSess.key] = prevSess.value.copy(
                    host = cleanHost,
                    port = port,
                    transferPort = tPort,
                    transportKind = when (resolvedRoute) {
                        org.snow.network.TransportRoute.USB -> "usb"
                        org.snow.network.TransportRoute.REMOTE_RELAY -> "relay"
                        else -> if (prevSess.value.isInbound) "peer_host" else "outbound"
                    }
                )
                _connectedPeerSessions.value = updatedSessions
            } else {
                refreshUnifiedConnectedPeers()
            }
            _transportSnapshots.value = _transportSnapshots.value.toMutableMap().apply {
                this[resolvedPeerId] = orch.snapshotFor(resolvedPeerId)
            }
        } else {
            refreshUnifiedConnectedPeers()
        }
    }

    internal fun onClientRouteFallback(
        peerId: String?,
        lostRoute: org.snow.network.TransportRoute,
        nextHost: String? = null,
        nextPort: Int? = null
    ) {
        val resolvedPeerId = peerId?.trim()?.takeIf { it.isNotBlank() }
            ?: (_authState.value as? AuthState.Authenticated)?.peerDeviceId?.trim()?.takeIf { it.isNotBlank() }
            ?: serviceRef?.client?.activeTargetDeviceId()?.trim()?.takeIf { it.isNotBlank() }
            ?: _selectedTargetDeviceId.value?.trim()?.takeIf { it.isNotBlank() }

        val orch = activeTransportOrchestrator()
        if (resolvedPeerId != null) {
            orch.handleTransportLoss(resolvedPeerId, lostRoute, reason = "${lostRoute.shortLabel} disconnected")
        }
        val cleanNextHost = nextHost?.trim()?.takeIf { it.isNotBlank() }
        if (cleanNextHost != null) {
            val p = nextPort?.takeIf { it in 1..65535 } ?: 8765
            syncActiveTransportState(resolvedPeerId, cleanNextHost, p)
        } else {
            refreshUnifiedConnectedPeers()
            if (resolvedPeerId != null) {
                refreshTransportSnapshot(resolvedPeerId)
            }
        }
    }

    fun resolveConsistentTransportBadge(
        deviceId: String? = null,
        shortLabel: Boolean = false
    ): String {
        val targetId = deviceId?.trim()?.takeIf { it.isNotBlank() }
            ?: _selectedTargetDeviceId.value?.trim()?.takeIf { it.isNotBlank() }
            ?: (_authState.value as? AuthState.Authenticated)?.peerDeviceId
            ?: _connectedPeerSessions.value.keys.firstOrNull()
        val snap = targetId?.let { _transportSnapshots.value[it] }
        if (snap?.activeRoute != null) {
            return if (shortLabel) snap.activeRoute.shortLabel else snap.activeRoute.badge
        }
        val sess = targetId?.let { id ->
            _connectedPeerSessions.value.values.firstOrNull {
                it.deviceId.equals(id, ignoreCase = true) || (!it.snowId.isNullOrBlank() && it.snowId.equals(id, ignoreCase = true))
            }
        }
        if (sess != null) {
            val r = org.snow.network.TransportClassifier.classifyRoute(
                transport = sess.transportKind,
                host = sess.host
            )
            return if (shortLabel) r.shortLabel else r.badge
        }
        val ep = _connectedEndpoint.value.orEmpty()
        if (ep.isNotBlank()) {
            val r = org.snow.network.TransportClassifier.classifyRoute(host = ep)
            return if (shortLabel) r.shortLabel else r.badge
        }
        return if (shortLabel) "Auto" else "Wi-Fi • Zero Data"
    }

    private suspend fun dispatchBidirectionalPeerAction(
        targetDeviceId: String?,
        action: String,
        data: Map<String, Any?> = emptyMap(),
        timeoutMs: Long = 20_000L
    ): Pair<Map<String, Any?>?, String?> {
        val targetCtx = resolveTargetPeerContext(targetDeviceId)
        val resolvedId = targetDeviceId?.trim()?.takeIf { it.isNotBlank() } ?: targetCtx?.deviceId

        val svc = serviceRef
        val client = svc?.client
        val clientAuth = client?.authState?.value as? AuthState.Authenticated

        fun decodeWsReply(resp: org.snow.protocol.SnowMessage, unwrapRelay: Boolean): Pair<Map<String, Any?>?, String?> {
            if (!resp.isSuccess) {
                val errTxt = resp.error?.message
                    ?: (resp.payload?.get("error") as? String)
                    ?: "Request '$action' failed."
                return null to errTxt
            }
            val payload = resp.payload ?: emptyMap()
            if (!unwrapRelay) return payload to null
            val innerData = payload["data"] as? Map<*, *>
            @Suppress("UNCHECKED_CAST")
            return ((innerData as? Map<String, Any?>) ?: payload) to null
        }

        // 1. Direct outbound client match (or when no specific alternate target is selected)
        if (client != null && client.connectionState.value == ConnectionState.CONNECTED && clientAuth != null) {
            val outboundPeerId = clientAuth.peerDeviceId?.takeIf { it.isNotBlank() } ?: client.activeTargetDeviceId()
            val matchesDirect = resolvedId == null ||
                outboundPeerId.equals(resolvedId, ignoreCase = true) ||
                (!clientAuth.peerSnowId.isNullOrBlank() && clientAuth.peerSnowId.equals(resolvedId, ignoreCase = true)) ||
                (targetCtx != null && targetCtx.host.isNotBlank() && targetCtx.host.equals(client.currentTargetHost, ignoreCase = true))
            if (matchesDirect) {
                val deferred = kotlinx.coroutines.CompletableDeferred<Pair<Map<String, Any?>?, String?>>()
                client.sendRequest(action, data) { resp ->
                    deferred.complete(decodeWsReply(resp, unwrapRelay = false))
                }
                return kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { deferred.await() }
                    ?: (null to "Request '$action' timed out.")
            }
        }

        // 1b. Direct pooled outbound multi-peer client
        if (svc != null && resolvedId != null) {
            val poolClient = svc.getConnectedPoolClient(resolvedId)
            if (poolClient != null) {
                val deferred = kotlinx.coroutines.CompletableDeferred<Pair<Map<String, Any?>?, String?>>()
                poolClient.sendRequest(action, data) { resp ->
                    deferred.complete(decodeWsReply(resp, unwrapRelay = false))
                }
                return kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { deferred.await() }
                    ?: (null to "Request '$action' timed out.")
            }
        }

        // 2. Direct inbound peer connected to AndroidPeerHostServer
        if (svc != null && resolvedId != null) {
            val hostPeers = svc.peerHostManager.listAuthenticatedPeers()
            if (hostPeers.any { it.equals(resolvedId, ignoreCase = true) }) {
                return svc.peerHostManager.sendRequestToPeer(resolvedId, action, data, timeoutMs)
            }
        }

        // 3. Verified remote relay tunnel (direct E2E tunnel to any pinned peer or fallback hub relay)
        val rc = svc?.relayClient
        if (rc != null && rc.isSessionAndTunnelVerified()) {
            val targetId = resolvedId ?: rc.targetPeerId.trim().takeIf { it.isNotBlank() }
            val hasDirectTunnel = targetId != null && (
                rc.isPeerTunnelEstablished(targetId) ||
                    !rc.resolveExpectedPeerFingerprint(targetId).isNullOrBlank() ||
                    rc.targetPeerId.equals(targetId, ignoreCase = true)
                )
            val deferred = kotlinx.coroutines.CompletableDeferred<Pair<Map<String, Any?>?, String?>>()
            val sent = if (hasDirectTunnel && targetId != null) {
                rc.sendRequest(targetId, action, data) { resp ->
                    deferred.complete(decodeWsReply(resp, unwrapRelay = false))
                }
            } else {
                val relayHubPeer = rc.targetPeerId.trim().takeIf { it.isNotBlank() }
                    ?: _savedDevices.value.firstOrNull { rc.isPeerTunnelEstablished(it.deviceId) }?.deviceId
                if (relayHubPeer != null && targetId != null) {
                    rc.sendRequest(
                        relayHubPeer,
                        "peer_relay_request",
                        mapOf("target_device_id" to targetId, "action" to action, "data" to data, "hop_limit" to 2)
                    ) { resp ->
                        deferred.complete(decodeWsReply(resp, unwrapRelay = true))
                    }
                } else false
            }
            if (sent) {
                return kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { deferred.await() }
                    ?: (null to "Remote relay request '$action' timed out.")
            }
        }

        // 4. Fallback mesh relay through connected outbound client (e.g. targeting another mesh peer through PC/PeerHost)
        if (client != null && client.connectionState.value == ConnectionState.CONNECTED && clientAuth != null && resolvedId != null) {
            val deferred = kotlinx.coroutines.CompletableDeferred<Pair<Map<String, Any?>?, String?>>()
            client.sendRequest(
                "peer_relay_request",
                mapOf("target_device_id" to resolvedId, "action" to action, "data" to data, "hop_limit" to 2)
            ) { resp ->
                deferred.complete(decodeWsReply(resp, unwrapRelay = true))
            }
            return kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { deferred.await() }
                ?: (null to "Relayed request '$action' timed out.")
        }

        return null to "Peer device is not connected."
    }

    /**
     * Unified request helper: prefers direct connected local WSS client for its matching peer,
     * falling back transparently to multiplexed Render Hub E2E relay or Peer Host channels.
     */
    internal fun sendToActivePeerOrRelay(
        action: String,
        data: Map<String, Any?> = emptyMap(),
        targetDeviceId: String? = null,
        timeoutMs: Long = 20_000L,
        onResponse: (org.snow.protocol.SnowMessage) -> Unit
    ): Boolean {
        val dispatchOverride = peerRequestDispatchOverrideForTest
        if (dispatchOverride != null) {
            return dispatchOverride.invoke(action, data, onResponse)
        }
        val targetCtx = resolveTargetPeerContext(targetDeviceId)
        val effectiveTargetId = targetDeviceId?.trim()?.takeIf { it.isNotBlank() } ?: targetCtx?.deviceId
        val client = activeClient()
        val clientAuth = client?.authState?.value as? AuthState.Authenticated
        if (client != null && client.connectionState.value == ConnectionState.CONNECTED && clientAuth != null) {
            val outboundPeerId = clientAuth.peerDeviceId?.takeIf { it.isNotBlank() } ?: client.activeTargetDeviceId()
            val matchesOutbound = effectiveTargetId == null ||
                outboundPeerId.equals(effectiveTargetId, ignoreCase = true) ||
                (!clientAuth.peerSnowId.isNullOrBlank() && clientAuth.peerSnowId.equals(effectiveTargetId, ignoreCase = true)) ||
                (targetCtx != null && targetCtx.transportKind == "outbound")
            if (matchesOutbound) {
                client.sendRequest(action, data, onResponse)
                return true
            }
        }
        val poolClient = effectiveTargetId?.let { serviceRef?.getConnectedPoolClient(it) }
        if (poolClient != null) {
            poolClient.sendRequest(action, data, onResponse)
            return true
        }
        val hasAnyPooled = serviceRef?.peerClients?.values?.any {
            it.connectionState.value == ConnectionState.CONNECTED && it.authState.value is AuthState.Authenticated
        } == true
        if (_uiConnectionState.value != ConnectionState.CONNECTED &&
            !hasAnyPooled &&
            serviceRef?.relayClient?.isSessionAndTunnelVerified() != true &&
            (serviceRef?.peerHostManager?.listAuthenticatedPeers()?.isEmpty() != false)
        ) {
            return false
        }
        repoScope.launch {
            val (resMap, err) = dispatchBidirectionalPeerAction(effectiveTargetId, action, data, timeoutMs)
            val msg = if (err == null && resMap != null) {
                org.snow.protocol.SnowMessage.createResponse(
                    correlationId = UUID.randomUUID().toString(),
                    payload = resMap
                )
            } else {
                org.snow.protocol.SnowMessage.createError(
                    code = org.snow.protocol.ErrorCode.INTERNAL_ERROR,
                    message = err ?: "Peer device unavailable."
                )
            }
            onResponse(msg)
        }
        return true
    }

    fun onIncomingRelayFileProgress(sourceId: String, txId: String, offset: Long, totalSize: Long) {
        if (txId.isBlank()) return
        mutateActiveTransfers { list ->
            list.map { item ->
                if (item.transferId == txId || item.serverTransferId == txId) {
                    item.copy(
                        bytesTransferred = offset.coerceAtLeast(0L),
                        totalBytes = if (totalSize > 0L) totalSize else item.totalBytes,
                        transportLabel = "Remote • Uses Data"
                    )
                } else {
                    item
                }
            }
        }
    }

    suspend fun handleIncomingRelayFile(
        sourceId: String,
        meta: Map<String, Any?>,
        stagedFile: File
    ): Map<String, Any?> = withContext(Dispatchers.IO) {
        if (!stagedFile.exists()) {
            return@withContext mapOf("status" to "error", "error" to "Staged relay file missing.")
        }
        val txId = (meta["transfer_id"] as? String)?.trim().orEmpty()
        val kind = (meta["kind"] as? String)?.trim()?.lowercase() ?: "file"
        val rawName = (meta["file_name"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: stagedFile.name
        val safeName = try {
            org.snow.capabilities.ClipboardHandler.sanitizeClipboardFileName(rawName)
        } catch (_: Exception) {
            File(rawName).name.ifBlank { "relay_${txId.ifBlank { "file" }}" }
        }
        val declaredSha = (meta["sha256"] as? String)?.trim()?.lowercase().orEmpty()
        val actualSha = try {
            FileTransferClient.computeSha256(stagedFile).lowercase()
        } catch (_: Exception) {
            ""
        }
        if (declaredSha.length == 64 && !actualSha.equals(declaredSha, ignoreCase = true)) {
            try { stagedFile.delete() } catch (_: Exception) {}
            return@withContext mapOf("status" to "error", "error" to "SHA-256 mismatch on incoming relay file.")
        }

        val effectiveStagingDir = try {
            safFolderManager.getStagingDir()
        } catch (_: Exception) {
            File(appContext.cacheDir, "relay_staging").apply { mkdirs() }
        }

        when (kind) {
            "clipboard_image", "clipboard_file", "clipboard_bundle" -> {
                val safeKey = txId.ifBlank { UUID.randomUUID().toString().replace("-", "").take(12) }
                val retained = File(effectiveStagingDir, "cliprelay_${safeKey}_$safeName")
                stagedFile.copyTo(retained, overwrite = true)
                try { stagedFile.delete() } catch (_: Exception) {}
                stagedIncomingClipRelayFiles[safeKey] = retained to actualSha
                serviceRef?.capabilityDispatcher?.registerStagedClipboardFile(safeKey, retained, actualSha)
                mapOf(
                    "status" to "ok",
                    "transfer_id" to safeKey,
                    "kind" to kind,
                    "sha256" to actualSha,
                    "size_bytes" to retained.length(),
                    "transport" to "remote_relay"
                )
            }
            "screenshot", "camera_photo" -> {
                val commitRes = safFolderManager.commitVerifiedDownload(stagedFile, safeName)
                if (commitRes.isSuccess) {
                    val saved = commitRes.getOrNull() ?: safeName
                    appendLog("INFO", TAG, "Received relay $kind from $sourceId: $saved")
                    mapOf(
                        "status" to "ok",
                        "transfer_id" to txId,
                        "kind" to kind,
                        "sha256" to actualSha,
                        "saved_path" to saved,
                        "transport" to "remote_relay"
                    )
                } else {
                    try { stagedFile.delete() } catch (_: Exception) {}
                    mapOf("status" to "error", "error" to (commitRes.exceptionOrNull()?.message ?: "Failed saving $kind"))
                }
            }
            else -> {
                val key = txId.ifBlank { UUID.randomUUID().toString().replace("-", "").take(12) }
                val retained = File(effectiveStagingDir, "relay_${key}_$safeName")
                stagedFile.copyTo(retained, overwrite = true)
                try { stagedFile.delete() } catch (_: Exception) {}
                val isExpectedDownload = _activeTransfers.value.any {
                    it.direction.equals("DOWNLOAD", true) && (it.transferId == key || it.serverTransferId == key)
                }
                if (isExpectedDownload) {
                    completedRelayDownloads[key] = retained
                }
                serviceRef?.capabilityDispatcher?.fileHandler?.registerStagedRelayFile(
                    transferId = key,
                    file = retained,
                    sha256 = actualSha,
                    sourceId = sourceId
                )
                if (meta["auto_commit"] == true) {
                    val commitRes = safFolderManager.commitVerifiedDownload(retained, safeName)
                    if (commitRes.isSuccess) {
                        serviceRef?.capabilityDispatcher?.fileHandler?.consumeStagedRelayFile(key)
                        return@withContext mapOf(
                            "status" to "ok",
                            "transfer_id" to key,
                            "sha256" to actualSha,
                            "saved_path" to (commitRes.getOrNull() ?: safeName),
                            "transport" to "remote_relay"
                        )
                    }
                }
                mapOf(
                    "status" to "ok",
                    "transfer_id" to key,
                    "sha256" to actualSha,
                    "size_bytes" to retained.length(),
                    "transport" to "remote_relay"
                )
            }
        }
    }

    private fun observeClientFlows(client: SnowWebSocketClient) {
        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        client.autoReconnectEnabled = prefs.getBoolean(PREF_KEY_AUTO_CONNECT_ENABLED, true)
        client.targetDeviceLookupByEndpoint = { h, p ->
            val clean = h.trim()
            if (clean == "127.0.0.1" || clean == "localhost" || clean == "::1") {
                null
            } else {
                _savedDevices.value.firstOrNull { dev ->
                    (dev.host == clean && dev.port == p) ||
                        dev.recentEndpoints.any { ep -> ep.host == clean && ep.port == p }
                }?.deviceId
            }
        }
        client.onDeviceRevoked = { reason ->
            onDeviceRevokedReceived(reason)
        }
        client.onEndpointPromoted = { pid, promotedHost, promotedPort, _ ->
            syncActiveTransportState(
                peerId = pid,
                host = promotedHost,
                port = promotedPort,
                isPrimaryClient = true
            )
        }

        clientConnectionJob?.cancel()
        clientConnectionJob = repoScope.launch {
            client.connectionState.collectLatest { state ->
                _connectionState.value = state
                val currentAuth = client.authState.value
                _uiConnectionState.value = recomputeEffectiveUiConnectionState(state, currentAuth)
                refreshUnifiedConnectedPeers()
                if (state == ConnectionState.CONNECTED && currentAuth is AuthState.Authenticated) {
                    connectionAttemptCount = 0
                    if (client.currentTargetHost.isNotBlank()) {
                        connectedHost = client.currentTargetHost
                        _connectedEndpoint.value = "${client.currentTargetHost}:${client.currentTargetPort}"
                    }
                    queryPcStatus()
                } else if (state == ConnectionState.DISCONNECTED) {
                    _pcTelemetry.value = PcTelemetry.UNAVAILABLE
                    _fileTransferClient = null
                    _connectedEndpoint.value = null
                    connectedHost = ""
                    closeIncomingViewer()
                    invalidateWallpaperCache()
                }
            }
        }

        clientAuthJob?.cancel()
        clientAuthJob = repoScope.launch {
            client.authState.collectLatest { auth ->
                _authState.value = auth
                val currentConn = client.connectionState.value
                _uiConnectionState.value = recomputeEffectiveUiConnectionState(currentConn, auth)
                if (auth is AuthState.Authenticated && currentConn == ConnectionState.CONNECTED) {
                    connectionAttemptCount = 0
                    val host = client.currentTargetHost.takeIf { it.isNotBlank() } ?: connectedHost
                    val port = client.currentTargetPort
                    if (host.isNotBlank()) {
                        connectedHost = host
                        _connectedEndpoint.value = "$host:$port"
                    }
                    // Initialize dedicated FileTransferClient tied to this authenticated session
                    _fileTransferClient = createConfiguredTransferClient {
                        client.activeTargetDeviceId()
                            ?: auth.peerDeviceId?.trim()?.takeIf { it.isNotBlank() }
                    }
                    val existingDev = _savedDevices.value.find {
                        (!auth.peerDeviceId.isNullOrBlank() && it.deviceId.equals(auth.peerDeviceId, ignoreCase = true)) ||
                            (!auth.peerSnowId.isNullOrBlank() && it.snowId.equals(auth.peerSnowId, ignoreCase = true))
                    }
                    val existingRel = existingDev?.relationship?.trim()?.lowercase() ?: "member"
                    if (existingRel == "member") {
                        applyNonConflictingNetworkAdoption(auth.peerNetworkId)
                    }
                    // Auto-restore Instant Sync (enabled by default unless user explicitly disabled)
                    val sPrefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
                    if (sPrefs.getBoolean(PREF_KEY_INSTANT_SYNC, true)) {
                        toggleInstantClipboardSync(true)
                    }
                    if (sPrefs.getBoolean(PREF_KEY_AUTO_SYNC_SCREENSHOTS, false)) {
                        screenshotObserver.register()
                    }
                    queryPcStatus()
                    // Fetch latest shared clipboard buffer items and pending approvals immediately on auth
                    fetchClipboardBuffer()
                    refreshPendingApprovals(force = true)
                    refreshNetworksAndProposals()
                    (auth.peerDeviceId?.takeIf { it.isNotBlank() } ?: client.activeTargetDeviceId())?.let { pid ->
                        replayOfflineClipboardForPeer(pid)
                    }
                    if (auth !is AuthState.Authenticated || client.connectionState.value != ConnectionState.CONNECTED || client.authState.value != auth) {
                        return@collectLatest
                    }
                    // Update identity-first saved device history and endpoint ring buffer
                    recordSuccessfulConnection(
                        host = host,
                        port = port,
                        sessionId = auth.sessionId,
                        tier = auth.trustTier,
                        peerDeviceName = auth.peerDeviceName,
                        peerDeviceType = auth.peerDeviceType,
                        peerDeviceId = auth.peerDeviceId,
                        peerSnowId = auth.peerSnowId,
                        peerPermissionProfile = auth.permissionProfile,
                        peerNetworkId = auth.peerNetworkId,
                        peerRelationship = existingRel
                    )
                    refreshUnifiedConnectedPeers()
                    if (host.isNotBlank()) {
                        syncActiveTransportState(
                            peerId = auth.peerDeviceId ?: client.activeTargetDeviceId(),
                            host = host,
                            port = port,
                            isPrimaryClient = true
                        )
                    }
                } else {
                    refreshUnifiedConnectedPeers()
                    _fileTransferClient = null
                    _connectedEndpoint.value = null
                    if (auth !is AuthState.Connecting && auth !is AuthState.ConnectedUnauthenticated) {
                        _pcTelemetry.value = PcTelemetry.UNAVAILABLE
                        connectedHost = ""
                    }
                    screenshotObserver.unregister()
                    approvalsEpoch.incrementAndGet()
                    approvalsFetchInFlight.set(false)
                    approvalsPendingQueued.set(false)
                    _pendingApprovals.value = emptyList()
                    _pendingApprovalsCount.value = 0
                }
            }
        }
    }

    private fun observeDiscoveryFlow(discoveryManager: org.snow.network.DiscoveryManager) {
        discoveryJob?.cancel()
        discoveryJob = repoScope.launch {
            discoveryManager.peers.collectLatest { peersList ->
                _discoveredPeers.value = peersList
            }
        }
    }

    // --- Device Connection & Discovery Actions ---

    @Volatile
    internal var lastConnectRequestForTest: Triple<String, Int, String?>? = null
    internal val connectRequestsForTest = java.util.concurrent.CopyOnWriteArrayList<Triple<String, Int, String?>>()
    internal var connectLauncherForTest: ((String, Int, String?, org.snow.network.ConnectionHandshakeMode) -> Unit)? = null
    internal var allowLoopbackCandidateIpsForTest: Boolean = false
    internal var qrCandidateTimeoutMs: Long = 2500L
    internal var qrLanProbeTimeoutMs: Long = 1200L
    internal var tcpReachableProberForTest: ((String, Int, Long) -> Boolean)? = null

    internal fun probeTcpReachable(host: String, port: Int, timeoutMs: Long = qrLanProbeTimeoutMs): Boolean {
        tcpReachableProberForTest?.let { return it.invoke(host, port, timeoutMs) }
        return try {
            java.net.Socket().use { sock ->
                sock.connect(java.net.InetSocketAddress(host, port), timeoutMs.toInt().coerceIn(200, 5000))
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private data class PendingOfflineClipboardEntry(
        val payload: Map<String, Any?>,
        val queuedAtMs: Long,
        val attemptCount: Int = 0,
        val eventKey: String = ""
    )

    internal var clipboardClockMsProvider: () -> Long = { System.currentTimeMillis() }
    internal var clipboardRetryBackoffBaseMs: Long = 250L

    private val pendingOfflineClipboardByPeer = ConcurrentHashMap<String, MutableList<PendingOfflineClipboardEntry>>()

    internal fun isPermanentClipboardError(err: String?): Boolean {
        val clean = err?.trim()?.takeIf { it.isNotBlank() } ?: return false
        return PERMANENT_CLIPBOARD_ERRORS.any { clean.contains(it, ignoreCase = true) }
    }

    private fun resolveOfflineClipboardEventKey(payload: Map<String, Any?>): String {
        val evId = (payload["event_id"] as? String)?.trim()?.takeIf { it.isNotBlank() }
        if (evId != null) return "ev:$evId"
        val txt = (payload["text"] as? String) ?: (payload["content"] as? String) ?: ""
        return "hash:${txt.hashCode()}"
    }

    private fun persistPairedPeerSymmetricCredentials(
        peerDeviceId: String,
        authToken: String?,
        certFingerprint: String? = null
    ) {
        val cleanId = peerDeviceId.trim()
        if (cleanId.isEmpty()) return
        val peerHostTokenStore = SharedPreferencesTokenStorage(
            appContext,
            prefName = SharedPreferencesTokenStorage.PEER_HOST_PREFS_NAME
        )
        if (!authToken.isNullOrBlank()) {
            activeTokenStorage.saveTokenForDevice(cleanId, authToken)
            peerHostTokenStore.saveTokenForDevice(cleanId, authToken)
        }
        val cleanFp = certFingerprint?.replace(":", "")?.replace(" ", "")?.trim()?.uppercase()
        if (cleanFp != null && cleanFp.length == 64 && cleanFp.all { it in '0'..'9' || it in 'A'..'F' }) {
            if (activeCertPinStorage.getPinnedFingerprintForDevice(cleanId) == null) {
                activeCertPinStorage.pinFingerprintForDevice(cleanId, cleanFp)
            }
        }
        serviceRef?.peerHostManager?.getMediaServer()?.unrevokeDevice(cleanId)
    }

    private fun queueOfflineClipboardForPeer(peerId: String, payload: Map<String, Any?>) {
        queueOfflineClipboardForPeerInternal(peerId = peerId, payload = payload, attemptCount = 0)
    }

    internal fun queueOfflineClipboardForPeerInternal(
        peerId: String,
        payload: Map<String, Any?>,
        attemptCount: Int = 0,
        queuedAtMs: Long = clipboardClockMsProvider()
    ) {
        val clean = peerId.trim()
        if (clean.isEmpty()) return
        if (attemptCount >= CLIPBOARD_OFFLINE_MAX_RETRIES) return
        val now = clipboardClockMsProvider()
        if (now - queuedAtMs > CLIPBOARD_OFFLINE_TTL_MS) return
        val eventKey = resolveOfflineClipboardEventKey(payload)
        val q = pendingOfflineClipboardByPeer.computeIfAbsent(clean) { java.util.Collections.synchronizedList(mutableListOf()) }
        synchronized(q) {
            q.removeAll { now - it.queuedAtMs > CLIPBOARD_OFFLINE_TTL_MS }
            q.removeAll { it.eventKey == eventKey }
            if (q.size >= 10) q.removeAt(0)
            q.add(
                PendingOfflineClipboardEntry(
                    payload = LinkedHashMap(payload),
                    queuedAtMs = queuedAtMs,
                    attemptCount = attemptCount,
                    eventKey = eventKey
                )
            )
        }
    }

    internal fun replayOfflineClipboardForPeer(peerId: String) {
        val clean = peerId.trim()
        if (clean.isEmpty()) return
        val q = pendingOfflineClipboardByPeer.remove(clean) ?: return
        val now = clipboardClockMsProvider()
        val items = synchronized(q) {
            q.filter {
                now - it.queuedAtMs <= CLIPBOARD_OFFLINE_TTL_MS &&
                    it.attemptCount < CLIPBOARD_OFFLINE_MAX_RETRIES
            }
        }
        if (items.isEmpty()) return
        val action = if (resolveIsAndroidPeer(clean)) "clipboard_push" else "desktop_clipboard_set"
        repoScope.launch(Dispatchers.IO) {
            for (entry in items) {
                val curNow = clipboardClockMsProvider()
                if (curNow - entry.queuedAtMs > CLIPBOARD_OFFLINE_TTL_MS) continue
                if (entry.attemptCount >= CLIPBOARD_OFFLINE_MAX_RETRIES) continue
                if (entry.attemptCount > 0 && clipboardRetryBackoffBaseMs > 0L) {
                    delay((entry.attemptCount * clipboardRetryBackoffBaseMs).coerceAtMost(1_500L))
                }
                val senderOverride = clipboardPeerActionSenderForTest
                val (_, err) = if (senderOverride != null) {
                    senderOverride.invoke(clean, action, entry.payload)
                } else {
                    dispatchBidirectionalPeerAction(clean, action, entry.payload)
                }
                if (err != null) {
                    if (isPermanentClipboardError(err)) {
                        appendLog("WARNING", TAG, "Dropping queued clipboard event for $clean due to permanent error: $err")
                        continue
                    }
                    val nextAttempt = entry.attemptCount + 1
                    if (nextAttempt < CLIPBOARD_OFFLINE_MAX_RETRIES) {
                        queueOfflineClipboardForPeerInternal(
                            peerId = clean,
                            payload = entry.payload,
                            attemptCount = nextAttempt,
                            queuedAtMs = entry.queuedAtMs
                        )
                    } else {
                        appendLog("WARNING", TAG, "Dropping queued clipboard event for $clean after $CLIPBOARD_OFFLINE_MAX_RETRIES attempts: $err")
                    }
                }
            }
        }
    }

    @JvmOverloads
    fun connect(
        host: String,
        port: Int,
        targetDeviceId: String? = null,
        handshakeMode: org.snow.network.ConnectionHandshakeMode = org.snow.network.ConnectionHandshakeMode.STANDARD_OR_AUTO
    ) {
        val cleanHost = host.trim()
        if (cleanHost.isEmpty() || port !in 1..65535) {
            appendLog("ERROR", TAG, "Invalid host or port: $cleanHost:$port")
            return
        }

        val matchingDevice = _savedDevices.value.find {
            (targetDeviceId != null && it.deviceId == targetDeviceId) || (it.host == cleanHost && it.port == port)
        }
        val resolvedTargetId = targetDeviceId?.trim()?.takeIf { it.isNotBlank() } ?: matchingDevice?.deviceId
        if (matchingDevice?.connectionMode == "remote_only" || matchingDevice?.connectionMode == "remote") {
            appendLog("WARNING", TAG, "Cannot connect locally: '${matchingDevice.deviceName}' is pinned to Remote • Uses Data.")
            return
        }

        val activeSvc = serviceRef
        val activePrimaryAuth = _authState.value as? AuthState.Authenticated
        val currentPrimaryPeerId = activePrimaryAuth?.peerDeviceId?.trim() ?: activeSvc?.client?.activeTargetDeviceId()
        if (connectLauncherForTest == null &&
            activeSvc != null &&
            resolvedTargetId != null &&
            activeSvc.client.connectionState.value == ConnectionState.CONNECTED &&
            activePrimaryAuth != null &&
            !currentPrimaryPeerId.isNullOrBlank() &&
            !currentPrimaryPeerId.equals(resolvedTargetId, ignoreCase = true)
        ) {
            // Preserve existing connection cleanly in multi-device mesh via dedicated pooled client!
            val poolClient = activeSvc.getOrCreatePeerPoolClient(resolvedTargetId)
            poolClient.connect(cleanHost, port, resolvedTargetId, handshakeMode)
            refreshUnifiedConnectedPeers()
            appendLog("INFO", TAG, "Connecting additional peer [$resolvedTargetId] at $cleanHost:$port in parallel...")
            return
        }

        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        prefs.edit().putString("last_connected_host", cleanHost).putInt("last_connected_port", port).apply()

        // Reset retry counter and manual-disconnect lock on explicit manual connection attempt
        SnowForegroundService.setDisconnectedByUser(appContext, false)
        serviceRef?.client?.autoReconnectEnabled = prefs.getBoolean(PREF_KEY_AUTO_CONNECT_ENABLED, true)
        connectionAttemptCount = 0
        connectedHost = cleanHost
        Triple(cleanHost, port, resolvedTargetId).also {
            lastConnectRequestForTest = it
            connectRequestsForTest.add(it)
        }
        _connectedEndpoint.value = null
        _connectionState.value = ConnectionState.CONNECTING
        _uiConnectionState.value = ConnectionState.CONNECTING
        appendLog("INFO", TAG, "Connecting to $cleanHost:$port...")

        val testLauncher = connectLauncherForTest
        if (testLauncher != null) {
            testLauncher.invoke(cleanHost, port, resolvedTargetId, handshakeMode)
            return
        }

        val intent = Intent(appContext, SnowForegroundService::class.java).apply {
            action = SnowForegroundService.ACTION_CONNECT
            putExtra(SnowForegroundService.EXTRA_HOST, cleanHost)
            putExtra(SnowForegroundService.EXTRA_PORT, port)
            if (!resolvedTargetId.isNullOrBlank()) {
                putExtra(SnowForegroundService.EXTRA_DEVICE_ID, resolvedTargetId)
            }
            putExtra(SnowForegroundService.EXTRA_HANDSHAKE_MODE, handshakeMode.name)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            appContext.startForegroundService(intent)
        } else {
            appContext.startService(intent)
        }
    }

    fun confirmAndPinCertificate(fingerprint: String) {
        connectionAttemptCount = 0
        serviceRef?.client?.confirmAndPinCertificate(fingerprint)
        appendLog("INFO", TAG, "Certificate confirmed and pinned by user: $fingerprint")
    }

    fun cancelConnection() {
        appendLog("INFO", TAG, "User cancelled connection attempt.")
        connectionAttemptCount = 0
        val intent = Intent(appContext, SnowForegroundService::class.java).apply {
            action = SnowForegroundService.ACTION_DISCONNECT
        }
        appContext.startService(intent)
        serviceRef?.client?.disconnect()
        _connectedEndpoint.value = null
        connectedHost = ""
        invalidateWallpaperCache()
        _connectionState.value = ConnectionState.DISCONNECTED
        _authState.value = AuthState.Disconnected
    }

    fun disconnect() {
        appendLog("INFO", TAG, "Disconnecting from desktop.")
        cancelActiveTransfer()
        SnowForegroundService.setDisconnectedByUser(appContext, true)
        serviceRef?.cancelAutoConnect()
        serviceRef?.client?.disconnect()
        val intent = Intent(appContext, SnowForegroundService::class.java).apply {
            action = SnowForegroundService.ACTION_DISCONNECT
        }
        try {
            appContext.startService(intent)
        } catch (_: Exception) {}
        approvalsEpoch.incrementAndGet()
        approvalsPendingQueued.set(false)
        _pendingApprovals.value = emptyList()
        _pendingApprovalsCount.value = 0
        _connectedEndpoint.value = null
        connectedHost = ""
        _pcTelemetry.value = PcTelemetry.UNAVAILABLE
        invalidateWallpaperCache()
        _authState.value = AuthState.Disconnected
        _connectionState.value = ConnectionState.DISCONNECTED
        _uiConnectionState.value = ConnectionState.DISCONNECTED
    }

    fun disconnectAll() {
        appendLog("INFO", TAG, "Disconnect All requested by user.")
        cancelActiveTransfer()
        SnowForegroundService.setDisconnectedByUser(appContext, true)
        serviceRef?.cancelAutoConnect()
        serviceRef?.stopRelay()
        stopPeerHost()
        serviceRef?.client?.disconnect()
        val intent = Intent(appContext, SnowForegroundService::class.java).apply {
            action = SnowForegroundService.ACTION_DISCONNECT
        }
        try {
            appContext.startService(intent)
        } catch (_: Exception) {}
        approvalsEpoch.incrementAndGet()
        approvalsPendingQueued.set(false)
        _pendingApprovals.value = emptyList()
        _pendingApprovalsCount.value = 0
        _connectedEndpoint.value = null
        connectedHost = ""
        _pcTelemetry.value = PcTelemetry.UNAVAILABLE
        invalidateWallpaperCache()
        _authState.value = AuthState.Disconnected
        _connectionState.value = ConnectionState.DISCONNECTED
        _uiConnectionState.value = ConnectionState.DISCONNECTED
    }

    fun setAutoReconnectEnabled(enabled: Boolean) {
        appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_KEY_AUTO_CONNECT_ENABLED, enabled)
            .apply()
        serviceRef?.client?.autoReconnectEnabled = enabled
        if (enabled) {
            SnowForegroundService.setDisconnectedByUser(appContext, false)
        } else {
            serviceRef?.cancelAutoConnect()
        }
    }

    fun onDeviceRevokedReceived(reason: String? = null) {
        appendLog("WARN", TAG, "Remote device revocation processed: ${reason ?: "revoked by host"}")
        tokenStorage.clearToken()
        SnowForegroundService.setDisconnectedByUser(appContext, true)
        serviceRef?.cancelAutoConnect()
        cancelActiveTransfer()
        val auth = _authState.value as? AuthState.Authenticated
        val currentHostSnapshot = connectedHost.ifBlank { _connectedEndpoint.value?.substringBeforeLast(":") ?: "" }
        val updated = _savedDevices.value.filterNot { dev ->
            (auth?.peerSnowId != null && dev.snowId == auth.peerSnowId) ||
                (auth?.peerDeviceId != null && dev.deviceId == auth.peerDeviceId) ||
                (currentHostSnapshot.isNotBlank() && dev.host == currentHostSnapshot)
        }
        _savedDevices.value = updated
        val prefsV2 = appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
        prefsV2.edit().putString("devices_json", serializeSavedDevices(updated)).apply()

        _connectedEndpoint.value = null
        connectedHost = ""
        _pcTelemetry.value = PcTelemetry.UNAVAILABLE
        invalidateWallpaperCache()
        _authState.value = AuthState.Disconnected
        _connectionState.value = ConnectionState.DISCONNECTED
        _uiConnectionState.value = ConnectionState.DISCONNECTED
        _revocationNotice.value = reason?.takeIf { it.isNotBlank() } ?: "Device access revoked by PC host."
    }

    @JvmOverloads
    fun pairDeviceWithHandshakeToken(
        handshakeToken: String,
        networkId: String? = null,
        targetDeviceId: String? = null,
        pairingMode: String = _selectedPairingMode.value,
        onStateChanged: ((PairingState) -> Unit)? = null
    ) {
        val client = activeClient()
        if (client == null) {
            appendLog("WARN", TAG, "Cannot complete QR handshake pairing: WebSocket client not connected.")
            onStateChanged?.invoke(PairingState.Error("WebSocket client not connected."))
            return
        }
        val activeTarget = targetDeviceId?.trim()?.takeIf { it.isNotBlank() } ?: client.activeTargetDeviceId()
        appendLog("INFO", TAG, "Submitting single-use QR handshake token...")
        pairingFlow.submitHandshakeToken(handshakeToken, networkId, client, activeTarget, pairingMode) { state ->
            appendLog("INFO", TAG, "QR handshake pairing state changed: $state")
            if (state is PairingState.Paired) {
                persistPairedPeerSymmetricCredentials(state.desktopId, state.authToken)
                applyNegotiatedNetworkOutcome(state, networkId)
                val effectiveNet = if (state.relationship == "direct_peer" || state.relationship == "external_network" || state.networkConflict) {
                    if (state.relationship == "direct_peer") null else getEffectiveNetworkId()
                } else {
                    state.peerNetworkId ?: networkId
                }
                client.setAuthenticated(
                    sessionId = state.sessionId,
                    trustTier = state.trustTier,
                    peerDeviceName = state.desktopName,
                    peerDeviceType = state.deviceType,
                    peerDeviceId = state.desktopId,
                    peerSnowId = state.peerSnowId,
                    permissionProfile = state.permissionProfile,
                    peerNetworkId = effectiveNet
                )
                _authState.value = AuthState.Authenticated(
                    sessionId = state.sessionId,
                    trustTier = state.trustTier,
                    peerDeviceName = state.desktopName,
                    peerDeviceType = state.deviceType,
                    peerDeviceId = state.desktopId,
                    peerSnowId = state.peerSnowId,
                    permissionProfile = state.permissionProfile,
                    peerNetworkId = effectiveNet
                )
            }
            onStateChanged?.invoke(state)
        }
    }

    @JvmOverloads
    fun pairDevice(
        pin: String,
        pairingMode: String = _selectedPairingMode.value,
        onStateChanged: ((PairingState) -> Unit)? = null
    ) {
        val client = activeClient()
        if (client == null) {
            appendLog("WARN", TAG, "Cannot pair: WebSocket client not connected.")
            onStateChanged?.invoke(PairingState.ConnectionLost("Cannot pair: WebSocket client not connected."))
            return
        }
        val cleanPin = pin.trim()
        if (!pairingFlow.validatePin(cleanPin)) {
            appendLog("WARN", TAG, "PIN must be exactly 6 numeric digits.")
            onStateChanged?.invoke(PairingState.Error("PIN must be exactly 6 numeric digits."))
            return
        }
        val activeTarget = client.activeTargetDeviceId()
        appendLog("INFO", TAG, "Submitting pairing request...")
        pairingFlow.submitPin(cleanPin, client, activeTarget, pairingMode) { state ->
            appendLog("INFO", TAG, "Pairing state changed: $state")
            if (state is PairingState.Paired) {
                persistPairedPeerSymmetricCredentials(state.desktopId, state.authToken)
                applyNegotiatedNetworkOutcome(state)
                val effectiveNet = if (state.relationship == "direct_peer" || state.relationship == "external_network" || state.networkConflict) {
                    if (state.relationship == "direct_peer") null else getEffectiveNetworkId()
                } else {
                    state.peerNetworkId
                }
                val pairHost = client.currentTargetHost.takeIf { it.isNotBlank() } ?: connectedHost
                if (pairHost.isNotBlank()) {
                    recordSuccessfulConnection(
                        host = pairHost,
                        port = client.currentTargetPort,
                        sessionId = state.sessionId,
                        tier = state.trustTier,
                        peerDeviceName = state.desktopName,
                        peerDeviceType = state.deviceType,
                        peerDeviceId = state.desktopId,
                        peerSnowId = state.peerSnowId,
                        peerPermissionProfile = state.permissionProfile,
                        peerNetworkId = effectiveNet,
                        peerRelationship = state.relationship,
                        networkConflict = state.networkConflict
                    )
                }
                client.setAuthenticated(
                    sessionId = state.sessionId,
                    trustTier = state.trustTier,
                    peerDeviceName = state.desktopName,
                    peerDeviceType = state.deviceType,
                    peerDeviceId = state.desktopId,
                    peerSnowId = state.peerSnowId,
                    permissionProfile = state.permissionProfile,
                    peerNetworkId = effectiveNet
                )
                _authState.value = AuthState.Authenticated(
                    sessionId = state.sessionId,
                    trustTier = state.trustTier,
                    peerDeviceName = state.desktopName,
                    peerDeviceType = state.deviceType,
                    peerDeviceId = state.desktopId,
                    peerSnowId = state.peerSnowId,
                    permissionProfile = state.permissionProfile,
                    peerNetworkId = effectiveNet
                )
            }
            onStateChanged?.invoke(state)
        }
    }

    fun unpairDevice(targetDevice: SavedDevice? = null) {
        appendLog("INFO", TAG, "Unpairing device${targetDevice?.let { " [${it.deviceId}]" } ?: ""} and clearing auth token.")
        val client = serviceRef?.client
        val devId = identity.deviceId
        val activeAuth = _authState.value as? AuthState.Authenticated
        val currentToken = targetDevice?.let {
            tokenStorage.getTokenForDevice(it.deviceId)
                ?: it.snowId?.let { sid -> tokenStorage.getTokenForDevice(sid) }
                ?: if (tokenStorage.listStoredDeviceIds().isEmpty()) tokenStorage.getToken() else null
        } ?: tokenStorage.getToken()
        val shouldDisconnectCurrent = targetDevice == null ||
            (activeAuth?.peerSnowId != null && targetDevice.snowId == activeAuth.peerSnowId) ||
            (activeAuth?.peerDeviceId != null && targetDevice.deviceId == activeAuth.peerDeviceId) ||
            (connectedHost.isNotBlank() && targetDevice.host == connectedHost)

        if (client != null && client.connectionState.value == ConnectionState.CONNECTED && !currentToken.isNullOrBlank() && shouldDisconnectCurrent) {
            client.sendRequest(
                action = "unpair_request",
                data = mapOf(
                    "device_id" to devId,
                    "auth_token" to currentToken
                )
            ) { _ -> }
        }

        if (targetDevice != null) {
            synchronized(savedDevicesLock) {
                removeSavedDevice(targetDevice.deviceId)
                tokenStorage.clearTokenForDevice(targetDevice.deviceId)
                certPinStorage.clearPinnedFingerprintForDevice(targetDevice.deviceId)
                targetDevice.snowId?.let {
                    tokenStorage.clearTokenForDevice(it)
                    certPinStorage.clearPinnedFingerprintForDevice(it)
                }
                if (_pendingNetworkDecision.value?.peerDeviceId.equals(targetDevice.deviceId, ignoreCase = true)) {
                    _pendingNetworkDecision.value = null
                }
                if (targetDevice.relationship.equals("member", ignoreCase = true)) {
                    clearNetworkMembershipIfEmpty()
                }
            }
        } else {
            clearSavedDevices()
            tokenStorage.clearAllTokens()
            certPinStorage.clearAllPinnedFingerprints()
            appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
                .edit().remove(PREF_KEY_ADOPTED_NETWORK_ID).apply()
            _adoptedNetworkId.value = null
            _pendingNetworkDecision.value = null
            serviceRef?.peerHostManager?.setConfiguredNetworkId(null)
        }

        if (shouldDisconnectCurrent) {
            SnowForegroundService.setDisconnectedByUser(appContext, true)
            serviceRef?.cancelAutoConnect()
            if (targetDevice == null) {
                tokenStorage.clearAllTokens()
            }
            _connectedEndpoint.value = null
            connectedHost = ""
            _pcTelemetry.value = PcTelemetry.UNAVAILABLE
            _authState.value = AuthState.Disconnected
            client?.disconnect()
            _connectionState.value = ConnectionState.DISCONNECTED
            _uiConnectionState.value = ConnectionState.DISCONNECTED
        }
    }

    fun resetTrust() {
        appendLog("INFO", TAG, "Resetting all cryptographic trust (clearing certificates, keys, and auth tokens).")
        SnowForegroundService.setDisconnectedByUser(appContext, true)
        serviceRef?.cancelAutoConnect()
        certPinStorage.clearAllPinnedFingerprints()
        tokenStorage.clearAllTokens()
        serviceRef?.peerHostManager?.resetPersistedIdentity()
        appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
            .edit().remove(PREF_KEY_ADOPTED_NETWORK_ID).apply()
        _adoptedNetworkId.value = null
        _pendingNetworkDecision.value = null
        _connectedEndpoint.value = null
        connectedHost = ""
        _authState.value = AuthState.Disconnected
        serviceRef?.client?.disconnect()
        _connectionState.value = ConnectionState.DISCONNECTED
        _uiConnectionState.value = ConnectionState.DISCONNECTED
        activeConsentEngine().replaceAllNetworks(emptyList())
        activeFederationManager().clearAll()
        _networksState.value = emptyList()
        _federationGrants.value = emptyList()
        _activeBridgeInvite.value = null
        _activeJoinInvite.value = null
        _pendingJoinRequests.value = emptyList()
        appContext.getSharedPreferences("snow_network_memberships", Context.MODE_PRIVATE).edit().clear().apply()
        appContext.getSharedPreferences("snow_federation_state", Context.MODE_PRIVATE).edit().clear().apply()
        clearSavedDevices()
    }

    // --- Saved Devices (Phase 20 Identity-First Mesh & Endpoint History) ---

    fun loadSavedDevices() {
        val prefsV2 = appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
        val rawJson = prefsV2.getString("devices_json", null)
        if (!rawJson.isNullOrBlank()) {
            val loaded = deserializeSavedDevices(rawJson)
            _savedDevices.value = loaded
            val normalizedJson = serializeSavedDevices(loaded)
            if (normalizedJson != rawJson) {
                prefsV2.edit().putString("devices_json", normalizedJson).apply()
            }
        } else {
            // Safe migration from legacy snow_settings: discard placeholder 127.0.0.1 and never key by token prefix
            val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
            val savedHost = (prefs.getString("last_connected_host", "") ?: "").trim()
            val savedPort = prefs.getInt("last_connected_port", 8765)
            val token = tokenStorage.getToken()
            val pinnedFp = certPinStorage.getPinnedFingerprint()
            if (token != null) {
                val validHost = if (savedHost.isNotBlank() && savedHost != "127.0.0.1") savedHost else ""
                val endpoints = if (validHost.isNotBlank()) listOf(DeviceEndpoint(validHost, savedPort)) else emptyList()
                val canonicalId = when {
                    validHost.isNotBlank() -> "peer-$validHost:$savedPort"
                    else -> "paired-desktop-legacy"
                }
                val migrated = SavedDevice(
                    deviceId = canonicalId,
                    deviceName = if (validHost.isNotBlank()) "Paired Desktop ($validHost)" else "Paired Desktop Core",
                    host = validHost,
                    port = savedPort,
                    lastSeen = "Active",
                    trustTier = "owner",
                    certFingerprint = pinnedFp,
                    recentEndpoints = endpoints,
                    snowId = null,
                    permissionProfile = "not_allowed"
                )
                val list = listOf(migrated)
                _savedDevices.value = list
                prefsV2.edit().putString("devices_json", serializeSavedDevices(list)).apply()
            } else {
                _savedDevices.value = emptyList()
            }
        }
    }

    @JvmOverloads
    fun recordSuccessfulConnection(
        host: String,
        port: Int,
        sessionId: String,
        tier: String = "PEER",
        peerDeviceName: String? = null,
        peerDeviceType: String? = null,
        peerDeviceId: String? = null,
        peerSnowId: String? = null,
        peerPermissionProfile: String? = null,
        peerNetworkId: String? = null,
        peerTransferPort: Int? = null,
        peerRelationship: String? = null,
        networkConflict: Boolean = false
    ) {
        val cleanHost = host.trim()
        val cleanSnowId = peerSnowId?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        val cleanPeerId = peerDeviceId?.trim()?.takeIf { it.isNotBlank() }
        val cleanPeerNet = peerNetworkId?.trim()?.uppercase()?.takeIf {
            it.matches(Regex("^SNW-NET-[A-Z0-9]{8}$"))
        }
        val explicitRel = peerRelationship?.trim()?.lowercase()?.takeIf {
            it == "member" || it == "external_network" || it == "direct_peer"
        }
        if ((explicitRel == null || explicitRel == "member") && !networkConflict) {
            applyNonConflictingNetworkAdoption(cleanPeerNet)
        }

        val matchedDiscovered = _discoveredPeers.value.find {
            (!cleanPeerId.isNullOrBlank() && it.deviceId.equals(cleanPeerId, ignoreCase = true)) ||
                (!cleanSnowId.isNullOrBlank() && it.snowId.equals(cleanSnowId, ignoreCase = true)) ||
                (cleanHost.isNotBlank() && cleanHost != "127.0.0.1" && it.ipAddress == cleanHost)
        }
        val canonicalKey = cleanPeerId
            ?: cleanSnowId
            ?: matchedDiscovered?.deviceId?.takeIf { it.isNotBlank() }
            ?: run {
                val fallbackFp = if (certPinStorage.listPinnedDeviceIds().isEmpty()) {
                    certPinStorage.getPinnedFingerprint()
                } else null
                fallbackFp?.takeIf { it.isNotBlank() }?.let { "peer-fp-${it.replace(":", "").lowercase().take(16)}" }
            }
            ?: if (cleanHost.isNotBlank()) "peer-$cleanHost:$port" else "peer-$sessionId"

        val pinnedFp = (cleanPeerId?.let { activeCertPinStorage.getPinnedFingerprintForDevice(it) })
            ?: (cleanSnowId?.let { activeCertPinStorage.getPinnedFingerprintForDevice(it) })
            ?: matchedDiscovered?.certFingerprint?.takeIf { it.isNotBlank() }
            ?: activeCertPinStorage.getPinnedFingerprintForDevice(canonicalKey)
            ?: if (activeCertPinStorage.listPinnedDeviceIds().isEmpty()) activeCertPinStorage.getPinnedFingerprint() else null

        val nowStr = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()).format(Date())

        val resolvedSnowId = cleanSnowId
            ?: matchedDiscovered?.snowId?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
            ?: cleanPeerId?.takeIf { it.startsWith("SNW-", ignoreCase = true) }?.uppercase()
        val rawType = peerDeviceType?.takeIf { it.isNotBlank() }
            ?: matchedDiscovered?.deviceType?.takeIf { it.isNotBlank() }
        val resolvedType = normalizeSavedDeviceType(
            rawType = rawType,
            port = port,
            transferPort = peerTransferPort ?: matchedDiscovered?.transferPort ?: 0
        )
        val resolvedName = peerDeviceName?.takeIf { it.isNotBlank() }
            ?: matchedDiscovered?.deviceName?.takeIf { it.isNotBlank() }
        val normalizedIncomingTier = normalizeTrustTier(tier)
        val hasExplicitRemoteProfile = isExplicitPermissionProfileToken(peerPermissionProfile)
        val normalizedRemoteProfile = if (peerPermissionProfile != null) {
            normalizeAccessProfile(peerPermissionProfile)
        } else {
            null
        }

        synchronized(savedDevicesLock) {
            val current = _savedDevices.value.toMutableList()
            val probe = SavedDevice(
                deviceId = canonicalKey,
                deviceName = resolvedName ?: "Desktop Core",
                host = cleanHost,
                port = port,
                lastSeen = nowStr,
                trustTier = normalizedIncomingTier,
                certFingerprint = pinnedFp,
                snowId = resolvedSnowId,
                deviceType = resolvedType ?: "pc",
                permissionProfile = normalizedRemoteProfile ?: "not_allowed"
            )
            val existingIdx = current.indexOfFirst { canMergeSavedDevices(it, probe) }

            val updatedEndpoints = mutableListOf<DeviceEndpoint>()
            if (cleanHost.isNotBlank() && cleanHost != "127.0.0.1") {
                updatedEndpoints.add(DeviceEndpoint(cleanHost, port, System.currentTimeMillis()))
            }
            if (existingIdx >= 0) {
                val existing = current[existingIdx]
                for (ep in existing.recentEndpoints) {
                    if (ep.host != cleanHost && updatedEndpoints.size < 5) {
                        updatedEndpoints.add(ep)
                    }
                }
                val effectiveTier = if (normalizedIncomingTier == "peer" && existing.trustTier.trim().isNotEmpty()) {
                    normalizeTrustTier(existing.trustTier)
                } else {
                    normalizedIncomingTier
                }
                val effectiveType = resolvedType ?: normalizeSavedDeviceType(
                    rawType = existing.deviceType,
                    port = port,
                    transferPort = peerTransferPort ?: existing.transferPort
                ) ?: existing.deviceType
                val isIncomingGenericName = resolvedName == null ||
                    resolvedName.equals("Desktop Core", ignoreCase = true) ||
                    resolvedName.equals("SNOW Desktop", ignoreCase = true) ||
                    resolvedName.equals("Android Peer", ignoreCase = true)
                val existingCustom = existing.deviceName.trim().takeIf {
                    it.isNotEmpty() && !it.equals("Desktop Core", ignoreCase = true) && !it.equals("Paired Desktop Core", ignoreCase = true)
                }
                val effectiveName = if (isIncomingGenericName && existingCustom != null) {
                    existingCustom
                } else {
                    resolvedName ?: existing.deviceName
                }
                val (_, preservedProfile) = resolveSeparatedTrustAndProfile(
                    existing.trustTier,
                    existing.permissionProfile
                )
                val effectiveProfile = if (hasExplicitRemoteProfile && normalizedRemoteProfile != null) {
                    normalizedRemoteProfile
                } else {
                    preservedProfile
                }
                val nextCanonicalId = if (!isWeakSyntheticDeviceId(canonicalKey)) canonicalKey else existing.deviceId
                val isEffectivePhone = effectiveType == "android" || effectiveType == "phone"
                val resolvedPort = peerTransferPort?.takeIf { it > 0 }
                    ?: existing.transferPort.takeIf { it > 0 }
                    ?: if (isEffectivePhone) org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT else 8766
                val effectiveRel = explicitRel ?: existing.relationship
                current[existingIdx] = existing.copy(
                    deviceId = nextCanonicalId,
                    deviceName = effectiveName,
                    deviceType = effectiveType,
                    host = if (cleanHost.isNotBlank() && (cleanHost != "127.0.0.1" || existing.host.isBlank())) cleanHost else existing.host,
                    port = if (port > 0 && (cleanHost != "127.0.0.1" || existing.host.isBlank())) port else existing.port,
                    transferPort = resolvedPort,
                    lastSeen = nowStr,
                    trustTier = effectiveTier,
                    certFingerprint = pinnedFp ?: existing.certFingerprint,
                    recentEndpoints = updatedEndpoints.take(5),
                    snowId = resolvedSnowId ?: existing.snowId,
                    permissionProfile = effectiveProfile,
                    relationship = effectiveRel,
                    networkId = cleanPeerNet ?: existing.networkId
                )
            } else {
                val finalType = resolvedType ?: "pc"
                val isFinalPhone = finalType == "android" || finalType == "phone"
                val finalName = resolvedName
                    ?: if (isFinalPhone) "Android Peer ($cleanHost)" else "Desktop Core ($cleanHost)"
                val resolvedPort = peerTransferPort?.takeIf { it > 0 }
                    ?: if (isFinalPhone) org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT else 8766
                current.add(
                    0,
                    SavedDevice(
                        deviceId = canonicalKey,
                        deviceName = finalName,
                        host = cleanHost,
                        port = port,
                        transferPort = resolvedPort,
                        lastSeen = nowStr,
                        trustTier = normalizedIncomingTier,
                        certFingerprint = pinnedFp,
                        recentEndpoints = updatedEndpoints.take(5),
                        snowId = resolvedSnowId,
                        deviceType = finalType,
                        permissionProfile = normalizedRemoteProfile ?: "not_allowed",
                        relationship = explicitRel ?: "member",
                        networkId = cleanPeerNet
                    )
                )
            }

            val deduped = deduplicateSavedDevices(current)
            _savedDevices.value = deduped
            val prefsV2 = appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
            prefsV2.edit().putString("devices_json", serializeSavedDevices(deduped)).apply()
        }
    }

    private fun saveDevice(device: SavedDevice) {
        synchronized(savedDevicesLock) {
            val current = _savedDevices.value.filter { it.deviceId != device.deviceId }
            val updated = listOf(device) + current
            _savedDevices.value = updated
            val prefsV2 = appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
            prefsV2.edit().putString("devices_json", serializeSavedDevices(updated)).apply()
        }
    }

    fun removeSavedDevice(deviceId: String) {
        synchronized(savedDevicesLock) {
            val updated = _savedDevices.value.filter { it.deviceId != deviceId }
            _savedDevices.value = updated
            val prefsV2 = appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
            prefsV2.edit().putString("devices_json", serializeSavedDevices(updated)).apply()
        }
    }

    fun clearTerminalOutput() {
        _terminalState.value = TerminalExecutionState()
    }

    private fun clearSavedDevices() {
        _savedDevices.value = emptyList()
        val prefsV2 = appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
        prefsV2.edit().remove("devices_json").apply()
    }

    // --- Phase 20 Zero-IP-Friction Onboarding & USB Actions ---

    fun connectUsbLocalhost() {
        appendLog("INFO", TAG, "Connecting to desktop core over USB reverse mapping (127.0.0.1:8765)...")
        connect("127.0.0.1", 8765)
    }

    fun handleQrScanPayload(qrJson: String, onComplete: (Boolean, String?) -> Unit) {
        appendLog("INFO", TAG, "Processing QR onboarding payload...")
        val payload = try {
            org.json.JSONObject(qrJson)
        } catch (e: Exception) {
            val err = "Malformed QR payload: not valid JSON."
            appendLog("ERROR", TAG, err)
            onComplete(false, err)
            return
        }

        val v = payload.optInt("v", -1)
        if (v != 1 && v != 2) {
            val err = "Unsupported QR version: $v. Expected 1 or 2."
            appendLog("ERROR", TAG, err)
            onComplete(false, err)
            return
        }

        val kind = payload.optString("kind", "").trim().lowercase()
        if (kind == "network_join") {
            val jNetId = payload.optString("network_id", "").trim()
            val jPin = payload.optString("pin", "").trim().takeIf { it.isNotBlank() }
            joinNetwork(networkId = jNetId, pin = jPin, qrJson = qrJson) { ok, _, msg ->
                onComplete(ok, msg)
            }
            return
        }

        val expSec = payload.optLong("exp", 0L)
        if (expSec > 0L && (System.currentTimeMillis() / 1000L) > expSec) {
            val err = "QR code has expired. Generate a fresh QR code on host."
            appendLog("ERROR", TAG, err)
            onComplete(false, err)
            return
        }

        val nodeId = payload.optString("device_id", "").trim()
            .ifEmpty { payload.optString("id", "").trim() }
        val qrSnowId = payload.optString("snow_id", "").trim().uppercase().takeIf { it.isNotBlank() }
        val qrDeviceType = payload.optString("device_type", "").trim().lowercase().takeIf { it.isNotBlank() }
        val port = payload.optInt("port", 8765)
        val qrTransferPort = payload.optInt("transfer_port", 0).takeIf { it in 1..65535 }
            ?: if (qrDeviceType == "android" || qrDeviceType == "phone" || port == 8767) {
                org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
            } else {
                8766
            }
        val pin = payload.optString("pin", "").trim()
        val hasHandshakeField = payload.has("handshake_token") && !payload.isNull("handshake_token")
        val handshakeToken = payload.optString("handshake_token", "").trim()
        val networkId = if (payload.isNull("network_id")) "" else payload.optString("network_id", "").trim()
        val hubUrl = payload.optString("hub_url", "").trim()
        val rdvId = payload.optString("rdv_id", "").trim()
        val fp = payload.optString("fp", "").replace(":", "").replace(" ", "").trim()

        val hasValidPin = pin.length == 6 && pin.all { it.isDigit() }
        val hasValidHandshake = handshakeToken.length >= 16
        if (hasHandshakeField && handshakeToken.isNotEmpty() && !hasValidHandshake) {
            val err = "Invalid QR handshake token in payload."
            appendLog("ERROR", TAG, err)
            onComplete(false, err)
            return
        }
        if (nodeId.isEmpty() || (!hasValidPin && !hasValidHandshake) || fp.length != 64) {
            val err = "Invalid QR payload schema (missing id, handshake token/pin, or invalid fingerprint)."
            appendLog("ERROR", TAG, err)
            onComplete(false, err)
            return
        }

        if (hubUrl.startsWith("https://") || hubUrl.startsWith("http://")) {
            val normHub = normalizeRelayUrl(hubUrl)
            if (normHub.isNotBlank()) {
                updateRemoteRelayConfig(true, normHub)
                appendLog("INFO", TAG, "QR onboarding configured Default Hub endpoint: $normHub")
            }
        }

        val rawIps = payload.optJSONArray("ips")
        val candidateIpsSet = LinkedHashSet<String>()
        if (rawIps != null) {
            for (i in 0 until rawIps.length()) {
                val ipStr = rawIps.getString(i).trim()
                val isLoopback = ipStr == "127.0.0.1" || ipStr.startsWith("127.") || ipStr == "::1"
                if (ipStr.isNotBlank() && (!isLoopback || allowLoopbackCandidateIpsForTest) && !ipStr.startsWith("169.254.")) {
                    candidateIpsSet.add(ipStr)
                }
            }
        }
        val candidateIps = candidateIpsSet.toList()

        if (candidateIps.isEmpty() && rdvId.isBlank()) {
            val err = "No reachable candidate LAN IPs found in QR payload."
            appendLog("ERROR", TAG, err)
            onComplete(false, err)
            return
        }

        // Per-device pinned certificate verification (multi-device safe: different nodeIds never collide)
        val existingPinForNode = activeCertPinStorage.getPinnedFingerprintForDevice(nodeId)
        val savedMatchForNode = _savedDevices.value.find { it.deviceId.equals(nodeId, ignoreCase = true) }
        val pinnedFp = existingPinForNode ?: savedMatchForNode?.certFingerprint?.takeIf { it.isNotBlank() }
        if (pinnedFp != null) {
            val cleanPinned = pinnedFp.replace(":", "").replace(" ", "").trim()
            if (!cleanPinned.equals(fp, ignoreCase = true)) {
                val err = "CRITICAL: Certificate fingerprint in QR does not match existing pinned certificate for device '$nodeId'! Mismatch blocked."
                appendLog("ERROR", TAG, err)
                _authState.value = AuthState.FingerprintMismatch(pinnedFp, fp)
                onComplete(false, err)
                return
            }
            if (existingPinForNode == null) {
                activeCertPinStorage.pinFingerprintForDevice(nodeId, fp)
            }
        } else {
            // TOFU initial trust scoped strictly to this QR host nodeId
            activeCertPinStorage.pinFingerprintForDevice(nodeId, fp)
            appendLog("INFO", TAG, "Pinned TLS certificate fingerprint for device '$nodeId' from scanned QR code.")
        }

        // Master QR: provision remote relay credentials if included
        val relayUrl = payload.optString("relay_url", "").trim()
        val relayTicket = payload.optString("relay_ticket", "").trim()
        val groupId = payload.optString("group_id", "").trim()
        if (relayUrl.isNotEmpty() && relayTicket.isNotEmpty()) {
            if (relayUrl.startsWith("wss://") || relayUrl.startsWith("ws://")) {
                try {
                    getRelayTokenStorage().saveToken(relayTicket)
                    setRemoteRelayEndpoint(relayUrl)
                    if (groupId.isNotEmpty()) {
                        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
                        prefs.edit().putString("remote_relay_group_id", groupId).apply()
                    }
                    setRemoteRelayEnabled(true)
                    appendLog("INFO", TAG, "Master QR: Securely provisioned remote relay credentials and endpoint.")
                } catch (e: Exception) {
                    appendLog("WARN", TAG, "Could not persist remote relay credentials from QR: ${e.message}")
                }
            } else {
                appendLog("WARN", TAG, "Ignoring invalid relay_url scheme from QR: $relayUrl")
            }
        }

        // Fast 1.2s concurrent LAN reachability probe before falling back immediately to Render Hub rendezvous
        repoScope.launch {
            var callbackInvoked = false
            fun finishQr(ok: Boolean, errMsg: String?) {
                if (!callbackInvoked) {
                    callbackInvoked = true
                    onComplete(ok, errMsg)
                }
            }

            val probedCandidateIps: List<String> = if (candidateIps.isNotEmpty() && connectLauncherForTest == null && tcpReachableProberForTest == null && rdvId.isNotBlank()) {
                val probeMs = qrLanProbeTimeoutMs.coerceIn(200L, 3000L)
                kotlinx.coroutines.withContext(Dispatchers.IO) {
                    candidateIps.map { ip ->
                        async {
                            if (probeTcpReachable(ip, port, probeMs)) ip else null
                        }
                    }.awaitAll().filterNotNull()
                }
            } else if (candidateIps.isNotEmpty() && tcpReachableProberForTest != null && rdvId.isNotBlank()) {
                val probeMs = qrLanProbeTimeoutMs.coerceIn(200L, 3000L)
                kotlinx.coroutines.withContext(Dispatchers.IO) {
                    candidateIps.filter { ip -> probeTcpReachable(ip, port, probeMs) }
                }
            } else {
                candidateIps
            }

            if (probedCandidateIps.isEmpty() && rdvId.isNotBlank()) {
                appendLog("INFO", TAG, "LAN IPs unreachable within ${qrLanProbeTimeoutMs}ms; pivoting immediately to Render Hub rendezvous ($rdvId)...")
                completeRendezvousOnboardingFromQr(
                    rdvId = rdvId,
                    hostNodeId = nodeId,
                    hostSnowId = qrSnowId,
                    hostFp = fp,
                    hostDeviceType = qrDeviceType,
                    hostTransferPort = qrTransferPort,
                    handshakeToken = handshakeToken.takeIf { hasValidHandshake },
                    pin = pin.takeIf { !hasValidHandshake && hasValidPin },
                    hubUrlOverride = hubUrl.takeIf { it.isNotBlank() },
                    onResult = { ok, errMsg ->
                        finishQr(ok, errMsg)
                    }
                )
                return@launch
            }

            val ipsToTry = if (probedCandidateIps.isNotEmpty()) probedCandidateIps else candidateIps
            val perCandidateMs = qrCandidateTimeoutMs.coerceIn(250L, 10_000L)
            for ((idx, targetIp) in ipsToTry.withIndex()) {
                appendLog(
                    "INFO",
                    TAG,
                    "Initiating QR onboarding connection ${idx + 1}/${ipsToTry.size} to $targetIp:$port (device=$nodeId)..."
                )
                connect(
                    host = targetIp,
                    port = port,
                    targetDeviceId = nodeId,
                    handshakeMode = org.snow.network.ConnectionHandshakeMode.EXPLICIT_PAIRING_INITIATOR
                )

                val deadlineMs = System.currentTimeMillis() + perCandidateMs
                var steps = 0
                var terminalDecisionMade = false

                while (System.currentTimeMillis() < deadlineMs) {
                    kotlinx.coroutines.delay(50)
                    steps++
                    val state = _connectionState.value
                    val auth = _authState.value
                    if (state == ConnectionState.CONNECTED && auth is AuthState.Authenticated) {
                        appendLog("INFO", TAG, "Device already authenticated with host. Onboarding complete.")
                        val existingRel = _savedDevices.value.firstOrNull {
                            it.deviceId.equals(auth.peerDeviceId ?: nodeId, true)
                        }?.relationship
                        val effPeerNet = if (existingRel.equals("direct_peer", true) || _selectedPairingMode.value == "pair_only") {
                            null
                        } else {
                            auth.peerNetworkId ?: networkId.takeIf { it.isNotBlank() }
                        }
                        recordSuccessfulConnection(
                            host = targetIp,
                            port = port,
                            sessionId = auth.sessionId,
                            tier = auth.trustTier,
                            peerDeviceName = auth.peerDeviceName,
                            peerDeviceType = auth.peerDeviceType ?: qrDeviceType,
                            peerDeviceId = auth.peerDeviceId?.takeIf { it.isNotBlank() } ?: nodeId,
                            peerSnowId = auth.peerSnowId ?: qrSnowId,
                            peerPermissionProfile = auth.permissionProfile,
                            peerNetworkId = effPeerNet,
                            peerTransferPort = qrTransferPort,
                            peerRelationship = existingRel ?: if (_selectedPairingMode.value == "pair_only") "direct_peer" else "member"
                        )
                        finishQr(true, null)
                        return@launch
                    } else if (state == ConnectionState.CONNECTED && auth is AuthState.ConnectedUnauthenticated) {
                        val pairingOutcome = kotlinx.coroutines.CompletableDeferred<Pair<Boolean, String?>>()
                        val onQrPairingResult: (PairingState) -> Unit = { pState ->
                            when (pState) {
                                is PairingState.Paired -> {
                                    appendLog("INFO", TAG, "QR pairing successful [tier=${pState.trustTier}]")
                                    val isDirectPeer = pState.relationship.equals("direct_peer", ignoreCase = true) ||
                                        pState.networkAction.equals("PAIR_ONLY", ignoreCase = true)
                                    recordSuccessfulConnection(
                                        host = targetIp,
                                        port = port,
                                        sessionId = pState.sessionId,
                                        tier = pState.trustTier,
                                        peerDeviceName = pState.desktopName,
                                        peerDeviceType = pState.deviceType ?: qrDeviceType,
                                        peerDeviceId = pState.desktopId.takeIf { it.isNotBlank() && it != "unknown" } ?: nodeId,
                                        peerSnowId = pState.peerSnowId ?: qrSnowId,
                                        peerPermissionProfile = pState.permissionProfile,
                                        peerNetworkId = if (isDirectPeer) null else (pState.hostNetworkId ?: pState.peerNetworkId ?: networkId.takeIf { it.isNotBlank() && !pState.networkConflict }),
                                        peerTransferPort = qrTransferPort,
                                        peerRelationship = pState.relationship,
                                        networkConflict = pState.networkConflict
                                    )
                                    pairingOutcome.complete(true to null)
                                }
                                is PairingState.WrongPin -> {
                                    val msg = pState.message.ifBlank { "QR pairing rejected: invalid or revoked credential." }
                                    appendLog("ERROR", TAG, "QR pairing failed: $msg")
                                    pairingOutcome.complete(false to msg)
                                }
                                is PairingState.Expired -> {
                                    val msg = pState.message.ifBlank { "QR pairing credential has expired. Generate a fresh QR code on host." }
                                    appendLog("ERROR", TAG, "QR pairing failed: $msg")
                                    pairingOutcome.complete(false to msg)
                                }
                                is PairingState.Locked -> {
                                    val msg = pState.message.ifBlank { "QR pairing locked due to too many failed attempts." }
                                    appendLog("ERROR", TAG, "QR pairing locked: $msg")
                                    pairingOutcome.complete(false to msg)
                                }
                                is PairingState.ConnectionLost -> {
                                    appendLog("ERROR", TAG, "QR pairing connection lost: ${pState.message}")
                                    pairingOutcome.complete(false to pState.message)
                                }
                                is PairingState.Error -> {
                                    appendLog("ERROR", TAG, "QR pairing error: ${pState.message}")
                                    pairingOutcome.complete(false to pState.message)
                                }
                                else -> {}
                            }
                        }
                        if (hasValidHandshake) {
                            appendLog("INFO", TAG, "Connection established; submitting single-use QR handshake token...")
                            pairDeviceWithHandshakeToken(handshakeToken, networkId, nodeId, _selectedPairingMode.value, onQrPairingResult)
                        } else if (hasHandshakeField) {
                            finishQr(false, "QR handshake token missing or invalid.")
                            return@launch
                        } else {
                            appendLog("INFO", TAG, "Connection established; auto-submitting pairing PIN from QR...")
                            pairDevice(pin, _selectedPairingMode.value, onQrPairingResult)
                        }
                        val (ok, pairErr) = pairingOutcome.await()
                        finishQr(ok, pairErr)
                        return@launch
                    } else if (auth is AuthState.AuthFailed) {
                        appendLog("ERROR", TAG, "QR onboarding authentication failed: ${auth.reason}")
                        finishQr(false, auth.reason)
                        return@launch
                    } else if (auth is AuthState.FingerprintMismatch) {
                        val err = "Certificate fingerprint mismatch during QR pairing."
                        appendLog("ERROR", TAG, err)
                        finishQr(false, err)
                        return@launch
                    } else if (auth is AuthState.FingerprintConfirmationRequired) {
                        val err = "Certificate confirmation required before completing QR pairing."
                        appendLog("WARN", TAG, err)
                        finishQr(false, err)
                        return@launch
                    } else if (state == ConnectionState.DISCONNECTED && steps >= 6) {
                        appendLog("WARN", TAG, "Candidate IP $targetIp:$port unreachable; advancing to next candidate...")
                        terminalDecisionMade = true
                        break
                    }
                }
                if (!terminalDecisionMade) {
                    appendLog("WARN", TAG, "Candidate IP $targetIp:$port timed out; advancing to next candidate...")
                }
            }

            if (rdvId.isNotBlank()) {
                appendLog("INFO", TAG, "LAN candidate IPs unavailable; attempting Render Hub rendezvous fallback ($rdvId)...")
                completeRendezvousOnboardingFromQr(
                    rdvId = rdvId,
                    hostNodeId = nodeId,
                    hostSnowId = qrSnowId,
                    hostFp = fp,
                    hostDeviceType = qrDeviceType,
                    hostTransferPort = qrTransferPort,
                    handshakeToken = handshakeToken.takeIf { hasValidHandshake },
                    pin = pin.takeIf { !hasValidHandshake && hasValidPin },
                    hubUrlOverride = hubUrl.takeIf { it.isNotBlank() },
                    onResult = { ok, errMsg ->
                        finishQr(ok, errMsg)
                    }
                )
                return@launch
            }

            finishQr(
                false,
                "Timed out reaching host on ${candidateIps.size} candidate IP(s): ${candidateIps.joinToString(", ")}."
            )
        }
    }

    // --- Phase 5A: Unified Connection Resolution & Relay Normalization ---

    fun normalizeRelayUrl(raw: String): String = Companion.normalizeRelayUrl(raw)

    fun connectRelay(normalizedRelayUrl: String) {
        updateRemoteRelayConfig(true, normalizedRelayUrl)
        appendLog("INFO", TAG, "Configured remote relay endpoint: $normalizedRelayUrl")
    }

    internal var snowIdDiscoveryBurstMs: Long = 2500L
    internal var allowDevLoopbackForTest: Boolean = false
    internal var hubBearerTokenProvider: (() -> String?)? = null

    private val snowIdPinFailures = ConcurrentHashMap<String, Int>()

    private fun isValidSnowIdSyntax(raw: String): Boolean {
        val snowIdRegex = Regex("^(SNW-NET-[A-F0-9]{8}|SNW-[A-Z0-9]{4}-[A-Z0-9]{4}|SNW-[A-Z0-9]{4}|DEV-[A-Z0-9]{4})$", RegexOption.IGNORE_CASE)
        return snowIdRegex.matches(raw.trim())
    }

    private fun matchesSnowIdOrDevice(candidateSnowId: String, deviceId: String?, snowId: String?, networkId: String? = null): Boolean {
        val upper = candidateSnowId.trim().uppercase()
        if (upper.isEmpty()) return false
        return snowId.equals(upper, ignoreCase = true) ||
            deviceId.equals(upper, ignoreCase = true) ||
            networkId.equals(upper, ignoreCase = true) ||
            (upper.length == 8 && (
                snowId?.startsWith(upper, ignoreCase = true) == true ||
                    deviceId?.startsWith(upper, ignoreCase = true) == true
                ))
    }

    fun connectSnowIdStep1(rawSnowId: String, onResult: (SnowIdStep1Result) -> Unit) {
        val upperSnowId = rawSnowId.trim().uppercase()
        if (upperSnowId.isEmpty()) {
            onResult(SnowIdStep1Result.Error("Enter a valid SNOW ID (e.g. SNW-XXXX-XXXX)."))
            return
        }
        if (!isValidSnowIdSyntax(upperSnowId)) {
            onResult(SnowIdStep1Result.Error("Invalid SNOW ID format: $upperSnowId"))
            return
        }

        // 1. Check already-live connected sessions (outbound client, inbound peer host, verified relay)
        val liveSession = _connectedPeerSessions.value.values.firstOrNull { sess ->
            matchesSnowIdOrDevice(upperSnowId, sess.deviceId, sess.snowId, sess.networkId)
        }
        if (liveSession != null) {
            selectTargetDevice(liveSession.deviceId)
            onResult(
                SnowIdStep1Result.AlreadyConnected(
                    snowId = upperSnowId,
                    message = "Already connected to ${liveSession.deviceName} ($upperSnowId)."
                )
            )
            return
        }

        // 2. Check saved/paired devices first -> auto-reconnect zero-PIN
        val savedDev = _savedDevices.value.firstOrNull { dev ->
            matchesSnowIdOrDevice(upperSnowId, dev.deviceId, dev.snowId, dev.networkId)
        }
        if (savedDev != null) {
            selectTargetDevice(savedDev.deviceId)
            val lanMatch = _discoveredPeers.value.firstOrNull { peer ->
                matchesSnowIdOrDevice(upperSnowId, peer.deviceId, peer.snowId)
            }
            val isPinnedRemote = savedDev.connectionMode in setOf("remote_only", "remote", "remote_relay")
            if (lanMatch != null && !isPinnedRemote) {
                connect(lanMatch.ipAddress, lanMatch.port, targetDeviceId = savedDev.deviceId)
                onResult(
                    SnowIdStep1Result.AlreadyConnected(
                        snowId = upperSnowId,
                        message = "Reconnecting to paired ${savedDev.deviceName} on local Wi-Fi."
                    )
                )
                return
            }
            val directHost = savedDev.recentEndpoints.firstOrNull {
                it.host.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it.host)
            } ?: savedDev.host.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }?.let {
                DeviceEndpoint(it, savedDev.port, 0L)
            }
            val relayEp = getEffectiveRelayEndpointForHub()
            if (!isPinnedRemote && directHost != null) {
                if (relayEp.isNotBlank() && serviceRef != null && connectLauncherForTest == null) {
                    snowIdResolveJob?.cancel()
                    snowIdResolveJob = repoScope.launch {
                        val lanOk = kotlinx.coroutines.withContext(Dispatchers.IO) {
                            probeTcpReachable(directHost.host, directHost.port, qrLanProbeTimeoutMs.coerceIn(200L, 2000L))
                        }
                        withContext(Dispatchers.Main) {
                            if (lanOk) {
                                connect(directHost.host, directHost.port, targetDeviceId = savedDev.deviceId)
                                onResult(
                                    SnowIdStep1Result.AlreadyConnected(
                                        snowId = upperSnowId,
                                        message = "Reconnecting to paired ${savedDev.deviceName} ($upperSnowId)."
                                    )
                                )
                            } else {
                                val svc = serviceRef
                                if (svc != null) {
                                    snowIdResolveJob?.cancel()
                                    snowIdResolveJob = repoScope.launch(Dispatchers.IO) {
                                        val (ok, reason) = svc.ensureHubConnectedAndPeerTunnel(savedDev.deviceId, 10_000L)
                                        refreshUnifiedConnectedPeers()
                                        withContext(Dispatchers.Main) {
                                            if (ok) {
                                                onResult(
                                                    SnowIdStep1Result.AlreadyConnected(
                                                        snowId = upperSnowId,
                                                        message = "LAN unreachable; connected to paired ${savedDev.deviceName} via E2E Relay."
                                                    )
                                                )
                                            } else {
                                                onResult(
                                                    SnowIdStep1Result.Error(
                                                        reason.ifBlank { "Unable to reach paired ${savedDev.deviceName} over E2E Relay." }
                                                    )
                                                )
                                            }
                                        }
                                    }
                                    return@withContext
                                }
                                onResult(
                                    SnowIdStep1Result.Error(
                                        "Connection service unavailable to reach ${savedDev.deviceName} over Render Hub."
                                    )
                                )
                            }
                        }
                    }
                    return
                }
                connect(directHost.host, directHost.port, targetDeviceId = savedDev.deviceId)
                onResult(
                    SnowIdStep1Result.AlreadyConnected(
                        snowId = upperSnowId,
                        message = "Reconnecting to paired ${savedDev.deviceName} ($upperSnowId)."
                    )
                )
                return
            }
            if (relayEp.isNotBlank()) {
                val svc = serviceRef
                if (svc != null) {
                    snowIdResolveJob?.cancel()
                    snowIdResolveJob = repoScope.launch(Dispatchers.IO) {
                        val (ok, reason) = svc.ensureHubConnectedAndPeerTunnel(savedDev.deviceId, 10_000L)
                        refreshUnifiedConnectedPeers()
                        withContext(Dispatchers.Main) {
                            if (ok) {
                                onResult(
                                    SnowIdStep1Result.AlreadyConnected(
                                        snowId = upperSnowId,
                                        message = "Connected to paired ${savedDev.deviceName} via E2E Relay."
                                    )
                                )
                            } else {
                                onResult(
                                    SnowIdStep1Result.Error(
                                        reason.ifBlank { "Unable to connect to ${savedDev.deviceName} over E2E Relay." }
                                    )
                                )
                            }
                        }
                    }
                    return
                }
                onResult(
                    SnowIdStep1Result.Error(
                        "Connection service unavailable to reach ${savedDev.deviceName} over Render Hub."
                    )
                )
                return
            }
        }

        // 3. Unpaired device: check live LAN discovery first, then fast 1.2s burst / Render Hub availability
        _discoveredPeers.value.firstOrNull { peer ->
            matchesSnowIdOrDevice(upperSnowId, peer.deviceId, peer.snowId)
        }?.let { lanPeer ->
            onResult(
                SnowIdStep1Result.NeedsPin(
                    snowId = upperSnowId,
                    displayName = lanPeer.deviceName.takeIf { it.isNotBlank() },
                    source = "lan_discovery"
                )
            )
            return
        }

        snowIdResolveJob?.cancel()
        snowIdResolveJob = repoScope.launch {
            val burstMs = minOf(snowIdDiscoveryBurstMs.coerceAtLeast(0L), 1200L)
            if (burstMs > 0L) {
                try { serviceRef?.discoveryManager?.startListening() } catch (_: Exception) {}
                val deadline = System.currentTimeMillis() + burstMs
                while (System.currentTimeMillis() < deadline) {
                    val found = _discoveredPeers.value.firstOrNull { peer ->
                        matchesSnowIdOrDevice(upperSnowId, peer.deviceId, peer.snowId)
                    }
                    if (found != null) {
                        withContext(Dispatchers.Main) {
                            onResult(
                                SnowIdStep1Result.NeedsPin(
                                    snowId = upperSnowId,
                                    displayName = found.deviceName.takeIf { it.isNotBlank() },
                                    source = "lan_discovery"
                                )
                            )
                        }
                        return@launch
                    }
                    withContext(Dispatchers.IO) { kotlinx.coroutines.delay(100L) }
                }
            }

            // Unpaired over 4G/5G/Internet -> prompt 6-digit PIN for Render Hub /v1/rendezvous/join
            val isNetworkQuery = upperSnowId.startsWith("SNW-NET-")
            val bearerToken = hubBearerTokenProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }
            val hubBase = try {
                getDefaultHubUrl(allowDevLoopback = allowDevLoopbackForTest)
            } catch (_: Exception) {
                ""
            }
            var hubDisplayName: String? = null
            var resolvedNetworkMembers: List<Map<String, Any?>> = emptyList()
            var pairedOnlineMember: SavedDevice? = null
            var resolvedTargetSnowId: String = upperSnowId
            if (bearerToken != null && (hubBase.startsWith("https://") || hubBase.startsWith("http://"))) {
                val forbiddenMsg = withContext(Dispatchers.IO) {
                    try {
                        val req = okhttp3.Request.Builder()
                            .url("$hubBase/v1/directory/resolve/${java.net.URLEncoder.encode(upperSnowId, "UTF-8")}")
                            .addHeader("Authorization", "Bearer $bearerToken")
                            .get()
                            .build()
                        val hc = okhttp3.OkHttpClient.Builder().callTimeout(4, java.util.concurrent.TimeUnit.SECONDS).build()
                        hc.newCall(req).execute().use { resp ->
                            val obj = runCatching { org.json.JSONObject(resp.body?.string().orEmpty()) }.getOrNull()
                            if (resp.isSuccessful && obj != null) {
                                hubDisplayName = obj.optString("device_name").trim().takeIf { it.isNotBlank() }
                                    ?: obj.optString("network_name").trim().takeIf { it.isNotBlank() }
                                val rawMembers = obj.optJSONArray("members")
                                if (obj.optBoolean("is_network", false) && rawMembers != null) {
                                    val parsed = mutableListOf<Map<String, Any?>>()
                                    for (i in 0 until rawMembers.length()) {
                                        val m = rawMembers.optJSONObject(i) ?: continue
                                        val mDevId = m.optString("device_id").trim()
                                        val mSnowId = m.optString("snow_id").trim().uppercase()
                                        val mName = m.optString("device_name").trim()
                                        val mType = m.optString("device_type").trim().lowercase()
                                        val mOnline = m.optBoolean("is_online", true)
                                        if (mDevId.equals(identity.deviceId, ignoreCase = true)) continue
                                        parsed.add(
                                            mapOf(
                                                "device_id" to mDevId,
                                                "snow_id" to mSnowId,
                                                "device_name" to mName,
                                                "device_type" to mType,
                                                "is_online" to mOnline
                                            )
                                        )
                                        if (pairedOnlineMember == null && mOnline) {
                                            pairedOnlineMember = _savedDevices.value.firstOrNull { sd ->
                                                sd.deviceId.equals(mDevId, ignoreCase = true) ||
                                                    (mSnowId.isNotBlank() && sd.snowId.equals(mSnowId, ignoreCase = true))
                                            }
                                        }
                                    }
                                    resolvedNetworkMembers = parsed
                                    if (hubDisplayName.isNullOrBlank()) {
                                        hubDisplayName = if (parsed.isNotEmpty()) {
                                            "Network $upperSnowId (${parsed.size} member${if (parsed.size == 1) "" else "s"})"
                                        } else {
                                            "Network $upperSnowId"
                                        }
                                    }
                                    val preferredMember = parsed.firstOrNull { (it["is_online"] as? Boolean) == true } ?: parsed.firstOrNull()
                                    val prefSnow = (preferredMember?.get("snow_id") as? String)?.trim().orEmpty()
                                    if (prefSnow.isNotBlank() && isValidSnowIdSyntax(prefSnow)) {
                                        resolvedTargetSnowId = prefSnow
                                    }
                                }
                                null
                            } else if (resp.code == 403) {
                                val requiresPin = obj?.optBoolean("requires_pin", false) == true
                                if (requiresPin || isNetworkQuery) {
                                    hubDisplayName = obj?.optString("network_name")?.trim()?.takeIf { it.isNotBlank() }
                                        ?: hubDisplayName
                                        ?: "Network $upperSnowId"
                                    null
                                } else {
                                    obj?.optString("error")?.ifBlank { "Cross-network directory access denied." }
                                }
                            } else null
                        }
                    } catch (_: Exception) {
                        null
                    }
                }
                if (!forbiddenMsg.isNullOrBlank()) {
                    withContext(Dispatchers.Main) {
                        onResult(SnowIdStep1Result.Error(forbiddenMsg))
                    }
                    return@launch
                }
            }

            val existingMember = pairedOnlineMember
            if (existingMember != null) {
                selectTargetDevice(existingMember.deviceId)
                val relayEp = getEffectiveRelayEndpointForHub()
                if (relayEp.isNotBlank()) {
                    connectRelay(relayEp)
                    repoScope.launch(Dispatchers.IO) {
                        serviceRef?.relayClient?.ensurePeerTunnel(existingMember.deviceId, 8_000L)
                        refreshUnifiedConnectedPeers()
                    }
                }
                withContext(Dispatchers.Main) {
                    onResult(
                        SnowIdStep1Result.AlreadyConnected(
                            snowId = existingMember.snowId ?: upperSnowId,
                            message = "Connecting to network member ${existingMember.deviceName} via Render Hub."
                        )
                    )
                }
                return@launch
            }

            withContext(Dispatchers.Main) {
                onResult(
                    SnowIdStep1Result.NeedsPin(
                        snowId = resolvedTargetSnowId,
                        displayName = hubDisplayName,
                        source = "hub_rendezvous",
                        networkMembers = resolvedNetworkMembers
                    )
                )
            }
        }
    }

    fun connectSnowIdStep2WithPin(
        snowId: String,
        pin: String,
        onResult: (success: Boolean, message: String?, remainingAttempts: Int?) -> Unit
    ) {
        val cleanSnowId = snowId.trim().uppercase()
        val cleanPin = pin.trim()
        if (!isValidSnowIdSyntax(cleanSnowId)) {
            onResult(false, "Invalid SNOW ID format: $cleanSnowId", null)
            return
        }
        if (cleanPin.length != 6 || !cleanPin.all { it.isDigit() }) {
            onResult(false, "PIN must be exactly 6 numeric digits.", null)
            return
        }

        val lanMatch = _discoveredPeers.value.firstOrNull { peer ->
            matchesSnowIdOrDevice(cleanSnowId, peer.deviceId, peer.snowId)
        }
        if (lanMatch != null && connectLauncherForTest == null && serviceRef?.client != null) {
            repoScope.launch {
                val lanOutcome = pairLanPeerWithPin(lanMatch, cleanPin)
                if (lanOutcome != null) {
                    val (ok, msg, rem) = lanOutcome
                    if (ok) {
                        snowIdPinFailures.remove(cleanSnowId)
                        withContext(Dispatchers.Main) { onResult(true, msg, null) }
                        return@launch
                    }
                    if (rem != null || msg.contains("locked", ignoreCase = true) || msg.contains("expired", ignoreCase = true)) {
                        withContext(Dispatchers.Main) { onResult(false, msg, rem) }
                        return@launch
                    }
                }
                // Fall back seamlessly to Render Hub if LAN reachability failed before pairing started
                executeHubStep2PinRendezvous(cleanSnowId, cleanPin, onResult)
            }
            return
        }

        executeHubStep2PinRendezvous(cleanSnowId, cleanPin, onResult)
    }

    private suspend fun pairLanPeerWithPin(
        peer: DiscoveredPeer,
        cleanPin: String
    ): Triple<Boolean, String, Int?>? {
        connect(
            host = peer.ipAddress,
            port = peer.port,
            targetDeviceId = peer.deviceId,
            handshakeMode = org.snow.network.ConnectionHandshakeMode.EXPLICIT_PAIRING_INITIATOR
        )
        val deadline = System.currentTimeMillis() + 5000L
        while (System.currentTimeMillis() < deadline) {
            kotlinx.coroutines.delay(60L)
            val st = _connectionState.value
            val au = _authState.value
            if (st == ConnectionState.CONNECTED && au is AuthState.Authenticated) {
                return Triple(true, "Connected to ${peer.deviceName}.", null)
            }
            if (st == ConnectionState.CONNECTED && au is AuthState.ConnectedUnauthenticated) {
                val deferred = kotlinx.coroutines.CompletableDeferred<Triple<Boolean, String, Int?>>()
                pairDevice(cleanPin) { pState ->
                    when (pState) {
                        is PairingState.Paired -> deferred.complete(Triple(true, "Paired & connected to ${pState.desktopName}.", null))
                        is PairingState.WrongPin -> deferred.complete(Triple(false, pState.message, pState.remainingAttempts))
                        is PairingState.Locked -> deferred.complete(Triple(false, pState.message, 0))
                        is PairingState.Expired -> deferred.complete(Triple(false, pState.message, null))
                        is PairingState.Error -> deferred.complete(Triple(false, pState.message, null))
                        is PairingState.ConnectionLost -> deferred.complete(Triple(false, pState.message, null))
                        else -> Unit
                    }
                }
                return kotlinx.coroutines.withTimeoutOrNull(8000L) { deferred.await() }
            }
        }
        return null
    }

    private fun executeHubStep2PinRendezvous(
        cleanSnowId: String,
        cleanPin: String,
        onResult: (Boolean, String?, Int?) -> Unit
    ) {
        joinRendezvousOnboardingInternal(
            snowId = cleanSnowId,
            pin = cleanPin,
            allowDevLoopback = allowDevLoopbackForTest
        ) { ok, rdvData, err, httpCode, serverRem ->
            if (!ok || rdvData == null) {
                val remAttempts = when {
                    serverRem != null -> serverRem
                    httpCode == 429 -> 0
                    httpCode == 401 && (err?.contains("not found", ignoreCase = true) != true) -> {
                        val fails = (snowIdPinFailures[cleanSnowId] ?: 0) + 1
                        snowIdPinFailures[cleanSnowId] = fails
                        (3 - fails).coerceAtLeast(1)
                    }
                    else -> null
                }
                val enrichedMsg = if (remAttempts != null && remAttempts > 0 &&
                    err != null && !err.contains("remaining", ignoreCase = true)
                ) {
                    "$err ($remAttempts attempts remaining)"
                } else {
                    err ?: "PIN verification failed for $cleanSnowId."
                }
                onResult(false, enrichedMsg, remAttempts)
                return@joinRendezvousOnboardingInternal
            }

            snowIdPinFailures.remove(cleanSnowId)
            val dataWithMeta = rdvData.toMutableMap().apply {
                if ((get("host_snow_id") as? String).isNullOrBlank()) {
                    put("host_snow_id", cleanSnowId)
                }
            }
            val pairCallback: (Boolean, String?) -> Unit = { pairedOk, pairErr ->
                if (pairedOk) {
                    val hostDevId = (dataWithMeta["host_device_id"] as? String)?.trim().orEmpty()
                    val relayWsUrl = (dataWithMeta["relay_ws_url"] as? String)?.trim().orEmpty()
                    val hostSnowId = (dataWithMeta["host_snow_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
                        ?: cleanSnowId
                    val hostFp = (dataWithMeta["host_cert_fingerprint"] as? String)?.replace(":", "")?.trim().orEmpty()
                    persistPostRendezvousPeerIdentity(
                        hostDevId = hostDevId,
                        hostSnowId = hostSnowId,
                        hostFp = hostFp,
                        relayWsUrl = relayWsUrl,
                        hostDeviceType = (dataWithMeta["host_device_type"] as? String),
                        hostTransferPort = (dataWithMeta["host_transfer_port"] as? Number)?.toInt()
                    )
                    if (hostDevId.isNotBlank()) {
                        selectTargetDevice(hostDevId)
                    }
                    val svc = serviceRef
                    if (relayWsUrl.isNotBlank() && svc != null && hostDevId.isNotBlank()) {
                        repoScope.launch(Dispatchers.IO) {
                            val (tunOk, tunErr) = ensurePostRendezvousRelayTunnel(
                                svc = svc,
                                hostDevId = hostDevId,
                                relayWsUrl = relayWsUrl,
                                extraSnowIds = listOfNotNull(cleanSnowId, hostSnowId)
                            )
                            refreshUnifiedConnectedPeers()
                            withContext(Dispatchers.Main) {
                                if (tunOk) {
                                    onResult(true, "Paired & connected to $cleanSnowId via E2E Relay", null)
                                } else {
                                    onResult(false, tunErr.ifBlank { "E2E relay tunnel verification failed for $cleanSnowId." }, null)
                                }
                            }
                        }
                    } else {
                        onResult(true, "Paired & connected to $cleanSnowId via Render Hub", null)
                    }
                } else {
                    val rem = extractRemainingAttemptsFromText(pairErr)
                    onResult(false, pairErr ?: "E2E tunnel pairing failed for $cleanSnowId.", rem)
                }
            }
            val hook = customRendezvousTunnelPairerForTest
            if (hook != null) {
                hook.invoke(dataWithMeta, cleanPin, null, pairCallback)
            } else {
                completeRendezvousPairingOverTunnel(
                    rdvData = dataWithMeta,
                    pin = cleanPin,
                    handshakeToken = null,
                    onResult = pairCallback
                )
            }
        }
    }

    private fun persistPostRendezvousPeerIdentity(
        hostDevId: String,
        hostSnowId: String,
        hostFp: String,
        relayWsUrl: String,
        hostDeviceType: String?,
        hostTransferPort: Int?
    ) {
        if (hostDevId.isNotBlank() && hostFp.length == 64 && activeCertPinStorage.getPinnedFingerprintForDevice(hostDevId) == null) {
            activeCertPinStorage.pinFingerprintForDevice(hostDevId, hostFp)
        }
        val alreadySaved = _savedDevices.value.firstOrNull {
            (hostDevId.isNotBlank() && it.deviceId.equals(hostDevId, ignoreCase = true)) ||
                (hostSnowId.isNotBlank() && it.snowId.equals(hostSnowId, ignoreCase = true))
        }
        if (alreadySaved == null && hostDevId.isNotBlank()) {
            recordSuccessfulConnection(
                host = relayWsUrl.ifBlank { "relay" },
                port = 443,
                sessionId = "rdv-$hostDevId",
                tier = "peer",
                peerDeviceName = hostSnowId.ifBlank { "SNOW Peer" },
                peerDeviceType = hostDeviceType,
                peerDeviceId = hostDevId,
                peerSnowId = hostSnowId,
                peerTransferPort = hostTransferPort
            )
        } else if (alreadySaved != null && (alreadySaved.snowId.isNullOrBlank() && hostSnowId.isNotBlank())) {
            recordSuccessfulConnection(
                host = alreadySaved.host.ifBlank { relayWsUrl.ifBlank { "relay" } },
                port = alreadySaved.port.takeIf { it > 0 } ?: 443,
                sessionId = "rdv-$hostDevId",
                tier = alreadySaved.trustTier,
                peerDeviceName = alreadySaved.deviceName,
                peerDeviceType = hostDeviceType ?: alreadySaved.deviceType,
                peerDeviceId = hostDevId.ifBlank { alreadySaved.deviceId },
                peerSnowId = hostSnowId,
                peerTransferPort = hostTransferPort ?: alreadySaved.transferPort
            )
        }
        appContext.getSharedPreferences("snow_relay_security", Context.MODE_PRIVATE)
            .edit()
            .remove("relay_hub_token_routing_sig")
            .apply()
    }

    internal suspend fun ensurePostRendezvousRelayTunnel(
        svc: SnowForegroundService,
        hostDevId: String,
        relayWsUrl: String,
        extraSnowIds: Collection<String> = emptyList(),
        maxAttempts: Int = 3
    ): Pair<Boolean, String> {
        val currentRc = svc.relayClient
        if (currentRc != null && !currentRc.isHubAuthenticated()) {
            try { currentRc.disconnect() } catch (_: Exception) {}
        }
        val effectiveRelay = getEffectiveRelayEndpointForHub().ifBlank { relayWsUrl }
        if (effectiveRelay.isNotBlank()) {
            svc.refreshHubRoutingSync(effectiveRelay, extraSnowIds = extraSnowIds)
        }
        var lastErr = "E2E relay tunnel verification failed."
        val backoffDelaysMs = longArrayOf(650L, 1_200L)
        for (attempt in 0 until maxAttempts.coerceAtLeast(1)) {
            val (ok, err) = svc.ensureHubConnectedAndPeerTunnel(hostDevId, 2_000L)
            if (ok) return true to ""
            lastErr = err.ifBlank { lastErr }
            if (attempt < maxAttempts - 1) {
                if (effectiveRelay.isNotBlank()) {
                    svc.refreshHubRoutingSync(effectiveRelay, extraSnowIds = extraSnowIds)
                }
                delay(backoffDelaysMs.getOrElse(attempt) { 1_000L })
            }
        }
        return false to lastErr
    }

    private fun extractRemainingAttemptsFromText(text: String?): Int? {
        if (text.isNullOrBlank()) return null
        val m = Regex("(\\d+)\\s+attempts?\\s+remaining", RegexOption.IGNORE_CASE).find(text)
        return m?.groupValues?.getOrNull(1)?.toIntOrNull()
    }

    fun connectByInput(raw: String, onResult: (Boolean, String, String?) -> Unit) {
        val input = raw.trim()
        if (input.isEmpty()) {
            onResult(false, "Input cannot be empty", null)
            return
        }

        // 0. Check JSON QR payload format
        if (input.startsWith("{")) {
            processScannedQr(input, onResult)
            return
        }

        // 1. Check optional "SNOW_ID 6DIGIT_PIN" (or bare SNOW ID / Network ID)
        val snowPinParts = Regex("^(\\S+)(?:\\s+|#)(\\d{6})$").matchEntire(input)
        val snowCandidate = (snowPinParts?.groupValues?.get(1) ?: input).trim()
        val pairedPinCandidate = snowPinParts?.groupValues?.get(2)?.takeIf { it.length == 6 }

        val snowIdRegex = Regex("^(SNW-NET-[A-F0-9]{8}|SNW-[A-Z0-9]{4}-[A-Z0-9]{4}|SNW-[A-Z0-9]{4}|DEV-[A-Z0-9]{4})$", RegexOption.IGNORE_CASE)
        if (snowIdRegex.matches(snowCandidate)) {
            val upperSnowId = snowCandidate.uppercase()
            appendLog("INFO", TAG, "Resolving connection for SNOW ID: $upperSnowId")

            fun findDiscoveredPeer(): DiscoveredPeer? = _discoveredPeers.value.find { peer ->
                peer.snowId.equals(upperSnowId, ignoreCase = true) ||
                    peer.deviceId.equals(upperSnowId, ignoreCase = true) ||
                    (upperSnowId.length == 8 && (
                        peer.snowId?.startsWith(upperSnowId, ignoreCase = true) == true ||
                            peer.deviceId.startsWith(upperSnowId, ignoreCase = true)
                        ))
            }

            // Step 1: Immediate live LAN peer match
            findDiscoveredPeer()?.let { matchedPeer ->
                appendLog("INFO", TAG, "Found discovered peer for $upperSnowId at ${matchedPeer.ipAddress}:${matchedPeer.port}")
                connect(matchedPeer.ipAddress, matchedPeer.port, targetDeviceId = matchedPeer.deviceId)
                onResult(true, "Connecting to discovered peer for $upperSnowId", "lan")
                return
            }

            // Step 2: Saved-device canonical lookup (only when reachable LAN/direct endpoint exists & not remote_only)
            val savedDev = _savedDevices.value.find { dev ->
                dev.snowId?.equals(upperSnowId, ignoreCase = true) == true ||
                    dev.deviceId.equals(upperSnowId, ignoreCase = true) ||
                    (upperSnowId.length == 8 && (
                        dev.snowId?.startsWith(upperSnowId, ignoreCase = true) == true ||
                            dev.deviceId.startsWith(upperSnowId, ignoreCase = true)
                        ))
            }
            if (savedDev != null && savedDev.connectionMode != "remote_only") {
                val targetHost = savedDev.recentEndpoints.firstOrNull { it.host.isNotBlank() }?.host
                    ?: savedDev.host.takeIf { it.isNotBlank() }
                val targetPort = savedDev.recentEndpoints.firstOrNull { it.host.isNotBlank() }?.port ?: savedDev.port
                if (!targetHost.isNullOrBlank()) {
                    appendLog("INFO", TAG, "Found saved device for $upperSnowId: $targetHost:$targetPort")
                    connect(targetHost, targetPort, targetDeviceId = savedDev.deviceId)
                    onResult(true, "Connecting to saved device for $upperSnowId", "saved")
                    return
                }
            }

            // Step 3: Cancellable ~2.5s active non-blocking LAN discovery burst, then authenticated Hub rendezvous
            snowIdResolveJob?.cancel()
            snowIdResolveJob = repoScope.launch {
                val dm = serviceRef?.discoveryManager
                try {
                    dm?.startListening()
                } catch (_: Exception) {}

                val burstDeadline = System.currentTimeMillis() + snowIdDiscoveryBurstMs.coerceAtLeast(0L)
                var lanMatched: DiscoveredPeer? = findDiscoveredPeer()
                while (lanMatched == null && System.currentTimeMillis() < burstDeadline) {
                    val remaining = (burstDeadline - System.currentTimeMillis()).coerceAtLeast(10L)
                    kotlinx.coroutines.withContext(Dispatchers.IO) {
                        kotlinx.coroutines.delay(minOf(100L, remaining))
                    }
                    lanMatched = findDiscoveredPeer()
                }

                if (lanMatched != null) {
                    appendLog("INFO", TAG, "LAN burst resolved $upperSnowId at ${lanMatched.ipAddress}:${lanMatched.port}")
                    connect(lanMatched.ipAddress, lanMatched.port, targetDeviceId = lanMatched.deviceId)
                    onResult(true, "Connecting to $upperSnowId on local Wi-Fi", "lan")
                    return@launch
                }

                // Step 4: If user included 6-digit pairing PIN, redeem via authenticated /v1/rendezvous/join
                // and complete full E2E TLS tunnel pairing BEFORE reporting success.
                if (!pairedPinCandidate.isNullOrBlank()) {
                    joinRendezvousOnboarding(
                        snowId = upperSnowId,
                        pin = pairedPinCandidate,
                        allowDevLoopback = allowDevLoopbackForTest
                    ) { ok, rdvData, err ->
                        if (ok && rdvData != null) {
                            val hostDevId = (rdvData["host_device_id"] as? String)?.trim().orEmpty()
                            val fp = (rdvData["host_cert_fingerprint"] as? String)?.replace(":", "")?.trim().orEmpty()
                            val relayWs = (rdvData["relay_ws_url"] as? String)?.trim().orEmpty()
                            val bootstrapTok = (rdvData["bootstrap_token"] as? String)?.trim().orEmpty()
                            if (hostDevId.isBlank() || fp.length != 64 || relayWs.isBlank() || bootstrapTok.isBlank()) {
                                onResult(
                                    false,
                                    "Rendezvous response missing required E2E tunnel identity or credentials for $upperSnowId.",
                                    "hub_unavailable"
                                )
                                return@joinRendezvousOnboarding
                            }
                            val dataWithMeta = rdvData.toMutableMap().apply {
                                if ((get("host_snow_id") as? String).isNullOrBlank()) {
                                    put("host_snow_id", upperSnowId)
                                }
                            }
                            val pairCallback: (Boolean, String?) -> Unit = { pairedOk, pairErr ->
                                if (pairedOk) {
                                    onResult(true, "Paired & connected to $upperSnowId via Render Hub E2E tunnel", "rendezvous")
                                } else {
                                    onResult(false, pairErr ?: "E2E tunnel pairing failed for $upperSnowId.", "hub_auth_failed")
                                }
                            }
                            val hook = customRendezvousTunnelPairerForTest
                            if (hook != null) {
                                hook.invoke(dataWithMeta, pairedPinCandidate, null, pairCallback)
                            } else {
                                completeRendezvousPairingOverTunnel(
                                    rdvData = dataWithMeta,
                                    pin = pairedPinCandidate,
                                    handshakeToken = null,
                                    onResult = pairCallback
                                )
                            }
                        } else {
                            onResult(false, err ?: "Render Hub rendezvous failed for $upperSnowId.", "hub_auth_failed")
                        }
                    }
                    return@launch
                }

                // Step 5: Credentialed Hub directory resolution ONLY when caller holds an authenticated Bearer token;
                // never call unauthenticated /v1/directory/resolve and never fall back to 127.0.0.1:8765.
                val bearerToken = hubBearerTokenProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }
                val hubBase = try {
                    getDefaultHubUrl(allowDevLoopback = allowDevLoopbackForTest)
                } catch (_: Exception) {
                    ""
                }
                if (bearerToken != null && (hubBase.startsWith("https://") || hubBase.startsWith("http://"))) {
                    val outcome = kotlinx.coroutines.withContext(Dispatchers.IO) {
                        var resolvedOnline = false
                        var resolvedRelayWs = ""
                        var resolvedHostId = ""
                        var resolvedNetId = ""
                        var failureReason = "Could not resolve $upperSnowId on local network or cloud hub."
                        var failureTag = "not_found"
                        try {
                            val req = okhttp3.Request.Builder()
                                .url("$hubBase/v1/directory/resolve/${java.net.URLEncoder.encode(upperSnowId, "UTF-8")}")
                                .addHeader("Authorization", "Bearer $bearerToken")
                                .get()
                                .build()
                            val httpClient = okhttp3.OkHttpClient.Builder()
                                .callTimeout(5, java.util.concurrent.TimeUnit.SECONDS)
                                .build()
                            httpClient.newCall(req).execute().use { resp ->
                                val bodyStr = resp.body?.string() ?: "{}"
                                val obj = try { org.json.JSONObject(bodyStr) } catch (_: Exception) { org.json.JSONObject() }
                                when {
                                    resp.isSuccessful -> {
                                        resolvedOnline = obj.optBoolean("online", false)
                                        resolvedRelayWs = obj.optString("relay_ws_url", "").trim()
                                        resolvedHostId = obj.optString("device_id", "").trim()
                                        resolvedNetId = obj.optString("network_id", "").trim()
                                        if (!resolvedOnline) {
                                            failureReason = "Remote device $upperSnowId is offline."
                                            failureTag = "offline"
                                        }
                                    }
                                    resp.code == 401 -> {
                                        failureReason = obj.optString("error").ifBlank { "Hub session expired or unauthorized (HTTP 401)." }
                                        failureTag = "hub_auth_failed"
                                    }
                                    resp.code == 403 -> {
                                        failureReason = obj.optString("error").ifBlank { "Cross-network directory lookup denied (HTTP 403)." }
                                        failureTag = "forbidden"
                                    }
                                    resp.code == 404 -> {
                                        failureReason = "Device $upperSnowId not found on LAN or cloud hub."
                                        failureTag = "not_found"
                                    }
                                    else -> {
                                        failureReason = "Cloud hub directory unavailable (HTTP ${resp.code})."
                                        failureTag = "hub_unavailable"
                                    }
                                }
                            }
                        } catch (e: Exception) {
                            failureReason = "Cloud hub unreachable while resolving $upperSnowId: ${e.message ?: "network error"}"
                            failureTag = "hub_unavailable"
                        }
                        listOf(resolvedOnline.toString(), resolvedRelayWs, resolvedHostId, resolvedNetId, failureReason, failureTag)
                    }
                    val okOnline = outcome[0] == "true"
                    val relayWs = outcome[1]
                    val hostDev = outcome[2]
                    val netId = outcome[3]
                    val errReason = outcome[4]
                    val errTag = outcome[5]
                    if (okOnline) {
                        if (netId.isNotBlank()) applyNonConflictingNetworkAdoption(netId)
                        val relayEp = relayWs.ifBlank { getEffectiveRelayEndpointForHub() }
                        if (relayEp.isNotBlank()) {
                            connectRelay(relayEp)
                            onResult(true, "Connecting to $upperSnowId via Cloud Hub", "hub_directory")
                        } else {
                            onResult(false, "Relay endpoint unavailable for $upperSnowId.", "hub_unavailable")
                        }
                    } else {
                        appendLog("WARN", TAG, "Unresolved SNOW ID $upperSnowId ($errTag): $errReason")
                        onResult(false, errReason, errTag)
                    }
                    return@launch
                }

                val guidance = "Device $upperSnowId not found on local network. Pair via QR code or enter '$upperSnowId <6-digit PIN>' to connect over Render Hub."
                appendLog("WARN", TAG, "Unresolved SNOW ID $upperSnowId: $guidance")
                onResult(false, guidance, "rendezvous_required")
            }
            return
        } else if (snowCandidate.startsWith("SNW-", ignoreCase = true) || snowCandidate.startsWith("DEV-", ignoreCase = true)) {
            onResult(false, "Invalid SNOW ID format: $snowCandidate", "INVALID_SNOW_ID")
            return
        }

        // 2. Check 6-digit PIN: ^\d{6}$
        if (input.length == 6 && input.all { it.isDigit() }) {
            appendLog("INFO", TAG, "Initiating pairing with 6-digit PIN: $input")
            pairDevice(input) { state ->
                when (state) {
                    is PairingState.Paired -> onResult(true, "Pairing successful", "pin")
                    is PairingState.WrongPin -> onResult(false, "Invalid PIN (${state.remainingAttempts} attempts remaining)", "pin")
                    is PairingState.Expired -> onResult(false, "PIN expired", "pin")
                    is PairingState.Locked -> onResult(false, "Pairing locked", "pin")
                    is PairingState.Error -> onResult(false, state.message, "pin")
                    else -> {}
                }
            }
            return
        }

        // 3. Check 9-digit Federation code: ^\d{9}$ or ^\d{3}[-\s]?\d{3}[-\s]?\d{3}$
        val cleanFedDigits = input.replace("-", "").replace(" ", "").trim()
        if (cleanFedDigits.length == 9 && cleanFedDigits.all { it.isDigit() }) {
            appendLog("INFO", TAG, "Processing 9-digit Federation code: $cleanFedDigits")
            acceptFederationInvite(cleanFedDigits) { success, _, err ->
                onResult(success, err ?: if (success) "Federation invite accepted" else "Failed to accept federation code", "federation")
            }
            return
        }

        // 4. Check Relay URL or Direct URL: starts with wss://, ws://, https://, http:// or contains trycloudflare / /v1/tunnel
        if (input.startsWith("wss://", ignoreCase = true) || input.startsWith("ws://", ignoreCase = true) ||
            input.startsWith("https://", ignoreCase = true) || input.startsWith("http://", ignoreCase = true) ||
            input.contains(".trycloudflare.com", ignoreCase = true) || input.contains("/v1/tunnel", ignoreCase = true)) {
            val normalizedRelay = normalizeRelayUrl(input)
            appendLog("INFO", TAG, "Connecting via Normalized Relay URL: $normalizedRelay")
            connectRelay(normalizedRelay)
            onResult(true, "Connecting via Relay: $normalizedRelay", "relay")
            return
        }

        // 5. Direct IP:Port or Host:Port or raw IP (default port 8765)
        val hostPart = input.substringBeforeLast(":").trim()
        val portPart = input.substringAfterLast(":", "").trim()
        val parsedPort = portPart.toIntOrNull()

        if (parsedPort != null && hostPart.isNotEmpty()) {
            appendLog("INFO", TAG, "Connecting directly to host:port: $hostPart:$parsedPort")
            connect(hostPart, parsedPort)
            onResult(true, "Connecting to $hostPart:$parsedPort", "direct")
            return
        } else if (input.matches(Regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}$")) || input.equals("localhost", ignoreCase = true)) {
            appendLog("INFO", TAG, "Connecting directly to IP on default port 8765: $input:8765")
            connect(input, 8765)
            onResult(true, "Connecting to $input:8765", "direct")
            return
        }

        onResult(false, "Unrecognized connection format: $input", null)
    }

    fun processScannedQr(qrText: String, onResult: (Boolean, String, String?) -> Unit) {
        handleQrScanPayload(qrText) { success, errorMsg ->
            if (success) {
                onResult(true, "Pairing connected successfully!", "qr")
            } else {
                onResult(false, errorMsg ?: "Failed to process QR code", null)
            }
        }
    }

    fun serializeSavedDevices(devices: List<SavedDevice>): String {
        val arr = org.json.JSONArray()
        for (d in devices) {
            val (normTier, normProfile) = resolveSeparatedTrustAndProfile(d.trustTier, d.permissionProfile)
            val obj = org.json.JSONObject()
            obj.put("deviceId", d.deviceId)
            obj.put("deviceName", d.deviceName)
            obj.put("host", d.host)
            obj.put("port", d.port)
            obj.put("lastSeen", d.lastSeen ?: "")
            obj.put("trustTier", normTier)
            obj.put("permissionProfile", normProfile)
            obj.put("certFingerprint", d.certFingerprint ?: "")
            obj.put("connectionMode", d.connectionMode)
            obj.put("snowId", d.snowId ?: "")
            obj.put("deviceType", d.deviceType)
            obj.put("transferPort", d.transferPort)
            obj.put("relationship", d.relationship)
            obj.put("networkId", d.networkId ?: "")
            val epArr = org.json.JSONArray()
            for (ep in d.recentEndpoints) {
                val epObj = org.json.JSONObject()
                epObj.put("host", ep.host)
                epObj.put("port", ep.port)
                epObj.put("lastSuccessTimestamp", ep.lastSuccessTimestamp)
                epArr.put(epObj)
            }
            obj.put("recentEndpoints", epArr)
            arr.put(obj)
        }
        return arr.toString()
    }

    fun deserializeSavedDevices(jsonStr: String): List<SavedDevice> {
        if (jsonStr.isBlank()) return emptyList()
        val list = mutableListOf<SavedDevice>()
        try {
            val arr = org.json.JSONArray(jsonStr)
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val eps = mutableListOf<DeviceEndpoint>()
                val epArr = obj.optJSONArray("recentEndpoints")
                if (epArr != null) {
                    for (j in 0 until epArr.length()) {
                        val epObj = epArr.getJSONObject(j)
                        eps.add(
                            DeviceEndpoint(
                                host = epObj.getString("host"),
                                port = epObj.getInt("port"),
                                lastSuccessTimestamp = epObj.optLong("lastSuccessTimestamp", 0L)
                            )
                        )
                    }
                }
                val rawParsedPort = obj.optInt("port", 8765)
                val rawParsedTransferPort = obj.optInt("transferPort", 0)
                val rawTypeStr = obj.optString("deviceType", obj.optString("platform", "")).takeIf { it.isNotBlank() }
                    ?: if (obj.optString("deviceName", "").lowercase().contains("phone") ||
                        obj.optString("deviceName", "").lowercase().contains("android") ||
                        obj.optString("connectionMode", "").lowercase().contains("phone") ||
                        rawParsedPort == org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT ||
                        rawParsedTransferPort == org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
                    ) "android" else "pc"
                val parsedType = normalizeSavedDeviceType(rawTypeStr, rawParsedPort, rawParsedTransferPort) ?: "pc"
                val isParsedPhone = parsedType == "android" || parsedType == "phone"
                val rawTier = obj.optString("trustTier", "peer")
                val rawProfile = obj.optString("permissionProfile", "")
                val (normTier, normProfile) = resolveSeparatedTrustAndProfile(rawTier, rawProfile)
                list.add(
                    SavedDevice(
                        deviceId = obj.getString("deviceId"),
                        deviceName = obj.optString("deviceName", "Desktop Core"),
                        host = obj.getString("host"),
                        port = obj.getInt("port"),
                        lastSeen = obj.optString("lastSeen", "").takeIf { it.isNotBlank() },
                        trustTier = normTier,
                        certFingerprint = obj.optString("certFingerprint", "").takeIf { it.isNotBlank() },
                        recentEndpoints = eps.take(5),
                        connectionMode = obj.optString("connectionMode", "auto"),
                        snowId = obj.optString("snowId", "").takeIf { it.isNotBlank() },
                        deviceType = parsedType,
                        permissionProfile = normProfile,
                        transferPort = obj.optInt("transferPort", if (isParsedPhone) org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT else 8766),
                        relationship = obj.optString("relationship", "member").ifBlank { "member" },
                        networkId = obj.optString("networkId", "").takeIf { it.isNotBlank() }
                    )
                )
            }
        } catch (_: Exception) {}
        return deduplicateSavedDevices(list)
    }

    fun updateDeviceTrustTier(deviceId: String, tier: String) {
        val canonicalTier = normalizeTrustTier(tier)
        val current = _savedDevices.value.toMutableList()
        val idx = current.indexOfFirst { it.deviceId == deviceId }
        if (idx >= 0) {
            current[idx] = current[idx].copy(trustTier = canonicalTier)
            _savedDevices.value = current
            val prefsV2 = appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
            prefsV2.edit().putString("devices_json", serializeSavedDevices(current)).apply()
        }
    }

    fun updateDevicePermissionProfile(deviceId: String, profile: String) {
        val canonicalProfile = normalizeAccessProfile(profile)
        val current = _savedDevices.value.toMutableList()
        val idx = current.indexOfFirst { it.deviceId == deviceId }
        if (idx >= 0) {
            current[idx] = current[idx].copy(permissionProfile = canonicalProfile)
            _savedDevices.value = current
            val prefsV2 = appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
            prefsV2.edit().putString("devices_json", serializeSavedDevices(current)).apply()
        }
    }

    fun refreshTransportSnapshot(deviceId: String? = null) {
        val orch = activeTransportOrchestrator()
        val devList = if (deviceId != null) {
            _savedDevices.value.filter { it.deviceId == deviceId }
        } else {
            _savedDevices.value
        }
        val activeEp = _connectedEndpoint.value.orEmpty()
        val isAuthConn = isSessionTrulyConnected(_uiConnectionState.value, _authState.value)
        val authDevId = (_authState.value as? AuthState.Authenticated)?.peerDeviceId
        val nextMap = _transportSnapshots.value.toMutableMap()
        val relayVerifiedLive = serviceRef?.relayClient?.isSessionAndTunnelVerified() == true ||
            (isAuthConn && (activeEp.contains("relay") || activeEp.contains("tunnel")))
        val relayOn = isRemoteRelayEnabled() && relayVerifiedLive

        for (dev in devList) {
            val discPeer = _discoveredPeers.value.firstOrNull { it.deviceId.equals(dev.deviceId, ignoreCase = true) }
            if (discPeer != null) {
                val discRoute = org.snow.network.TransportClassifier.classifyRoute(host = discPeer.ipAddress)
                orch.registerDiscovered(dev.deviceId, discRoute, discPeer.ipAddress, discPeer.port, discPeer.transferPort)
            }
            val peerRelayTunnelUp = serviceRef?.relayClient?.isPeerTunnelEstablished(dev.deviceId) == true
            if (relayOn || peerRelayTunnelUp) {
                orch.markVerified(dev.deviceId, org.snow.network.TransportRoute.REMOTE_RELAY, host = "relay", port = 443, isActive = peerRelayTunnelUp)
            }
            val sess = _connectedPeerSessions.value.values.firstOrNull {
                it.deviceId.equals(dev.deviceId, ignoreCase = true)
            }
            if (sess != null) {
                val sessRoute = org.snow.network.TransportClassifier.classifyRoute(
                    transport = sess.transportKind,
                    host = sess.host,
                    mode = dev.connectionMode
                )
                orch.markVerified(
                    dev.deviceId,
                    sessRoute,
                    host = sess.host.ifBlank { dev.host },
                    port = sess.port.takeIf { it > 0 } ?: dev.port,
                    transferPort = sess.transferPort.takeIf { it > 0 } ?: dev.transferPort,
                    isActive = true
                )
            }
            if (isAuthConn && (authDevId == null || authDevId.equals(dev.deviceId, ignoreCase = true))) {
                val strippedEpHost = if (activeEp.contains(":") && activeEp.substringAfterLast(":").toIntOrNull() != null) {
                    activeEp.substringBeforeLast(":")
                } else {
                    activeEp
                }
                val epHost = strippedEpHost.ifBlank { dev.host }
                val activeRoute = org.snow.network.TransportClassifier.classifyRoute(host = epHost, mode = dev.connectionMode)
                orch.markVerified(dev.deviceId, activeRoute, host = epHost, port = dev.port, isActive = true)
            }
            val poolCli = serviceRef?.getConnectedPoolClient(dev.deviceId)
            if (poolCli != null) {
                val epHost = poolCli.currentTargetHost.ifBlank { dev.host }
                val activeRoute = org.snow.network.TransportClassifier.classifyRoute(host = epHost, mode = dev.connectionMode)
                orch.markVerified(dev.deviceId, activeRoute, host = epHost, port = poolCli.currentTargetPort, isActive = true)
            }
            nextMap[dev.deviceId] = orch.snapshotFor(dev.deviceId)
        }
        _transportSnapshots.value = nextMap
    }

    private suspend fun activateAndVerifyRemoteRelay(
        deviceId: String,
        mode: org.snow.network.TransportMode,
        orch: org.snow.network.TransportOrchestrator,
        reasonLabel: String
    ): Pair<Boolean, String> {
        val endpoint = getEffectiveRelayEndpointForHub()
        val validScheme = endpoint.startsWith("wss://") || endpoint.startsWith("ws://")
        if (endpoint.isBlank() || !validScheme) {
            val reason = "Remote relay endpoint is not configured or invalid."
            orch.markUnavailable(deviceId, org.snow.network.TransportRoute.REMOTE_RELAY, reason)
            _lastTransportError.value = reason
            refreshTransportSnapshot(deviceId)
            return false to reason
        }
        val verifier = relayActivationVerifierForTest
        val (verified, reason) = if (verifier != null) {
            verifier.invoke(endpoint, deviceId)
        } else {
            val svc = serviceRef
            if (svc == null) {
                false to "Connection service is offline; cannot verify Remote Relay."
            } else {
                svc.startRelayAndVerify(endpoint = endpoint, targetDeviceId = deviceId)
            }
        }
        if (!verified) {
            val err = reason.ifBlank { "Remote relay authentication or handshake failed." }
            orch.markUnavailable(deviceId, org.snow.network.TransportRoute.REMOTE_RELAY, err)
            _lastTransportError.value = err
            appendLog("WARN", TAG, "Remote Relay activation failed for $deviceId: $err")
            refreshTransportSnapshot(deviceId)
            return false to err
        }
        _lastTransportError.value = null
        val parsedUri = runCatching { java.net.URI(endpoint) }.getOrNull()
        val relayHost = parsedUri?.host?.takeIf { it.isNotBlank() } ?: "relay"
        val relayPort = parsedUri?.port?.takeIf { it in 1..65535 } ?: 443
        orch.markVerified(deviceId, org.snow.network.TransportRoute.REMOTE_RELAY, host = relayHost, port = relayPort, isActive = true)
        val (modeOk, modeMsg) = orch.setMode(deviceId, mode, reasonLabel)
        if (!modeOk) {
            _lastTransportError.value = modeMsg
            refreshTransportSnapshot(deviceId)
            return false to modeMsg
        }
        return true to "Remote relay authenticated and active"
    }

    suspend fun switchDeviceTransport(deviceId: String, requestedMode: String): Pair<Boolean, String> {
        val mode = org.snow.network.TransportMode.normalize(requestedMode)
            ?: return false to "Unsupported transport mode '$requestedMode'."
        val dev = _savedDevices.value.firstOrNull { it.deviceId == deviceId }
            ?: return false to "Device not found."

        val orch = activeTransportOrchestrator()
        refreshTransportSnapshot(deviceId)
        val svc = serviceRef
        val wsClient = svc?.client
        _lastTransportError.value = null

        if (mode.isSingleRouteOverride()) {
            val targetRoute = mode.targetRouteOrNull()!!
            orch.setSwitching(deviceId, true, "Verifying ${targetRoute.badge}")
            _transportSnapshots.value = _transportSnapshots.value.toMutableMap().apply {
                this[deviceId] = orch.snapshotFor(deviceId)
            }
            try {
                if (targetRoute == org.snow.network.TransportRoute.REMOTE_RELAY) {
                    val (ok, msg) = activateAndVerifyRemoteRelay(
                        deviceId = deviceId,
                        mode = mode,
                        orch = orch,
                        reasonLabel = "Manual switch to Remote"
                    )
                    if (!ok) {
                        return false to msg
                    }
                } else {
                    val candHost = when (targetRoute) {
                        org.snow.network.TransportRoute.USB -> "127.0.0.1"
                        org.snow.network.TransportRoute.HOTSPOT -> {
                            _discoveredPeers.value.firstOrNull {
                                it.deviceId.equals(deviceId, ignoreCase = true) &&
                                    org.snow.network.TransportClassifier.isHotspotHostOrHint(it.ipAddress)
                            }?.ipAddress
                                ?: dev.recentEndpoints.firstOrNull {
                                    org.snow.network.TransportClassifier.isHotspotHostOrHint(it.host)
                                }?.host
                                ?: dev.host.takeIf { org.snow.network.TransportClassifier.isHotspotHostOrHint(it) }
                                ?: ""
                        }
                        org.snow.network.TransportRoute.WIFI_LAN -> {
                            _discoveredPeers.value.firstOrNull {
                                it.deviceId.equals(deviceId, ignoreCase = true) &&
                                    org.snow.network.TransportClassifier.classifyRoute(host = it.ipAddress) == org.snow.network.TransportRoute.WIFI_LAN
                            }?.ipAddress
                                ?: dev.recentEndpoints.firstOrNull {
                                    org.snow.network.TransportClassifier.classifyRoute(host = it.host) == org.snow.network.TransportRoute.WIFI_LAN
                                }?.host
                                ?: dev.host.takeIf { org.snow.network.TransportClassifier.classifyRoute(host = it) == org.snow.network.TransportRoute.WIFI_LAN }
                                ?: ""
                        }
                        else -> ""
                    }
                    if (candHost.isBlank()) {
                        val reason = "No verified ${targetRoute.shortLabel} endpoint known."
                        orch.markUnavailable(deviceId, targetRoute, reason)
                        _lastTransportError.value = reason
                        return false to reason
                    }
                    if (wsClient == null) {
                        val reason = "Connection service is offline; cannot verify ${targetRoute.shortLabel}."
                        _lastTransportError.value = reason
                        return false to reason
                    }
                    val probeRes = wsClient.probeAndPromoteEndpoint(
                        newHost = candHost,
                        newPort = dev.port,
                        targetDeviceId = deviceId,
                        timeoutMs = 2_500L,
                        verifyPing = true
                    )
                    if (!probeRes.promoted) {
                        val reason = probeRes.error ?: "Verification failed for ${targetRoute.shortLabel}."
                        orch.markUnavailable(deviceId, targetRoute, reason)
                        _lastTransportError.value = reason
                        return false to reason
                    }
                    orch.markVerified(deviceId, targetRoute, host = candHost, port = dev.port, isActive = true)
                    orch.setMode(deviceId, mode, "Manual switch to ${targetRoute.shortLabel}")
                }
            } finally {
                orch.setSwitching(deviceId, false)
            }
        } else if (mode == org.snow.network.TransportMode.REMOTE_ONLY) {
            orch.setSwitching(deviceId, true, "Verifying Remote • Uses Data")
            _transportSnapshots.value = _transportSnapshots.value.toMutableMap().apply {
                this[deviceId] = orch.snapshotFor(deviceId)
            }
            try {
                val (ok, msg) = activateAndVerifyRemoteRelay(
                    deviceId = deviceId,
                    mode = mode,
                    orch = orch,
                    reasonLabel = "Mode updated to remote_only"
                )
                if (!ok) {
                    return false to msg
                }
                updateRemoteRelayConfig(true, getEffectiveRelayEndpointForHub())
            } finally {
                orch.setSwitching(deviceId, false)
            }
        } else {
            val (ok, msg) = orch.setMode(deviceId, mode, "Mode updated to ${mode.wireName}")
            if (!ok) {
                _lastTransportError.value = msg
                refreshTransportSnapshot(deviceId)
                return false to msg
            }
            if (mode == org.snow.network.TransportMode.LOCAL_ONLY) {
                svc?.stopRelay()
            } else if (mode == org.snow.network.TransportMode.AUTO && svc != null) {
                svc.promoteLocalRouteFromDiscoveryIfAvailable()
            }
        }

        val persistedWireMode = when (mode) {
            org.snow.network.TransportMode.REMOTE_ONLY,
            org.snow.network.TransportMode.REMOTE_RELAY -> "remote"
            org.snow.network.TransportMode.LOCAL_ONLY,
            org.snow.network.TransportMode.AUTO -> "auto"
            org.snow.network.TransportMode.WIFI_LAN -> "wifi"
            org.snow.network.TransportMode.USB -> "usb"
            org.snow.network.TransportMode.HOTSPOT -> "hotspot"
        }
        // Bilateral transport_mode_sync: notify peer over verified tunnel or direct WSS so BOTH pin/unpin together
        if (svc != null && relayActivationVerifierForTest == null) {
            runCatching {
                dispatchBidirectionalPeerAction(
                    targetDeviceId = deviceId,
                    action = "transport_mode_sync",
                    data = mapOf(
                        "device_id" to identity.deviceId,
                        "target_device_id" to deviceId,
                        "mode" to persistedWireMode
                    ),
                    timeoutMs = 3_000L
                )
            }
        }
        if (mode == org.snow.network.TransportMode.REMOTE_RELAY || mode == org.snow.network.TransportMode.REMOTE_ONLY) {
            svc?.disconnectLocalDirectWssForPeer(deviceId, "Switched to E2E Relay")
            orch.markVerified(
                deviceId = deviceId,
                route = org.snow.network.TransportRoute.REMOTE_RELAY,
                host = runCatching { java.net.URI(getEffectiveRelayEndpointForHub()).host }.getOrNull() ?: "relay",
                port = runCatching { java.net.URI(getEffectiveRelayEndpointForHub()).port }.getOrNull()?.takeIf { it > 0 } ?: 443,
                isActive = true
            )
            orch.setMode(deviceId, mode, "Pinned bilaterally to Remote • Uses Data")
        }

        val current = _savedDevices.value.toMutableList()
        val idx = current.indexOfFirst { it.deviceId == deviceId }
        if (idx >= 0) {
            current[idx] = current[idx].copy(connectionMode = persistedWireMode)
            _savedDevices.value = current
            val prefsV2 = appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
            prefsV2.edit().putString("devices_json", serializeSavedDevices(current)).apply()
        }
        refreshTransportSnapshot(deviceId)
        refreshUnifiedConnectedPeers()
        return true to "Switched to ${mode.wireName.uppercase()}"
    }

    fun updateDeviceConnectionMode(deviceId: String, mode: String) {
        val current = _savedDevices.value.toMutableList()
        val idx = current.indexOfFirst { it.deviceId == deviceId }
        if (idx >= 0) {
            current[idx] = current[idx].copy(connectionMode = mode)
            _savedDevices.value = current
            val prefsV2 = appContext.getSharedPreferences("snow_paired_devices_v2", Context.MODE_PRIVATE)
            prefsV2.edit().putString("devices_json", serializeSavedDevices(current)).apply()

            when (mode.trim().lowercase()) {
                "remote_only", "remote", "remote_relay" -> {
                    val endpoint = getEffectiveRelayEndpointForHub()
                    updateRemoteRelayConfig(true, endpoint)
                    serviceRef?.startRelay(endpoint)
                }
                "local_only", "auto" -> {
                    val endpoint = getEffectiveRelayEndpointForHub()
                    if (isRemoteRelayEnabled() && endpoint.isNotBlank()) {
                        serviceRef?.startRelay(endpoint)
                    }
                    serviceRef?.promoteLocalRouteFromDiscoveryIfAvailable()
                }
            }
            refreshTransportSnapshot(deviceId)
        }
    }

    // --- Telemetry & Status ---

    fun refreshPhoneTelemetry() {
        try {
            val intentFilter = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
            val batteryStatus = appContext.registerReceiver(null, intentFilter)
            if (batteryStatus != null) {
                val level = batteryStatus.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
                val scale = batteryStatus.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
                val status = batteryStatus.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
                val isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
                                status == BatteryManager.BATTERY_STATUS_FULL
                val tempTenths = batteryStatus.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1)
                val tempCelsius = if (tempTenths > 0) tempTenths / 10.0f else null

                val pct = if (level >= 0 && scale > 0) (level * 100) / scale else 0

                var ramTotal: Long? = null
                var ramAvail: Long? = null
                try {
                    val actManager = appContext.getSystemService(Context.ACTIVITY_SERVICE) as? android.app.ActivityManager
                    if (actManager != null) {
                        val memInfo = android.app.ActivityManager.MemoryInfo()
                        actManager.getMemoryInfo(memInfo)
                        ramTotal = memInfo.totalMem
                        ramAvail = memInfo.availMem
                    }
                } catch (_: Exception) {
                }

                var storageTotal: Long? = null
                var storageAvail: Long? = null
                try {
                    val stat = android.os.StatFs(android.os.Environment.getDataDirectory().path)
                    storageTotal = stat.totalBytes
                    storageAvail = stat.availableBytes
                } catch (_: Exception) {
                }

                _phoneTelemetry.value = PhoneTelemetry(
                    batteryPercent = pct,
                    isCharging = isCharging,
                    temperatureCelsius = tempCelsius,
                    isAvailable = true,
                    lastUpdated = System.currentTimeMillis(),
                    ramTotalBytes = ramTotal,
                    ramAvailableBytes = ramAvail,
                    storageTotalBytes = storageTotal,
                    storageAvailableBytes = storageAvail
                )
                return
            }
        } catch (e: Exception) {
            SafeLog.w(TAG, "Failed reading phone battery telemetry: ${e.message}")
        }
        _phoneTelemetry.value = PhoneTelemetry.UNAVAILABLE
    }

    fun queryPcStatus(onComplete: ((Boolean) -> Unit)? = null) {
        val peerCtx = resolveTargetPeerContext()
        val hasConn = _uiConnectionState.value == ConnectionState.CONNECTED || peerCtx != null
        if (!hasConn) {
            onComplete?.invoke(false)
            return
        }

        val sent = sendToActivePeerOrRelay("desktop_status", emptyMap(), peerCtx?.deviceId) { resp ->
            repoScope.launch {
                if (resp.isSuccess) {
                    val data = (resp.payload?.get("data") as? Map<*, *>) ?: resp.payload
                    val battery = data?.get("battery") as? Map<*, *>
                    val batteryPct = (battery?.get("percent") as? Number)?.toInt()
                    val charging = battery?.get("charging") as? Boolean
                    val os = (data?.get("os_name") as? String)?.takeIf { it.isNotBlank() }
                        ?: (data?.get("os") as? String)?.takeIf { it.isNotBlank() }
                        ?: (data?.get("platform") as? String)
                    val hostname = data?.get("hostname") as? String
                    val cpuPct = (data?.get("cpu_percent") as? Number)?.toDouble()
                    val memPct = (data?.get("memory_percent") as? Number)?.toDouble()

                    _pcTelemetry.value = PcTelemetry(
                        isConnected = true,
                        batteryPercent = batteryPct,
                        isCharging = charging,
                        hostname = hostname,
                        os = os,
                        cpuPercent = cpuPct,
                        memoryPercent = memPct,
                        isAvailable = true,
                        lastUpdated = System.currentTimeMillis()
                    )
                    appendLog("INFO", TAG, "PC telemetry updated: $hostname ($os)")
                    onComplete?.invoke(true)
                } else {
                    appendLog("WARN", TAG, "Failed querying PC status: ${resp.payload?.get("error") ?: resp.error?.message}")
                    onComplete?.invoke(false)
                }
            }
        }
        if (!sent) {
            onComplete?.invoke(false)
        }
    }

    // --- Quick Actions & Clipboard ---

    var activePermissionProfile: String
        get() {
            val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
            return serviceRef?.capabilityDispatcher?.activePermissionProfile
                ?: prefs.getString(
                    PREF_KEY_PERMISSION_PROFILE,
                    prefs.getString("active_permission_profile", "full_control")
                )
                ?: "full_control"
        }
        set(value) {
            val canonical = normalizeAccessProfile(value)
            serviceRef?.capabilityDispatcher?.activePermissionProfile = canonical
            val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
            prefs.edit()
                .putString(PREF_KEY_PERMISSION_PROFILE, canonical)
                .putString("active_permission_profile", canonical)
                .apply()
            _permissionProfileState.value = canonical
            if (canonical != "full_control") {
                stopScreenShare()
                closeIncomingViewer()
            }
            appendLog("INFO", TAG, "Active permission profile updated to $canonical")
        }

    fun setAccessProfile(profileKey: String) {
        activePermissionProfile = profileKey
    }

    fun ringLocalPhone(durationSeconds: Int = 5) {
        repoScope.launch {
            try {
                val ringer = RingerHandler(appContext)
                val res = ringer.ringPhone(durationSeconds)
                appendLog("INFO", TAG, "Triggered local phone ringer: ${res["status"]}")
            } catch (e: Exception) {
                appendLog("ERROR", TAG, "Local phone ringer error: ${e.message}")
            }
        }
    }

    fun ringPhone(durationSeconds: Int = 5) {
        ringLocalPhone(durationSeconds)
    }

    @JvmOverloads
    fun ringPeerPhone(
        durationSeconds: Int = 5,
        targetDeviceId: String? = null,
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        val peerCtx = resolveTargetPeerContext(targetDeviceId)
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            appendLog("WARN", TAG, "Cannot ring peer phone: not connected")
            onComplete?.invoke(false, "Not connected to peer.")
            return
        }
        repoScope.launch {
            try {
                val (_, err) = dispatchBidirectionalPeerAction(
                    targetDeviceId = peerCtx?.deviceId ?: targetDeviceId,
                    action = "ring_phone",
                    data = mapOf("duration_seconds" to durationSeconds)
                )
                val success = err == null
                appendLog("INFO", TAG, "Ring peer phone result: isSuccess=$success, err=$err")
                withContext(Dispatchers.Main) {
                    onComplete?.invoke(success, err)
                }
            } catch (e: Exception) {
                appendLog("ERROR", TAG, "Error ringing peer phone: ${e.message}")
                withContext(Dispatchers.Main) {
                    onComplete?.invoke(false, e.message)
                }
            }
        }
    }

    fun sendMediaKey(action: String, value: Int? = null, onComplete: ((Boolean, String?) -> Unit)? = null) {
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            appendLog("WARN", TAG, "Cannot send media key: not connected")
            onComplete?.invoke(false, "Not connected.")
            return
        }
        val canonical = when (action.trim().lowercase()) {
            "play", "pause", "play_pause", "toggle" -> "play_pause"
            "next", "next_track" -> "next"
            "prev", "previous", "previous_track" -> "previous"
            "volume_up", "vol_up" -> "volume_up"
            "volume_down", "vol_down" -> "volume_down"
            "volume", "volume_set" -> "volume_set"
            "mute", "unmute", "toggle_mute", "volume_mute" -> "volume_mute"
            "stop" -> "stop"
            else -> action.lowercase()
        }
        val dataPayload = mutableMapOf<String, Any>("action" to canonical)
        if (canonical == "volume_set" && value != null) {
            dataPayload["value"] = value.coerceIn(0, 100)
        }
        repoScope.launch {
            try {
                sendToActivePeerOrRelay(
                    action = "media_control",
                    data = dataPayload,
                    targetDeviceId = peerCtx?.deviceId
                ) { response ->
                    val success = response.isSuccess
                    val err = response.error?.message
                    appendLog("INFO", TAG, "Media control '$canonical' result: isSuccess=$success, err=$err")
                    onComplete?.invoke(success, err)
                }
            } catch (e: Exception) {
                appendLog("ERROR", TAG, "Error sending media key: ${e.message}")
                onComplete?.invoke(false, e.message)
            }
        }
    }

    fun shareLink(url: String?, text: String?, onComplete: ((Boolean, String?) -> Unit)? = null) {
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            appendLog("WARN", TAG, "Cannot share link: not connected")
            onComplete?.invoke(false, "Not connected.")
            return
        }
        if (url.isNullOrBlank() && text.isNullOrBlank()) {
            onComplete?.invoke(false, "Both URL and text cannot be empty.")
            return
        }
        repoScope.launch {
            try {
                val data = mutableMapOf<String, Any>()
                if (!url.isNullOrBlank()) data["url"] = url.trim()
                if (!text.isNullOrBlank()) data["text"] = text.trim()
                sendToActivePeerOrRelay(
                    action = "share_link",
                    data = data,
                    targetDeviceId = peerCtx?.deviceId
                ) { response ->
                    val success = response.isSuccess
                    val err = response.error?.message
                    appendLog("INFO", TAG, "Share link result: isSuccess=$success, err=$err")
                    onComplete?.invoke(success, err)
                }
            } catch (e: Exception) {
                appendLog("ERROR", TAG, "Error sharing link: ${e.message}")
                onComplete?.invoke(false, e.message)
            }
        }
    }

    fun triggerCameraCapture(onComplete: ((Boolean, String?) -> Unit)? = null) {
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            appendLog("WARN", TAG, "Cannot trigger camera: not connected")
            onComplete?.invoke(false, "Not connected.")
            return
        }
        repoScope.launch {
            try {
                sendToActivePeerOrRelay(
                    action = "camera_capture",
                    data = emptyMap(),
                    targetDeviceId = peerCtx?.deviceId
                ) { response ->
                    val success = response.isSuccess
                    val err = response.error?.message
                    appendLog("INFO", TAG, "Camera capture result: isSuccess=$success, err=$err")
                    onComplete?.invoke(success, err)
                }
            } catch (e: Exception) {
                appendLog("ERROR", TAG, "Error triggering camera capture: ${e.message}")
                onComplete?.invoke(false, e.message)
            }
        }
    }

    fun lockPc(onComplete: (Boolean, String?) -> Unit) {
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            onComplete(false, "Desktop not connected.")
            return
        }

        appendLog("INFO", TAG, "Requesting PC screen lock...")
        sendToActivePeerOrRelay("desktop_app_launch", mapOf("app_name" to "lock_screen"), peerCtx?.deviceId) { resp ->
            repoScope.launch {
                if (resp.isSuccess) {
                    appendLog("INFO", TAG, "PC screen locked successfully.")
                    onComplete(true, null)
                } else {
                    val err = resp.payload?.get("error") as? String ?: resp.error?.message ?: "Failed locking PC"
                    appendLog("ERROR", TAG, err)
                    onComplete(false, err)
                }
            }
        }
    }

    fun launchWindowsApp(appName: String, onComplete: (Boolean, String?) -> Unit) {
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            onComplete(false, "Desktop core is not connected.")
            return
        }

        val cleanName = appName.trim()
        if (cleanName.isEmpty()) {
            onComplete(false, "Application target cannot be empty.")
            return
        }

        appendLog("INFO", TAG, "Launching Windows application: $cleanName")
        sendToActivePeerOrRelay("desktop_app_launch", mapOf("app_name" to cleanName), peerCtx?.deviceId) { resp ->
            repoScope.launch {
                if (resp.isSuccess) {
                    appendLog("INFO", TAG, "Windows app launched successfully: $cleanName")
                    onComplete(true, null)
                } else {
                    val err = resp.payload?.get("error") as? String ?: resp.error?.message ?: "Failed launching application: $cleanName"
                    appendLog("ERROR", TAG, err)
                    onComplete(false, err)
                }
            }
        }
    }

    @JvmOverloads
    fun listPeerApps(
        targetDeviceId: String? = null,
        onResult: (List<Pair<String, String>>, String?) -> Unit
    ) {
        val targetCtx = resolveTargetPeerContext(targetDeviceId)
        val savedDev = (targetDeviceId?.let { id ->
            _savedDevices.value.firstOrNull { it.deviceId.equals(id, true) || (!it.snowId.isNullOrBlank() && it.snowId.equals(id, true)) }
        }) ?: activeSelectedDevice()
        val devType = resolveTargetDeviceType(savedDev, _uiConnectionState.value)
        if (devType == TargetDeviceType.NONE && targetCtx == null) {
            onResult(emptyList(), "Not connected to peer device.")
            return
        }
        val effectiveIsAndroid = devType == TargetDeviceType.ANDROID_PEER ||
            (targetCtx?.deviceType.equals("phone", true) || targetCtx?.deviceType.equals("android", true))
        val effectiveTargetId = targetCtx?.deviceId ?: savedDev?.deviceId ?: targetDeviceId

        if (!effectiveIsAndroid) {
            // Windows uses preset curated app launcher buttons; optionally probe desktop_app_list without failing
            repoScope.launch {
                val (resMap, _) = dispatchBidirectionalPeerAction(effectiveTargetId, "desktop_app_list", emptyMap())
                val rawApps = ((resMap?.get("data") as? Map<*, *>)?.get("apps") ?: resMap?.get("apps")) as? List<*>
                val parsed = rawApps?.mapNotNull { entry ->
                    val m = entry as? Map<*, *> ?: return@mapNotNull null
                    val label = (m["label"] as? String) ?: (m["app_name"] as? String) ?: (m["name"] as? String) ?: return@mapNotNull null
                    val pkg = (m["app_name"] as? String) ?: (m["package_name"] as? String) ?: label
                    label to pkg
                }.orEmpty()
                withContext(Dispatchers.Main) {
                    onResult(parsed, null)
                }
            }
            return
        }

        repoScope.launch {
            val (resMap, err) = dispatchBidirectionalPeerAction(
                targetDeviceId = effectiveTargetId,
                action = "list_apps",
                data = mapOf("limit" to 100)
            )
            if (err != null || resMap == null) {
                withContext(Dispatchers.Main) {
                    onResult(emptyList(), err ?: "Failed listing peer apps.")
                }
                return@launch
            }
            val container = (resMap["data"] as? Map<*, *>) ?: resMap
            val rawApps = container["apps"] as? List<*> ?: emptyList<Any>()
            val apps = rawApps.mapNotNull { entry ->
                val m = entry as? Map<*, *> ?: return@mapNotNull null
                val pkg = (m["package_name"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                val label = ((m["label"] as? String) ?: (m["app_name"] as? String) ?: (m["name"] as? String))?.trim()?.takeIf { it.isNotBlank() } ?: pkg
                label to pkg
            }
            withContext(Dispatchers.Main) {
                onResult(apps, null)
            }
        }
    }

    @JvmOverloads
    fun launchPeerApp(
        target: String,
        targetDeviceId: String? = null,
        onComplete: (Boolean, String?) -> Unit
    ) {
        val cleanTarget = target.trim()
        if (cleanTarget.isEmpty()) {
            onComplete(false, "Application target cannot be empty.")
            return
        }
        val targetCtx = resolveTargetPeerContext(targetDeviceId)
        val savedDev = (targetDeviceId?.let { id ->
            _savedDevices.value.firstOrNull { it.deviceId.equals(id, true) || (!it.snowId.isNullOrBlank() && it.snowId.equals(id, true)) }
        }) ?: activeSelectedDevice()
        val devType = resolveTargetDeviceType(savedDev, _uiConnectionState.value)
        if (devType == TargetDeviceType.NONE && targetCtx == null) {
            onComplete(false, "Not connected to peer device.")
            return
        }
        val effectiveIsAndroid = devType == TargetDeviceType.ANDROID_PEER ||
            (targetCtx?.deviceType.equals("phone", true) || targetCtx?.deviceType.equals("android", true))
        val effectiveTargetId = targetCtx?.deviceId ?: savedDev?.deviceId ?: targetDeviceId

        val (action, payload) = if (effectiveIsAndroid) {
            "launch_app" to mapOf("package_name" to cleanTarget, "principal" to "OWNER_MANUAL")
        } else {
            "desktop_app_launch" to mapOf("app_name" to cleanTarget)
        }
        repoScope.launch {
            val (resMap, err) = dispatchBidirectionalPeerAction(effectiveTargetId, action, payload)
            val dataMap = (resMap?.get("data") as? Map<*, *>) ?: resMap
            val deliveryMode = (dataMap?.get("delivery_mode") as? String)?.trim()?.uppercase()
            val status = (dataMap?.get("status") as? String)?.trim()?.uppercase()
            val remoteMsg = (dataMap?.get("message") as? String)?.trim()?.takeIf { it.isNotBlank() }
            withContext(Dispatchers.Main) {
                if (err == null) {
                    when {
                        deliveryMode == "NOTIFICATION_TAP_REQUIRED" -> {
                            val notice = remoteMsg ?: "Tap the notification on peer phone to open $cleanTarget."
                            appendLog("INFO", TAG, "App launch notification sent for '$cleanTarget': $notice")
                            onComplete(true, notice)
                        }
                        status == "FOREGROUND_REQUIRED" -> {
                            val warnMsg = remoteMsg ?: "SNOW must be open in the foreground on peer phone to launch $cleanTarget."
                            appendLog("WARNING", TAG, warnMsg)
                            onComplete(false, warnMsg)
                        }
                        else -> {
                            appendLog("INFO", TAG, "Launched '$cleanTarget' on peer [${effectiveTargetId ?: "active"}]")
                            onComplete(true, remoteMsg)
                        }
                    }
                } else {
                    appendLog("ERROR", TAG, err)
                    onComplete(false, err)
                }
            }
        }
    }

    @JvmOverloads
    fun sendPeerMediaCommand(
        action: String,
        targetDeviceId: String? = null,
        onComplete: (Boolean, String?) -> Unit
    ) {
        val targetCtx = resolveTargetPeerContext(targetDeviceId)
        if (_uiConnectionState.value != ConnectionState.CONNECTED && targetCtx == null) {
            onComplete(false, "Not connected to peer device.")
            return
        }
        val canonical = when (action.trim().lowercase()) {
            "play", "pause", "play_pause", "toggle" -> "play_pause"
            "next", "next_track" -> "next"
            "prev", "previous", "previous_track" -> "previous"
            "volume_up", "vol_up" -> "volume_up"
            "volume_down", "vol_down" -> "volume_down"
            "mute", "unmute", "toggle_mute", "volume_mute" -> "volume_mute"
            "stop" -> "stop"
            else -> action.trim().lowercase()
        }
        if (canonical.isEmpty()) {
            onComplete(false, "Media action cannot be empty.")
            return
        }
        val effectiveTargetId = targetCtx?.deviceId ?: targetDeviceId
        repoScope.launch {
            val (_, err) = dispatchBidirectionalPeerAction(
                targetDeviceId = effectiveTargetId,
                action = "media_control",
                data = mapOf("action" to canonical)
            )
            withContext(Dispatchers.Main) {
                if (err == null) {
                    appendLog("INFO", TAG, "Sent media command '$canonical' to peer [${effectiveTargetId ?: "active"}]")
                    onComplete(true, null)
                } else {
                    onComplete(false, err)
                }
            }
        }
    }

    private var lastClipboardHash: String? = null
    private val imageClipboardLock = Any()
    @Volatile
    private var lastImageClipboardSha256: String? = null
    @Volatile
    private var lastImageClipboardCanonicalSha256: String? = null

    internal var canonicalDigestComputerOverrideForTest: ((File) -> String?)? = null

    internal fun computeCanonicalImageDigestForFile(file: File?): String? {
        if (file == null || !file.isFile || file.length() <= 0L) return null
        val override = canonicalDigestComputerOverrideForTest
        if (override != null) {
            return override.invoke(file)?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        }
        return org.snow.capabilities.CanonicalImageDigest.computeFromFile(file)
    }

    @JvmOverloads
    fun recordIncomingClipboardImageSha256(sha256: String?, canonicalSha256: String? = null) {
        val normSha = sha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        val normCanon = canonicalSha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        if (normSha == null && normCanon == null) return
        synchronized(imageClipboardLock) {
            if (normSha != null) {
                lastImageClipboardSha256 = normSha
                lastImageClipboardCanonicalSha256 = normCanon
            } else {
                lastImageClipboardCanonicalSha256 = normCanon
            }
        }
    }

    fun getLastImageClipboardSha256(): String? = synchronized(imageClipboardLock) {
        lastImageClipboardSha256
    }

    fun getLastImageClipboardCanonicalSha256(): String? = synchronized(imageClipboardLock) {
        lastImageClipboardCanonicalSha256
    }

    @JvmOverloads
    fun isDuplicateImageClipboard(sha256: String?, canonicalSha256: String? = null): Boolean {
        val normSha = sha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        val normCanon = canonicalSha256?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        if (normSha == null && normCanon == null) return false
        return synchronized(imageClipboardLock) {
            (normSha != null && lastImageClipboardSha256 == normSha) ||
                (normCanon != null && lastImageClipboardCanonicalSha256 == normCanon)
        }
    }

    fun resetImageClipboardEchoGuard() {
        synchronized(imageClipboardLock) {
            lastImageClipboardSha256 = null
            lastImageClipboardCanonicalSha256 = null
        }
    }

    fun isOwnFileProviderAuthority(scheme: String?, authority: String?): Boolean {
        val ownAuthority = "${appContext.packageName}.fileprovider"
        return scheme.equals("content", ignoreCase = true) && authority.equals(ownAuthority, ignoreCase = true)
    }

    fun isOwnFileProviderUriString(uriString: String?): Boolean {
        val clean = uriString?.trim() ?: return false
        val expectedPrefix = "content://${appContext.packageName}.fileprovider"
        return clean.equals(expectedPrefix, ignoreCase = true) ||
            clean.startsWith("$expectedPrefix/", ignoreCase = true) ||
            clean.startsWith("$expectedPrefix?", ignoreCase = true)
    }

    fun isOwnFileProviderUri(uri: Uri?): Boolean {
        if (uri == null) return false
        val scheme = try { uri.scheme } catch (_: Exception) { null }
        val authority = try { uri.authority } catch (_: Exception) { null }
        if (!scheme.isNullOrBlank() || !authority.isNullOrBlank()) {
            return isOwnFileProviderAuthority(scheme, authority)
        }
        return isOwnFileProviderUriString(try { uri.toString() } catch (_: Exception) { null })
    }

    private fun clipboardAckPrefs() =
        appContext.getSharedPreferences(PREFS_CLIPBOARD_ACK, Context.MODE_PRIVATE)

    fun getLastAckedClipboardSeq(): Long =
        clipboardAckPrefs().getLong(PREF_KEY_CLIP_LAST_ACKED_SEQ, 0L)

    fun hasCommittedClipboardEvent(eventId: String?): Boolean {
        val clean = eventId?.trim() ?: return false
        if (clean.isEmpty()) return false
        return clipboardAckPrefs().getString(PREF_KEY_CLIP_LAST_COMMITTED_EVENT, null) == clean
    }

    fun markCommittedClipboardEvent(eventId: String?, seq: Long) {
        val prefs = clipboardAckPrefs()
        val editor = prefs.edit()
        val clean = eventId?.trim()
        if (!clean.isNullOrEmpty()) {
            editor.putString(PREF_KEY_CLIP_LAST_COMMITTED_EVENT, clean)
        }
        val currentSeq = prefs.getLong(PREF_KEY_CLIP_LAST_COMMITTED_SEQ, 0L)
        if (seq > currentSeq) {
            editor.putLong(PREF_KEY_CLIP_LAST_COMMITTED_SEQ, seq)
        }
        editor.apply()
    }

    fun isSelfOriginClipboardEvent(originDeviceId: String?): Boolean {
        val clean = originDeviceId?.trim() ?: return false
        return clean.isNotEmpty() && clean == identity.deviceId.trim()
    }

    internal var clipboardAckObserverForTest: ((Long, String) -> Unit)? = null

    fun sendClipboardAck(
        seq: Long,
        eventId: String,
        clientOverride: org.snow.network.SnowWebSocketClient? = null
    ): Boolean {
        val cleanEventId = eventId.trim()
        if (seq <= 0L || cleanEventId.isEmpty()) {
            return false
        }
        val prefs = clipboardAckPrefs()
        val currentAcked = prefs.getLong(PREF_KEY_CLIP_LAST_ACKED_SEQ, 0L)
        if (seq > currentAcked) {
            prefs.edit().putLong(PREF_KEY_CLIP_LAST_ACKED_SEQ, seq).apply()
        }
        clipboardAckObserverForTest?.invoke(seq, cleanEventId)
        val client = clientOverride ?: serviceRef?.client ?: return (clipboardAckObserverForTest != null)
        client.sendRequest(
            "clipboard_ack",
            mapOf(
                "seq" to seq,
                "event_id" to cleanEventId,
                "last_acked_seq" to seq,
                "last_acked_event_id" to cleanEventId
            )
        ) { resp ->
            if (!resp.isSuccess) {
                SafeLog.w(TAG, "clipboard_ack rejected by host for seq=$seq: ${resp.error?.message}")
            }
        }
        return true
    }

    suspend fun handleIncomingClipboardFilePush(
        data: Map<String, Any?>,
        transferClient: FileTransferClient,
        serverHost: String,
        defaultTransferPort: Int = 8766,
        safManagerOverride: SafFolderManager? = null,
        clientOverride: org.snow.network.SnowWebSocketClient? = null,
        notifyUser: Boolean = true
    ): Result<List<String>> = withContext(Dispatchers.IO) {
        val originId = data["origin_device_id"] as? String
        if (isSelfOriginClipboardEvent(originId)) {
            return@withContext Result.success(emptyList())
        }
        val eventId = (data["event_id"] as? String)?.trim() ?: ""
        val seq = (data["seq"] as? Number)?.toLong() ?: 0L
        val rawFiles = data["files"]
        val parsed = validateIncomingFileBundlePayload(rawFiles).getOrElse { err ->
            return@withContext Result.failure(err)
        }
        return@withContext applyRemoteClipboardBundle(
            entries = parsed,
            transferClient = transferClient,
            serverHost = serverHost,
            defaultTransferPort = defaultTransferPort,
            eventId = eventId,
            seq = seq,
            safManagerOverride = safManagerOverride,
            clientOverride = clientOverride,
            notifyUser = notifyUser
        )
    }

    suspend fun applyRemoteClipboardBundle(
        entries: List<ClipboardFileEntryDto>,
        transferClient: FileTransferClient,
        serverHost: String,
        defaultTransferPort: Int = 8766,
        eventId: String = "",
        seq: Long = 0L,
        safManagerOverride: SafFolderManager? = null,
        clientOverride: org.snow.network.SnowWebSocketClient? = null,
        notifyUser: Boolean = true
    ): Result<List<String>> = withContext(Dispatchers.IO) {
        if (entries.isEmpty() || entries.size > MAX_CLIPBOARD_BUNDLE_FILES) {
            return@withContext Result.failure(IllegalArgumentException("Bundle must contain 1..5 files."))
        }
        if (serverHost.isBlank()) {
            return@withContext Result.failure(IllegalStateException("Desktop host is unknown."))
        }
        if (eventId.isNotBlank() && hasCommittedClipboardEvent(eventId)) {
            if (seq > 0L) {
                sendClipboardAck(seq, eventId, clientOverride)
            }
            return@withContext Result.success(emptyList())
        }

        val saf = safManagerOverride ?: safFolderManager
        val stagingDir = saf.getStagingDir()
        val stagedPairs = mutableListOf<Pair<File, String>>()
        var totalDownloadedBytes = 0L

        for ((idx, entry) in entries.withIndex()) {
            val transferId = entry.transferId?.takeIf { it.isNotBlank() }
                ?: return@withContext Result.failure(IllegalArgumentException("Missing transfer_id for ${entry.name}"))
            val safeName = try {
                org.snow.capabilities.ClipboardHandler.sanitizeClipboardFileName(entry.name)
            } catch (e: IllegalArgumentException) {
                return@withContext Result.failure(e)
            }
            val safePrefix = transferId.replace(Regex("[^A-Za-z0-9_-]"), "_")
            val stagedFile = File(stagingDir, "${safePrefix}_${idx}_$safeName")
            val dlRes = transferClient.downloadFile(
                serverHost = serverHost,
                transferPort = entry.transferPort.takeIf { it > 0 } ?: defaultTransferPort,
                transferId = transferId,
                destinationFile = stagedFile,
                expectedSha256 = entry.sha256
            )
            if (dlRes !is FileTransferClient.TransferResult.Success) {
                val errMsg = (dlRes as? FileTransferClient.TransferResult.Error)?.message
                    ?: "Failed downloading clipboard file '${safeName}'"
                return@withContext Result.failure(IllegalStateException(errMsg))
            }
            val actualLen = dlRes.file.length()
            if (actualLen > MAX_CLIPBOARD_FILE_BYTES) {
                dlRes.file.delete()
                return@withContext Result.failure(
                    IllegalStateException("Downloaded file '$safeName' exceeds 15 MiB limit.")
                )
            }
            totalDownloadedBytes += actualLen
            if (totalDownloadedBytes > MAX_CLIPBOARD_BUNDLE_BYTES) {
                dlRes.file.delete()
                return@withContext Result.failure(
                    IllegalStateException("Downloaded clipboard bundle exceeds 15 MiB limit.")
                )
            }
            stagedPairs.add(Pair(dlRes.file, safeName))
        }

        val commitRes = saf.commitVerifiedDownloadBatch(stagedPairs)
        if (commitRes.isFailure) {
            return@withContext commitRes
        }

        val savedNames = commitRes.getOrNull().orEmpty()
        markCommittedClipboardEvent(eventId, seq)
        if (notifyUser && savedNames.isNotEmpty()) {
            try {
                val label = if (savedNames.size == 1) {
                    "Saved ${savedNames[0]}"
                } else {
                    "Saved ${savedNames.size} files: ${savedNames.take(3).joinToString(", ")}"
                }
                val openIntent = Intent(appContext, org.snow.ui.MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                }
                org.snow.capabilities.ActionNotificationHelper.postActionNotification(
                    context = appContext,
                    title = "Clipboard Files Received",
                    content = label,
                    intent = openIntent,
                    isSilent = true
                )
            } catch (_: Exception) {}
        }
        if (seq > 0L && eventId.isNotBlank()) {
            sendClipboardAck(seq, eventId, clientOverride)
        }
        Result.success(savedNames)
    }

    fun recordIncomingClipboardText(text: String?) {
        if (!text.isNullOrEmpty()) {
            try {
                val md = java.security.MessageDigest.getInstance("SHA-256")
                lastClipboardHash = md.digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
            } catch (_: Exception) {}
        }
    }

    fun isDuplicateClipboard(text: String): Boolean {
        return try {
            val md = java.security.MessageDigest.getInstance("SHA-256")
            val hash = md.digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
            if (hash == lastClipboardHash) {
                true
            } else {
                lastClipboardHash = hash
                false
            }
        } catch (_: Exception) {
            false
        }
    }

    fun isConnectedAndAuthenticated(): Boolean {
        return _connectionState.value == ConnectionState.CONNECTED && _authState.value is AuthState.Authenticated
    }

    fun checkAndSyncForegroundClipboard() {
        org.snow.capabilities.ClipboardHandler.isAppInForeground = true
        org.snow.capabilities.ClipboardHandler.isUserIntentGranted = true

        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(PREF_KEY_INSTANT_SYNC, true)) return
        if (recomputeEffectiveUiConnectionState() != ConnectionState.CONNECTED) return

        try {
            val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
            val clip = cm.primaryClip ?: return
            if (clip.itemCount == 0) return

            val item = clip.getItemAt(0)
            val uri = item.uri
            if (isOwnFileProviderUri(uri)) {
                appendLog("DEBUG", TAG, "Skipping foreground clipboard sync for own FileProvider URI.")
                return
            }
            val clipDescriptionMime = clip.description?.let { desc ->
                (0 until desc.mimeTypeCount).map { desc.getMimeType(it) }.firstOrNull { it.startsWith("image/") }
            }
            val resolvedMime = clipDescriptionMime ?: uri?.let { appContext.contentResolver.getType(it) }
            val isImage = (resolvedMime?.startsWith("image/") == true) || (uri != null && (clipDescriptionMime != null || appContext.contentResolver.getType(uri)?.startsWith("image/") == true))

            if (isImage && uri != null) {
                // Image on clipboard (own FileProvider URI already excluded above; push checks raw + canonical SHA-256)
                pushCurrentClipboard(userInitiated = false) { success, _ ->
                    if (success) {
                        appendLog("INFO", TAG, "Auto-synced foreground image to PC clipboard.")
                    }
                }
                return
            }

            val text = item.text?.toString() ?: item.coerceToText(appContext)?.toString()
            if (!text.isNullOrBlank() && !isDuplicateClipboard(text)) {
                appendLog("INFO", TAG, "Auto-syncing foreground text to PC clipboard...")
                pushClipboard(text) { success, _ ->
                    if (success) {
                        appendLog("INFO", TAG, "Auto-synced text to PC clipboard: ${text.take(20)}...")
                    }
                }
            }
        } catch (e: Exception) {
            SafeLog.w(TAG, "Foreground clipboard check failed: ${e.message}")
        }
    }

    private var cachedWallpaperBitmap: android.graphics.Bitmap? = null
    private var cachedWallpaperBytes: ByteArray? = null
    private var cachedWallpaperEtag: String? = null

    fun invalidateWallpaperCache() {
        cachedWallpaperBytes = null
        cachedWallpaperEtag = null
        cachedWallpaperBitmap = null
        _desktopWallpaper.value = null
    }

    fun refreshDesktopWallpaper() {
        repoScope.launch {
            loadDesktopWallpaper()
        }
    }

    suspend fun loadDesktopWallpaper(): android.graphics.Bitmap? {
        val peerCtx = resolveTargetPeerContext()
        val clientHost = serviceRef?.client?.takeIf { it.connectionState.value == ConnectionState.CONNECTED }
            ?.currentTargetHost?.trim()?.takeIf { it.isNotBlank() }
        val targetHost = clientHost
            ?: peerCtx?.host?.trim()?.takeIf { it.isNotBlank() }
            ?: connectedHost.trim()
        val snap = peerCtx?.deviceId?.let { _transportSnapshots.value[it] }
        val isStrictlyRelay = targetHost.isBlank() ||
            DiscoveryManager.isRelayEndpoint(targetHost) ||
            (clientHost == null && (peerCtx?.transportKind == "relay" || snap?.activeRoute == org.snow.network.TransportRoute.REMOTE_RELAY))
        if (isStrictlyRelay || _connectionState.value != ConnectionState.CONNECTED) {
            return null
        }
        val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false) ?: return null
        val tPort = resolveActiveTransferPort(peerCtx?.deviceId ?: serviceRef?.client?.activeTargetDeviceId())
        return when (val result = transferClient.getDesktopWallpaper(targetHost, tPort, cachedWallpaperEtag)) {
            is FileTransferClient.WallpaperResult.Updated -> {
                cachedWallpaperBytes = result.bytes
                cachedWallpaperEtag = result.etag
                val bmp = android.graphics.BitmapFactory.decodeByteArray(result.bytes, 0, result.bytes.size)
                cachedWallpaperBitmap = bmp
                _desktopWallpaper.value = bmp
                bmp
            }
            is FileTransferClient.WallpaperResult.NotModified -> {
                (cachedWallpaperBitmap ?: cachedWallpaperBytes?.let {
                    val bmp = android.graphics.BitmapFactory.decodeByteArray(it, 0, it.size)
                    cachedWallpaperBitmap = bmp
                    bmp
                })?.also { _desktopWallpaper.value = it }
            }
            is FileTransferClient.WallpaperResult.Unavailable -> {
                invalidateWallpaperCache()
                null
            }
        }
    }

    @JvmOverloads
    fun uploadScreenshot(
        uri: Uri,
        displayName: String,
        size: Long,
        userInitiated: Boolean = false,
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        val client = serviceRef?.client
        val peerCtx = resolveTargetPeerContext()
        val targetHost = client?.currentTargetHost?.takeIf { it.isNotBlank() }
            ?: peerCtx?.host?.takeIf { it.isNotBlank() }
            ?: connectedHost
        val targetPort = resolveActiveTransferPort(peerCtx?.deviceId ?: client?.activeTargetDeviceId())
        val transferClient = if (isConnectedAndAuthenticated()) resolveOrCreateTransferClient(requireConnectedAuth = false) else (_fileTransferClient ?: serviceRef?.transferClient)

        if (client == null || !isConnectedAndAuthenticated() || transferClient == null) {
            onComplete?.invoke(false, "Desktop not connected or transfer client not ready.")
            return
        }

        repoScope.launch(Dispatchers.IO) {
            var toCleanup: File? = null
            try {
                val cacheDir = File(appContext.cacheDir, "screenshots")
                val stagedFile = SafeStagingManager.createStagedFile(cacheDir, displayName)
                toCleanup = stagedFile

                appContext.contentResolver.openInputStream(uri)?.use { input ->
                    stagedFile.outputStream().use { output ->
                        input.copyTo(output)
                    }
                }
                val actualSize = stagedFile.length()
                if (actualSize <= 0L) {
                    SafeStagingManager.cleanupStagedFile(stagedFile)
                    toCleanup = null
                    repoScope.launch(Dispatchers.Main) {
                        onComplete?.invoke(false, "Screenshot data unreadable or empty.")
                    }
                    return@launch
                }
                uploadStagedScreenshotFile(
                    stagedFile = stagedFile,
                    transferClient = transferClient,
                    targetHost = targetHost,
                    client = client,
                    userInitiated = userInitiated,
                    transferPort = targetPort,
                    onComplete = onComplete
                )
                toCleanup = null
            } catch (e: Exception) {
                repoScope.launch(Dispatchers.Main) {
                    appendLog("ERROR", TAG, "Screenshot upload exception: ${e.message}")
                    onComplete?.invoke(false, e.message)
                }
            } finally {
                SafeStagingManager.cleanupStagedFile(toCleanup)
            }
        }
    }

    internal suspend fun uploadStagedScreenshotFile(
        stagedFile: File,
        transferClient: FileTransferClient,
        targetHost: String,
        client: org.snow.network.SnowWebSocketClient,
        userInitiated: Boolean = false,
        transferPort: Int = resolveActiveTransferPort(client.activeTargetDeviceId()),
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        try {
            val safeName = stagedFile.name
            val actualSize = stagedFile.length()
            val localSha256 = FileTransferClient.computeSha256(stagedFile)
            val localCanonical = computeCanonicalImageDigestForFile(stagedFile)
            if (!userInitiated && isDuplicateImageClipboard(localSha256, localCanonical)) {
                appendLog("DEBUG", TAG, "Skipping duplicate screenshot upload (matches last synced raw/canonical SHA-256).")
                repoScope.launch(Dispatchers.Main) {
                    onComplete?.invoke(true, "Screenshot already synced")
                }
                return
            }

            appendLog("INFO", TAG, "Uploading screenshot '$safeName' ($actualSize bytes) to PC...")
            val upRes = transferClient.uploadFile(
                serverHost = targetHost,
                transferPort = transferPort,
                file = stagedFile
            )
            SafeStagingManager.cleanupStagedFile(stagedFile)

            val dispatchReq: (String, Map<String, Any?>, (org.snow.protocol.SnowMessage) -> Unit) -> Unit = { action, payload, cb ->
                val override = clipboardRequestDispatchOverrideForTest
                if (override != null) {
                    override.invoke(action, payload, cb)
                } else {
                    client.sendRequest(action, payload, cb)
                }
            }

            when (upRes) {
                is FileTransferClient.TransferResult.Success -> {
                    val reqPayload = buildMap<String, Any?> {
                        put("type", "image")
                        put("transfer_id", upRes.transferId)
                        put("sha256", upRes.sha256)
                        put("file_name", safeName)
                        if (!localCanonical.isNullOrBlank()) put("canonical_sha256", localCanonical)
                        if (userInitiated) put("user_initiated", true)
                    }
                    dispatchReq("desktop_clipboard_set", reqPayload) { resp ->
                        repoScope.launch(Dispatchers.Main) {
                            if (resp.isSuccess) {
                                recordIncomingClipboardImageSha256(upRes.sha256, localCanonical)
                                appendLog("INFO", TAG, "Screenshot synced to PC clipboard: $safeName")
                                try {
                                    Toast.makeText(appContext, "Screenshot synced to PC clipboard ❄️", Toast.LENGTH_SHORT).show()
                                } catch (_: Exception) {
                                }
                                onComplete?.invoke(true, safeName)
                            } else {
                                val err = resp.payload?.get("error") as? String ?: "Failed setting image on PC"
                                appendLog("WARN", TAG, "Failed setting screenshot on PC clipboard: $err")
                                onComplete?.invoke(false, err)
                            }
                        }
                    }
                }
                is FileTransferClient.TransferResult.Duplicate -> {
                    val reqPayload = buildMap<String, Any?> {
                        put("type", "image")
                        put("sha256", upRes.sha256)
                        put("file_name", safeName)
                        if (!localCanonical.isNullOrBlank()) put("canonical_sha256", localCanonical)
                        if (userInitiated) put("user_initiated", true)
                    }
                    dispatchReq("desktop_clipboard_set", reqPayload) { resp ->
                        repoScope.launch(Dispatchers.Main) {
                            if (resp.isSuccess) {
                                recordIncomingClipboardImageSha256(upRes.sha256, localCanonical)
                                appendLog("INFO", TAG, "Screenshot synced to PC clipboard: $safeName")
                                try {
                                    Toast.makeText(appContext, "Screenshot synced to PC clipboard ❄️", Toast.LENGTH_SHORT).show()
                                } catch (_: Exception) {
                                }
                                onComplete?.invoke(true, safeName)
                            } else {
                                val err = resp.payload?.get("error") as? String ?: "Failed setting image on PC"
                                appendLog("WARN", TAG, "Failed setting screenshot on PC clipboard: $err")
                                onComplete?.invoke(false, err)
                            }
                        }
                    }
                }
                is FileTransferClient.TransferResult.Error -> {
                    repoScope.launch(Dispatchers.Main) {
                        appendLog("ERROR", TAG, "Screenshot upload failed: ${upRes.message}")
                        onComplete?.invoke(false, upRes.message)
                    }
                }
            }
        } finally {
            SafeStagingManager.cleanupStagedFile(stagedFile)
        }
    }

    fun pushLatestRecentScreenshotIfAvailable(onComplete: (Boolean, String?) -> Unit) {
        val client = serviceRef?.client
        val targetHost = client?.currentTargetHost?.takeIf { it.isNotBlank() } ?: connectedHost
        val transferClient = if (isConnectedAndAuthenticated()) resolveOrCreateTransferClient(requireConnectedAuth = false) else (_fileTransferClient ?: serviceRef?.transferClient)

        if (client == null || !isConnectedAndAuthenticated() || transferClient == null) {
            onComplete(false, "Desktop not connected or transfer client not ready.")
            return
        }

        repoScope.launch(Dispatchers.IO) {
            try {
                val projection = arrayOf(
                    MediaStore.Images.Media._ID,
                    MediaStore.Images.Media.DISPLAY_NAME,
                    MediaStore.Images.Media.DATE_ADDED,
                    MediaStore.Images.Media.DATE_MODIFIED,
                    MediaStore.Images.Media.SIZE
                )
                val sortOrder = "${MediaStore.Images.Media.DATE_MODIFIED} DESC, ${MediaStore.Images.Media.DATE_ADDED} DESC"
                val cursor = appContext.contentResolver.query(
                    MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                    projection,
                    null,
                    null,
                    sortOrder
                )
                if (cursor == null || !cursor.moveToFirst()) {
                    cursor?.close()
                    repoScope.launch(Dispatchers.Main) { onComplete(false, "No screenshots found.") }
                    return@launch
                }
                var foundUri: Uri? = null
                var foundName: String? = null
                var foundSize: Long = 0L
                val nowSec = System.currentTimeMillis() / 1000L

                cursor.use { c ->
                    val idCol = c.getColumnIndexOrThrow(MediaStore.Images.Media._ID)
                    val nameCol = c.getColumnIndexOrThrow(MediaStore.Images.Media.DISPLAY_NAME)
                    val sizeCol = c.getColumnIndexOrThrow(MediaStore.Images.Media.SIZE)
                    val dateCol = c.getColumnIndexOrThrow(MediaStore.Images.Media.DATE_ADDED)

                    do {
                        val name = c.getString(nameCol) ?: ""
                        val size = c.getLong(sizeCol)
                        val date = c.getLong(dateCol)
                        val isRecent = (nowSec - date) <= 300 // within 5 minutes
                        val isScreenshot = name.contains("screenshot", ignoreCase = true) || name.startsWith("Screenshot_", ignoreCase = true)
                        if (size > 0L && (isScreenshot || isRecent)) {
                            val id = c.getLong(idCol)
                            foundUri = Uri.withAppendedPath(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id.toString())
                            foundName = name
                            foundSize = size
                            break
                        }
                    } while (c.moveToNext())
                }

                if (foundUri != null && foundName != null) {
                    uploadScreenshot(foundUri!!, foundName!!, foundSize, userInitiated = true, onComplete = onComplete)
                } else {
                    repoScope.launch(Dispatchers.Main) { onComplete(false, "No recent screenshot found.") }
                }
            } catch (e: Exception) {
                repoScope.launch(Dispatchers.Main) { onComplete(false, "Screenshot error: ${e.message}") }
            }
        }
    }

    fun setPendingScreenShareTargets(targetIds: List<String>) {
        _pendingScreenShareTargets.value = targetIds.filter { it.isNotBlank() }.distinct()
    }

    fun getEligibleScreenTargets(): List<ScreenShareTarget> {
        val sessions = _connectedPeerSessions.value
        val hasOutbound = isSessionTrulyConnected(_connectionState.value, _authState.value)
        if (!hasOutbound && sessions.isEmpty() && _uiConnectionState.value != ConnectionState.CONNECTED) {
            return emptyList()
        }
        val activeBadge = resolveTransportBadge(_connectedEndpoint.value)
        val targets = mutableListOf<ScreenShareTarget>()

        // 1. All currently connected sessions across outbound client, inbound peerHost, and verified relay
        sessions.values.forEach { sess ->
            val saved = _savedDevices.value.firstOrNull { it.deviceId.equals(sess.deviceId, ignoreCase = true) }
            val profile = normalizeAccessProfile(saved?.permissionProfile ?: activePermissionProfile)
            if (profile == "full_control" || saved == null) {
                val badge = if (sess.transportKind == "relay") {
                    "Remote • Uses Data"
                } else {
                    resolveTransportBadge(if (sess.port > 0 && sess.host.isNotBlank()) "${sess.host}:${sess.port}" else sess.host.ifBlank { activeBadge })
                }
                targets.add(
                    ScreenShareTarget(
                        deviceId = sess.deviceId,
                        deviceName = sess.deviceName,
                        platform = sess.deviceType,
                        routeBadge = badge
                    )
                )
            }
        }

        // 2. Fallback active outbound auth peer if not yet mirrored into sessions map
        val currentAuth = _authState.value as? AuthState.Authenticated
        val activePeerId = currentAuth?.peerDeviceId?.takeIf { it.isNotBlank() }
        if (hasOutbound && activePeerId != null &&
            activePermissionProfile.trim().lowercase() == "full_control" &&
            targets.none { it.deviceId.equals(activePeerId, ignoreCase = true) }
        ) {
            targets.add(
                ScreenShareTarget(
                    deviceId = activePeerId,
                    deviceName = currentAuth.peerDeviceName?.takeIf { it.isNotBlank() } ?: "Connected Host",
                    platform = currentAuth.peerDeviceType?.takeIf { it.isNotBlank() } ?: "windows",
                    routeBadge = activeBadge
                )
            )
        }

        // 3. Any additional paired Full-Control devices (can fan out directly by IP or via relay)
        _savedDevices.value.forEach { dev ->
            if (normalizeAccessProfile(dev.permissionProfile) == "full_control" &&
                targets.none { it.deviceId.equals(dev.deviceId, ignoreCase = true) }
            ) {
                val badge = resolveTransportBadge(if (dev.port > 0) "${dev.host}:${dev.port}" else dev.host)
                targets.add(
                    ScreenShareTarget(
                        deviceId = dev.deviceId,
                        deviceName = dev.deviceName,
                        platform = dev.deviceType,
                        routeBadge = badge
                    )
                )
            }
        }
        return targets
    }

    fun buildScreenTargetEndpoints(selectedTargetIds: List<String> = _pendingScreenShareTargets.value): List<ScreenTargetEndpoint> {
        val sessions = _connectedPeerSessions.value
        val desiredIds = selectedTargetIds.map { it.trim() }.filter { it.isNotBlank() }.distinct()
            .ifEmpty {
                sessions.keys.toList().ifEmpty {
                    listOfNotNull(activeSelectedDevice()?.deviceId)
                }
            }
        val activeRc = serviceRef?.relayClient?.takeIf { it.isSessionAndTunnelVerified() }

        return desiredIds.mapNotNull { targetId ->
            val sess = sessions.values.firstOrNull {
                it.deviceId.equals(targetId, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(targetId, ignoreCase = true))
            }
            val saved = _savedDevices.value.firstOrNull {
                it.deviceId.equals(targetId, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(targetId, ignoreCase = true))
            }
            val disc = _discoveredPeers.value.firstOrNull {
                it.deviceId.equals(targetId, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(targetId, ignoreCase = true))
            }

            val isPhone = sess?.deviceType.equals("phone", true) || sess?.deviceType.equals("android", true) ||
                saved?.isPhone == true ||
                disc?.deviceType.equals("phone", true) ||
                disc?.deviceType.equals("android", true)
            val port = sess?.transferPort?.takeIf { it > 0 }
                ?: saved?.transferPort?.takeIf { it > 0 }
                ?: disc?.transferPort?.takeIf { it > 0 }
                ?: if (isPhone) org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT else 8766

            val directHost = listOfNotNull(
                sess?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) },
                disc?.ipAddress?.takeIf { it.isNotBlank() },
                saved?.recentEndpoints?.firstOrNull { it.host.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it.host) }?.host,
                saved?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ).firstOrNull().orEmpty()

            val shouldUseRelay = sess?.transportKind == "relay" ||
                (saved?.connectionMode in setOf("remote", "remote_relay", "remote_only")) ||
                (directHost.isBlank() && activeRc != null && (
                    activeRc.targetPeerId.equals(targetId, ignoreCase = true) ||
                        activeRc.isPeerTunnelEstablished(targetId) ||
                        !activeRc.resolveExpectedPeerFingerprint(targetId).isNullOrBlank()
                    ))

            if (directHost.isBlank() && !shouldUseRelay) {
                null
            } else {
                ScreenTargetEndpoint(
                    deviceId = sess?.deviceId ?: saved?.deviceId ?: targetId,
                    host = directHost,
                    transferPort = port,
                    useRelay = shouldUseRelay
                )
            }
        }
    }

    fun selectIncomingSender(senderId: String) {
        if (_incomingScreenStreams.value.containsKey(senderId)) {
            _selectedIncomingSenderId.value = senderId
            ensureIncomingStreamPolling(active = true)
        }
    }

    internal fun pruneStaleRelayScreenStreams(nowMs: Long = screenClockMsProvider()): Boolean {
        val cur = _incomingScreenStreams.value
        if (cur.isEmpty()) return false
        var changed = false
        var hasRelayRemaining = false
        val kept = LinkedHashMap<String, IncomingScreenStream>(cur.size)
        for ((sid, stream) in cur) {
            val isRelay = stream.routeBadge.contains("Remote", ignoreCase = true) ||
                stream.senderPlatform.equals("remote", ignoreCase = true)
            if (isRelay && (nowMs - stream.timestampMs) > RELAY_SCREEN_STALE_MS) {
                changed = true
            } else {
                kept[sid] = stream
                if (isRelay) hasRelayRemaining = true
            }
        }
        if (changed) {
            _incomingScreenStreams.value = kept
            val chosen = _selectedIncomingSenderId.value
            if (chosen == null || !kept.containsKey(chosen)) {
                _selectedIncomingSenderId.value = kept.keys.firstOrNull()
            }
        }
        return hasRelayRemaining
    }

    private suspend fun collectAllIncomingScreenStreams(): Map<String, IncomingScreenStream> {
        val now = screenClockMsProvider()
        val relayStaleWindowMs = RELAY_SCREEN_STALE_MS
        val aggregated = LinkedHashMap<String, IncomingScreenStream>()

        // Preserve any non-stale Remote Relay streams received via E2E tunnel
        _incomingScreenStreams.value.values.forEach { existing ->
            if (existing.routeBadge.contains("Remote", ignoreCase = true) &&
                (now - existing.timestampMs) <= relayStaleWindowMs &&
                !existing.senderId.equals(identity.deviceId, ignoreCase = true)
            ) {
                aggregated[existing.senderId] = existing
            }
        }

        // Source 1: Local AndroidPeerHostServer / AndroidPeerMediaServer (:8769) for inbound Phone <-> Phone streams
        val localMedia = serviceRef?.peerHostManager?.getMediaServer()
        if (localMedia != null) {
            val localSenders = localMedia.getActiveSenders(requesterDeviceId = identity.deviceId, nowMs = now)
                .filter { !it.senderDeviceId.equals(identity.deviceId, ignoreCase = true) }
            for (slot in localSenders) {
                val latest = localMedia.getLatestFrame(slot.senderDeviceId, requesterDeviceId = identity.deviceId, nowMs = now)
                val frameBytes = latest?.frameBytes ?: slot.frameBytes
                if (frameBytes != null && frameBytes.isNotEmpty()) {
                    val peerSession = _connectedPeerSessions.value.values.firstOrNull {
                        it.deviceId.equals(slot.senderDeviceId, ignoreCase = true)
                    }
                    val badge = peerSession?.host?.takeIf { it.isNotBlank() }?.let { resolveTransportBadge(it) }
                        ?: "Wi-Fi • Zero Data"
                    aggregated[slot.senderDeviceId] = IncomingScreenStream(
                        senderId = slot.senderDeviceId,
                        senderName = slot.senderName.ifBlank { peerSession?.deviceName ?: slot.senderDeviceId },
                        senderPlatform = slot.senderPlatform.ifBlank { "android" },
                        sessionId = latest?.sessionId ?: slot.sessionId,
                        frameSeq = latest?.frameSeq ?: slot.frameSeq,
                        width = latest?.width ?: slot.width,
                        height = latest?.height ?: slot.height,
                        fps = latest?.fps ?: slot.fps,
                        routeBadge = badge,
                        timestampMs = latest?.timestampMs ?: slot.timestampMs,
                        frameBytes = frameBytes
                    )
                }
            }
        }

        // Source 2: All direct HTTPS endpoints (polled concurrently so one slow/dead endpoint never stalls others)
        val tc = resolveOrCreateTransferClient(requireConnectedAuth = false)
        if (tc != null) {
            val endpointPairs = LinkedHashMap<String, Int>()
            val outHost = serviceRef?.client?.takeIf { it.connectionState.value == ConnectionState.CONNECTED }
                ?.currentTargetHost?.trim()?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                ?: connectedHost.trim().takeIf {
                    _connectionState.value == ConnectionState.CONNECTED && it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it)
                }
            if (!outHost.isNullOrBlank()) {
                val outDevId = serviceRef?.client?.activeTargetDeviceId()
                endpointPairs[outHost] = resolveActiveTransferPort(outDevId)
            }
            _connectedPeerSessions.value.values.forEach { sess ->
                val cleanHost = sess.host.trim()
                if (sess.transportKind != "relay" && cleanHost.isNotBlank() && !DiscoveryManager.isRelayEndpoint(cleanHost)) {
                    val port = sess.transferPort.takeIf { it in 1..65535 } ?: resolveActiveTransferPort(sess.deviceId)
                    endpointPairs.putIfAbsent(cleanHost, port)
                }
            }
            val polledLists = coroutineScope {
                endpointPairs.entries.map { (host, port) ->
                    async(Dispatchers.IO) {
                        val endpointStreams = mutableListOf<IncomingScreenStream>()
                        val senders = try {
                            tc.getScreenSenders(host, port)
                                .filter { !it.senderDeviceId.equals(identity.deviceId, ignoreCase = true) }
                        } catch (_: Exception) {
                            emptyList()
                        }
                        for (info in senders) {
                            val sid = info.senderDeviceId
                            val frame = try {
                                tc.getScreenFrame(host, port, sid)
                            } catch (_: Exception) {
                                null
                            }
                            if (frame != null && frame.bytes.isNotEmpty()) {
                                val prev = _incomingScreenStreams.value[sid]
                                val finalBytes = if (prev != null && prev.sessionId == frame.sessionId && frame.frameSeq < prev.frameSeq) {
                                    prev.frameBytes
                                } else {
                                    frame.bytes
                                }
                                val badge = info.routeBadge?.takeIf { it.isNotBlank() }
                                    ?: resolveTransportBadge("$host:$port")
                                endpointStreams.add(
                                    IncomingScreenStream(
                                        senderId = sid,
                                        senderName = frame.senderName.ifBlank { info.senderName.ifBlank { sid } },
                                        senderPlatform = info.senderPlatform.ifBlank { if (port == 8769) "android" else "windows" },
                                        sessionId = frame.sessionId,
                                        frameSeq = frame.frameSeq,
                                        width = info.frameWidth,
                                        height = info.frameHeight,
                                        fps = info.fps,
                                        routeBadge = badge,
                                        timestampMs = now,
                                        frameBytes = finalBytes
                                    )
                                )
                            }
                        }
                        endpointStreams
                    }
                }.awaitAll()
            }
            polledLists.forEach { list ->
                list.forEach { stream ->
                    aggregated[stream.senderId] = stream
                }
            }
        }
        return aggregated
    }

    fun refreshIncomingStreamsOnce() {
        if (activePermissionProfile.trim().lowercase() != "full_control") return
        val hasAnySource = recomputeEffectiveUiConnectionState() == ConnectionState.CONNECTED ||
            serviceRef?.peerHostManager?.getMediaServer() != null ||
            serviceRef?.relayClient?.isSessionAndTunnelVerified() == true ||
            _connectedPeerSessions.value.isNotEmpty() ||
            _incomingScreenStreams.value.isNotEmpty()
        if (!hasAnySource) return

        repoScope.launch(Dispatchers.IO) {
            val collected = collectAllIncomingScreenStreams()
            _incomingScreenStreams.value = collected
            if (collected.isEmpty()) {
                _selectedIncomingSenderId.value = null
            } else {
                val chosen = _selectedIncomingSenderId.value?.takeIf { collected.containsKey(it) }
                    ?: collected.keys.first()
                _selectedIncomingSenderId.value = chosen
                ensureIncomingStreamPolling(active = true)
            }
        }
    }

    fun ensureIncomingStreamPolling(active: Boolean) {
        if (!active) {
            incomingStreamPollJob?.cancel()
            incomingStreamPollJob = null
            return
        }
        if (incomingStreamPollJob?.isActive == true) return
        incomingStreamPollJob = repoScope.launch(Dispatchers.IO) {
            var emptyPolls = 0
            while (kotlinx.coroutines.currentCoroutineContext()[Job]?.isActive == true) {
                val hasAnySource = recomputeEffectiveUiConnectionState() == ConnectionState.CONNECTED ||
                    serviceRef?.peerHostManager?.getMediaServer() != null ||
                    serviceRef?.relayClient?.isSessionAndTunnelVerified() == true ||
                    _connectedPeerSessions.value.isNotEmpty() ||
                    _incomingScreenStreams.value.isNotEmpty()
                if (!hasAnySource) {
                    _incomingScreenStreams.value = emptyMap()
                    _selectedIncomingSenderId.value = null
                    break
                }
                val collected = collectAllIncomingScreenStreams()
                _incomingScreenStreams.value = collected
                if (collected.isEmpty()) {
                    _selectedIncomingSenderId.value = null
                    emptyPolls++
                    if (emptyPolls >= 5) {
                        break
                    }
                    kotlinx.coroutines.delay(500L)
                } else {
                    emptyPolls = 0
                    val chosen = _selectedIncomingSenderId.value?.takeIf { collected.containsKey(it) }
                        ?: collected.keys.first()
                    _selectedIncomingSenderId.value = chosen
                    val activeBadge = collected[chosen]?.routeBadge.orEmpty()
                    val pollDelayMs = if (activeBadge.contains("Remote", ignoreCase = true)) 200L else 65L
                    kotlinx.coroutines.delay(pollDelayMs)
                }
            }
        }
    }

    fun closeIncomingViewer() {
        ensureIncomingStreamPolling(active = false)
        relayScreenExpiryJob?.cancel()
        relayScreenExpiryJob = null
        val tc = resolveOrCreateTransferClient(requireConnectedAuth = false)
        if (tc != null) {
            val endpoints = LinkedHashSet<Pair<String, Int>>()
            val outHost = serviceRef?.client?.takeIf { it.connectionState.value == ConnectionState.CONNECTED }
                ?.currentTargetHost?.trim()?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                ?: connectedHost.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            if (!outHost.isNullOrBlank()) {
                endpoints.add(outHost to resolveActiveTransferPort(serviceRef?.client?.activeTargetDeviceId()))
            }
            _connectedPeerSessions.value.values.forEach { s ->
                val h = s.host.trim()
                if (s.transportKind != "relay" && h.isNotBlank() && !DiscoveryManager.isRelayEndpoint(h)) {
                    val p = s.transferPort.takeIf { it in 1..65535 } ?: resolveActiveTransferPort(s.deviceId)
                    endpoints.add(h to p)
                }
            }
            if (endpoints.isNotEmpty()) {
                repoScope.launch(Dispatchers.IO) {
                    endpoints.forEach { (h, p) ->
                        try { tc.postScreenSubscribe(h, p, subscribe = false) } catch (_: Exception) {}
                    }
                }
            }
        }
        _incomingScreenStreams.value = emptyMap()
        _selectedIncomingSenderId.value = null
    }

    fun onScreenStreamEvent(data: Map<String, Any?>) {
        if (activePermissionProfile.trim().lowercase() != "full_control") {
            closeIncomingViewer()
            return
        }
        val eventType = (data["event_type"] as? String)?.trim()?.uppercase().orEmpty()
        val senderId = (data["sender_device_id"] as? String)?.trim().orEmpty()
        if (eventType == "STREAM_STOPPED" || eventType == "REVOKED") {
            if (senderId.isBlank()) {
                closeIncomingViewer()
            } else {
                val updated = _incomingScreenStreams.value.toMutableMap()
                updated.remove(senderId)
                _incomingScreenStreams.value = updated
                if (_selectedIncomingSenderId.value == senderId) {
                    _selectedIncomingSenderId.value = updated.keys.firstOrNull()
                }
                if (updated.isEmpty()) {
                    ensureIncomingStreamPolling(active = false)
                }
            }
            return
        }
        if (eventType == "STREAM_AVAILABLE" && senderId.isNotBlank() && senderId != identity.deviceId) {
            _selectedIncomingSenderId.value = _selectedIncomingSenderId.value ?: senderId
            val senderSess = _connectedPeerSessions.value.values.firstOrNull {
                it.deviceId.equals(senderId, ignoreCase = true)
            }
            val host = senderSess?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                ?: serviceRef?.client?.currentTargetHost?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                ?: connectedHost.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                ?: ""
            val tc = resolveOrCreateTransferClient(requireConnectedAuth = false)
            if (host.isNotBlank() && tc != null) {
                val port = senderSess?.transferPort?.takeIf { it in 1..65535 } ?: resolveActiveTransferPort(senderId)
                repoScope.launch(Dispatchers.IO) {
                    tc.postScreenSubscribe(host, port, subscribe = true)
                }
            }
            refreshIncomingStreamsOnce()
            ensureIncomingStreamPolling(active = true)
        }
    }

    fun onIncomingRelayScreenFrame(sourceId: String, meta: Map<String, Any?>, jpegBytes: ByteArray) {
        if (activePermissionProfile.trim().lowercase() != "full_control") return
        val senderId = (meta["sender_device_id"] as? String)?.ifBlank { sourceId } ?: sourceId
        val sessionId = (meta["session_id"] as? String) ?: ""
        val seq = (meta["frame_seq"] as? Number)?.toLong() ?: 0L
        val existing = _incomingScreenStreams.value[senderId]
        if (existing != null && existing.sessionId == sessionId && seq > 0 && seq < existing.frameSeq) {
            return // Ignore stale frame on relay
        }
        val stream = IncomingScreenStream(
            senderId = senderId,
            senderName = (meta["sender_name"] as? String) ?: senderId,
            senderPlatform = (meta["sender_platform"] as? String) ?: "remote",
            sessionId = sessionId,
            frameSeq = seq,
            width = (meta["frame_width"] as? Number)?.toInt() ?: 0,
            height = (meta["frame_height"] as? Number)?.toInt() ?: 0,
            fps = (meta["fps"] as? Number)?.toFloat() ?: 4.0f,
            routeBadge = (meta["route_badge"] as? String)?.ifBlank { "Remote • Uses Data" } ?: "Remote • Uses Data",
            timestampMs = screenClockMsProvider(),
            frameBytes = jpegBytes
        )
        val updated = _incomingScreenStreams.value.toMutableMap()
        updated[senderId] = stream
        _incomingScreenStreams.value = updated
        if (_selectedIncomingSenderId.value == null) {
            _selectedIncomingSenderId.value = senderId
        }
        if (relayScreenExpiryJob?.isActive != true) {
            relayScreenExpiryJob = repoScope.launch(Dispatchers.IO) {
                while (isActive) {
                    delay(1_000L)
                    if (!pruneStaleRelayScreenStreams()) {
                        break
                    }
                }
            }
        }
    }

    /**
     * Start live screen streaming session via foreground service.
     */
    @JvmOverloads
    fun startScreenShare(
        resultCode: Int,
        data: Intent,
        targetIds: List<String> = _pendingScreenShareTargets.value,
        qualityProfile: org.snow.capabilities.ScreenQualityProfile = _selectedScreenQuality.value
    ) {
        SnowForegroundService.startScreenShare(appContext, resultCode, data, targetIds, qualityProfile.key)
    }

    /**
     * Stop live screen streaming session via foreground service.
     */
    fun stopScreenShare() {
        SnowForegroundService.stopScreenShare(appContext)
    }

    fun setCameraCapturing() {
        _cameraDelivery.value = CameraDeliveryInfo(status = CameraDeliveryStatus.CAPTURING)
    }

    /**
     * Upload staged camera photo to connected desktop PC via authenticated HTTPS.
     */
    fun uploadCameraPhoto(onComplete: (Boolean, String?) -> Unit) {
        val client = serviceRef?.client
        val targetHost = client?.currentTargetHost?.takeIf { it.isNotBlank() } ?: connectedHost
        val transferClient = if (isConnectedAndAuthenticated()) resolveOrCreateTransferClient(requireConnectedAuth = false) else (_fileTransferClient ?: serviceRef?.transferClient)

        if (client == null || !isConnectedAndAuthenticated() || transferClient == null) {
            val err = "Desktop not connected or transfer client not ready."
            _cameraDelivery.value = CameraDeliveryInfo(status = CameraDeliveryStatus.FAILED, error = err)
            onComplete(false, err)
            return
        }

        _cameraDelivery.value = CameraDeliveryInfo(status = CameraDeliveryStatus.UPLOADING)
        val handler = CameraCaptureHandler(appContext) { transferClient }
        repoScope.launch(Dispatchers.IO) {
            try {
                val res = handler.capturePhoto(targetHost, 8766)
                val success = res["success"] as? Boolean ?: false
                if (success) {
                    val fileName = res["file_name"] as? String ?: "photo.jpg"
                    val sizeBytes = (res["size_bytes"] as? Number)?.toLong() ?: 0L
                    val sha256 = res["sha256"] as? String ?: ""
                    // Notify desktop via WSS control plane
                    client.sendRequest(
                        action = "camera_photo_delivered",
                        data = mapOf(
                            "file_name" to fileName,
                            "size_bytes" to sizeBytes,
                            "sha256" to sha256,
                            "timestamp" to System.currentTimeMillis()
                        )
                    ) { _ -> }
                    _cameraDelivery.value = CameraDeliveryInfo(
                        status = CameraDeliveryStatus.DELIVERED,
                        fileName = fileName
                    )
                    repoScope.launch(Dispatchers.Main) {
                        onComplete(true, fileName)
                    }
                } else {
                    val err = res["error"] as? String ?: "Camera upload failed"
                    _cameraDelivery.value = CameraDeliveryInfo(
                        status = CameraDeliveryStatus.FAILED,
                        error = err
                    )
                    repoScope.launch(Dispatchers.Main) {
                        onComplete(false, err)
                    }
                }
            } catch (e: Exception) {
                val err = e.message ?: "Camera upload error"
                _cameraDelivery.value = CameraDeliveryInfo(
                    status = CameraDeliveryStatus.FAILED,
                    error = err
                )
                repoScope.launch(Dispatchers.Main) {
                    onComplete(false, err)
                }
            }
        }
    }

    fun retryCameraUpload(onComplete: (Boolean, String?) -> Unit) {
        CameraCaptureHandler.isUserInteractionActive = true
        uploadCameraPhoto(onComplete)
    }

    fun dismissCameraDelivery() {
        CameraCaptureHandler.isUserInteractionActive = false
        CameraCaptureHandler.stagedPhotoFile?.let { staged ->
            try {
                if (staged.exists()) staged.delete()
            } catch (_: Exception) {}
        }
        CameraCaptureHandler.stagedPhotoFile = null
        _cameraDelivery.value = CameraDeliveryInfo(status = CameraDeliveryStatus.IDLE)
    }

    fun setCameraFailed(errorMessage: String) {
        CameraCaptureHandler.isUserInteractionActive = false
        _cameraDelivery.value = CameraDeliveryInfo(status = CameraDeliveryStatus.FAILED, error = errorMessage)
    }

    fun toggleInstantClipboardSync(enabled: Boolean, onComplete: ((Boolean) -> Unit)? = null) {
        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(PREF_KEY_INSTANT_SYNC, enabled).apply()
        val client = serviceRef?.client
        if (client == null || _connectionState.value != ConnectionState.CONNECTED) {
            onComplete?.invoke(false)
            return
        }
        client.sendRequest("desktop_clipboard_sync_toggle", mapOf("enabled" to enabled)) { resp ->
            onComplete?.invoke(resp.isSuccess)
        }
    }

    fun isRemoteRelayEnabled(): Boolean {
        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        return prefs.getBoolean(PREF_KEY_REMOTE_RELAY_ENABLED, true)
    }

    fun setRemoteRelayEnabled(enabled: Boolean) {
        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(PREF_KEY_REMOTE_RELAY_ENABLED, enabled).apply()
    }

    fun getRemoteRelayEndpoint(): String {
        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        return prefs.getString(PREF_KEY_REMOTE_RELAY_ENDPOINT, "")?.trim().orEmpty()
    }

    /**
     * Resolve effective WSS relay URL, defaulting to built-in Render Hub when no custom endpoint is set.
     */
    fun getEffectiveRelayEndpointForHub(): String {
        val custom = getRemoteRelayEndpoint()
        if (custom.isNotBlank()) {
            return normalizeRelayUrl(custom)
        }
        return normalizeRelayUrl(getDefaultHubUrl())
    }

    /**
     * Resolve Default Hub HTTP(S) base URL with deterministic precedence:
     * 1. Persisted user setting (`default_hub_url` or legacy `remote_relay_endpoint`).
     * 2. Explicit environment / override value when supplied.
     * 3. Built-in default Render Hub (`https://snow-relay.onrender.com`).
     * Never overwrites a user's existing custom hub configuration.
     */
    fun getDefaultHubUrl(envOverride: String? = null, allowDevLoopback: Boolean = false): String {
        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        val persistedHub = prefs.getString("default_hub_url", null)?.trim().orEmpty()
        val persistedRelay = prefs.getString(PREF_KEY_REMOTE_RELAY_ENDPOINT, null)?.trim().orEmpty()
        val candidates = listOf(
            persistedHub,
            persistedRelay
                .replace("wss://", "https://")
                .replace("ws://", "http://")
                .removeSuffix("/v1/tunnel")
                .trimEnd('/'),
            envOverride?.trim().orEmpty()
        )
        for (raw in candidates) {
            if (raw.isNotEmpty()) {
                try {
                    return validateHubUrl(raw, allowDevLoopback = allowDevLoopback)
                } catch (_: Exception) {
                }
            }
        }
        return DEFAULT_BUILTIN_HUB_URL
    }

    fun setDefaultHubUrl(hubUrl: String, allowDevLoopback: Boolean = false): String {
        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        val clean = hubUrl.trim()
        if (clean.isEmpty()) {
            prefs.edit().remove("default_hub_url").apply()
            return getDefaultHubUrl(allowDevLoopback = allowDevLoopback)
        }
        val validated = validateHubUrl(clean, allowDevLoopback = allowDevLoopback)
        prefs.edit().putString("default_hub_url", validated).apply()
        return validated
    }

    /**
     * Join an active Render Hub rendezvous session for unpaired remote onboarding
     * (never auto-pairs: returns scoped bootstrap material so TLS pinning + E2E verification can run).
     */
    internal var customRendezvousTunnelPairerForTest: ((Map<String, Any?>, String?, String?, (Boolean, String?) -> Unit) -> Unit)? = null

    fun joinRendezvousOnboarding(
        snowId: String? = null,
        pin: String? = null,
        handshakeToken: String? = null,
        federationCode: String? = null,
        allowDevLoopback: Boolean = false,
        rendezvousId: String? = null,
        hubUrlOverride: String? = null,
        onComplete: (Boolean, Map<String, Any?>?, String?) -> Unit
    ) {
        joinRendezvousOnboardingInternal(
            snowId = snowId,
            pin = pin,
            handshakeToken = handshakeToken,
            federationCode = federationCode,
            allowDevLoopback = allowDevLoopback,
            rendezvousId = rendezvousId,
            hubUrlOverride = hubUrlOverride
        ) { ok, map, err, _, _ ->
            onComplete(ok, map, err)
        }
    }

    private fun joinRendezvousOnboardingInternal(
        snowId: String? = null,
        pin: String? = null,
        handshakeToken: String? = null,
        federationCode: String? = null,
        allowDevLoopback: Boolean = false,
        rendezvousId: String? = null,
        hubUrlOverride: String? = null,
        onComplete: (Boolean, Map<String, Any?>?, String?, Int, Int?) -> Unit
    ) {
        val hubBase = try {
            val rawHub = hubUrlOverride?.trim()?.takeIf { it.isNotBlank() }
            if (rawHub != null) validateHubUrl(rawHub, allowDevLoopback = allowDevLoopback)
            else getDefaultHubUrl(allowDevLoopback = allowDevLoopback)
        } catch (e: Exception) {
            onComplete(false, null, e.message ?: "Invalid Hub URL", 0, null)
            return
        }
        repoScope.launch(Dispatchers.IO) {
            try {
                val payload = org.json.JSONObject().apply {
                    put("client_device_id", identity.deviceId)
                    if (!rendezvousId.isNullOrBlank()) put("rendezvous_id", rendezvousId.trim())
                    if (!snowId.isNullOrBlank()) put("snow_id", snowId.trim().uppercase())
                    if (!pin.isNullOrBlank()) put("pin", pin.trim())
                    if (!handshakeToken.isNullOrBlank()) put("handshake_token", handshakeToken.trim())
                    if (!federationCode.isNullOrBlank()) put("federation_code", federationCode.trim())
                }
                val body = payload.toString().toRequestBody("application/json; charset=utf-8".toMediaType())
                val req = okhttp3.Request.Builder()
                    .url("$hubBase/v1/rendezvous/join")
                    .post(body)
                    .build()
                val httpClient = okhttp3.OkHttpClient.Builder()
                    .callTimeout(8, java.util.concurrent.TimeUnit.SECONDS)
                    .build()
                httpClient.newCall(req).execute().use { resp ->
                    val rawStr = resp.body?.string() ?: "{}"
                    val obj = try { org.json.JSONObject(rawStr) } catch (_: Exception) { org.json.JSONObject() }
                    if (!resp.isSuccessful || !obj.optBoolean("success", false)) {
                        val err = obj.optString("error", "Rendezvous failed (HTTP ${resp.code})")
                        val jsonRem = obj.optInt("remaining_attempts", -1).takeIf { it >= 0 }
                            ?: extractRemainingAttemptsFromText(err)
                        kotlinx.coroutines.withContext(Dispatchers.Main) {
                            onComplete(false, null, err, resp.code, jsonRem)
                        }
                        return@launch
                    }
                    val fp = obj.optString("host_cert_fingerprint", "").trim()
                    val hostDevId = obj.optString("host_device_id", "").trim()
                    if (fp.length == 64 && hostDevId.isNotBlank()) {
                        val existing = activeCertPinStorage.getPinnedFingerprintForDevice(hostDevId)
                        if (existing == null) {
                            activeCertPinStorage.pinFingerprintForDevice(hostDevId, fp)
                        } else if (!existing.replace(":", "").equals(fp.replace(":", ""), ignoreCase = true)) {
                            kotlinx.coroutines.withContext(Dispatchers.Main) {
                                onComplete(false, null, "Pinned certificate mismatch for host $hostDevId.", resp.code, null)
                            }
                            return@launch
                        }
                    } else if (fp.length == 64 && activeCertPinStorage.listPinnedDeviceIds().isEmpty() && activeCertPinStorage.getPinnedFingerprint() == null) {
                        activeCertPinStorage.pinFingerprint(fp)
                    }
                    val resultMap = mapOf<String, Any?>(
                        "rendezvous_id" to obj.optString("rendezvous_id"),
                        "mode" to obj.optString("mode"),
                        "network_id" to obj.optString("network_id"),
                        "host_device_id" to obj.optString("host_device_id"),
                        "host_snow_id" to obj.optString("host_snow_id"),
                        "host_cert_fingerprint" to fp,
                        "relay_ws_url" to obj.optString("relay_ws_url"),
                        "bootstrap_token" to obj.optString("bootstrap_token"),
                        "trust_completed" to obj.optBoolean("trust_completed", false),
                        "requires_end_to_end_verification" to obj.optBoolean("requires_end_to_end_verification", true)
                    )
                    kotlinx.coroutines.withContext(Dispatchers.Main) {
                        onComplete(true, resultMap, null, resp.code, null)
                    }
                }
            } catch (e: Exception) {
                kotlinx.coroutines.withContext(Dispatchers.Main) {
                    onComplete(false, null, e.message ?: "Rendezvous lookup error", 0, null)
                }
            }
        }
    }

    private fun completeRendezvousOnboardingFromQr(
        rdvId: String,
        hostNodeId: String,
        hostSnowId: String?,
        hostFp: String,
        hostDeviceType: String?,
        hostTransferPort: Int,
        handshakeToken: String?,
        pin: String?,
        hubUrlOverride: String?,
        onResult: (Boolean, String?) -> Unit
    ) {
        joinRendezvousOnboarding(
            snowId = hostSnowId,
            pin = pin,
            handshakeToken = handshakeToken,
            allowDevLoopback = allowLoopbackCandidateIpsForTest,
            rendezvousId = rdvId,
            hubUrlOverride = hubUrlOverride
        ) { ok, rdvData, err ->
            if (!ok || rdvData == null) {
                onResult(false, err ?: "Rendezvous join failed.")
                return@joinRendezvousOnboarding
            }
            val joinedFp = (rdvData["host_cert_fingerprint"] as? String)?.replace(":", "")?.trim().orEmpty()
            if (joinedFp.length == 64 && !joinedFp.equals(hostFp, ignoreCase = true)) {
                onResult(false, "Rendezvous host certificate fingerprint mismatch.")
                return@joinRendezvousOnboarding
            }
            val dataWithMeta = rdvData.toMutableMap().apply {
                if (hostNodeId.isNotBlank() && (get("host_device_id") as? String).isNullOrBlank()) {
                    put("host_device_id", hostNodeId)
                }
                if (hostFp.length == 64 && (get("host_cert_fingerprint") as? String).isNullOrBlank()) {
                    put("host_cert_fingerprint", hostFp)
                }
                if (!hostDeviceType.isNullOrBlank()) put("host_device_type", hostDeviceType)
                put("host_transfer_port", hostTransferPort)
            }
            val hook = customRendezvousTunnelPairerForTest
            if (hook != null) {
                hook.invoke(dataWithMeta, pin, handshakeToken, onResult)
            } else {
                completeRendezvousPairingOverTunnel(dataWithMeta, pin, handshakeToken, onResult)
            }
        }
    }

    fun completeRendezvousPairingOverTunnel(
        rdvData: Map<String, Any?>,
        pin: String? = null,
        handshakeToken: String? = null,
        onResult: (Boolean, String?) -> Unit
    ) {
        val relayWsUrl = (rdvData["relay_ws_url"] as? String)?.trim().orEmpty()
        val hostDevId = (rdvData["host_device_id"] as? String)?.trim().orEmpty()
        val hostFp = (rdvData["host_cert_fingerprint"] as? String)?.replace(":", "")?.trim().orEmpty()
        val bootstrapToken = (rdvData["bootstrap_token"] as? String)?.trim().orEmpty()
        val hubRouteNetId = (rdvData["network_id"] as? String)?.trim().orEmpty()
        val hostSnowId = (rdvData["host_snow_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        val hostDeviceType = (rdvData["host_device_type"] as? String)?.trim()?.lowercase()
        val hostTransferPort = (rdvData["host_transfer_port"] as? Int) ?: 8766

        if (relayWsUrl.isBlank() || hostDevId.isBlank() || hostFp.length != 64 || bootstrapToken.isBlank()) {
            onResult(false, "Incomplete rendezvous bootstrap parameters for E2E tunnel.")
            return
        }
        if (identity.deviceId == hostDevId) {
            onResult(false, "Cannot open E2E relay tunnel to own device identity.")
            return
        }

        val deterministicClientMode = (identity.deviceId < hostDevId)
        val localKeyManagers: Array<javax.net.ssl.KeyManager>? = try {
            val loaded = org.snow.security.AndroidSelfSignedCertGenerator.loadOrCreate(activePeerHostCertStorage)
            loaded.keyManagers
        } catch (e: Exception) {
            if (!deterministicClientMode) {
                onResult(false, "Cannot take E2E TLS server role: persisted local TLS key material unavailable (${e.message}).")
                return
            }
            null
        }
        if (!deterministicClientMode && (localKeyManagers == null || localKeyManagers.isEmpty())) {
            onResult(false, "Cannot take E2E TLS server role: persisted local TLS keyManagers missing.")
            return
        }

        val completed = java.util.concurrent.atomic.AtomicBoolean(false)
        fun finish(ok: Boolean, msg: String?, rc: org.snow.network.RelayClient?) {
            if (completed.compareAndSet(false, true)) {
                if (!ok) {
                    try { rc?.disconnect() } catch (_: Exception) {}
                }
                repoScope.launch(Dispatchers.Main) {
                    onResult(ok, msg)
                }
            }
        }

        val usePublicCa = relayWsUrl.startsWith("wss://") &&
            !relayWsUrl.contains("127.0.0.1") &&
            !relayWsUrl.contains("localhost")
        lateinit var rc: org.snow.network.RelayClient
        rc = org.snow.network.RelayClient(
            relayUrl = relayWsUrl,
            deviceId = identity.deviceId,
            groupId = hubRouteNetId.ifBlank { hostDevId },
            ticket = "",
            targetPeerId = hostDevId,
            certPinStorage = activeCertPinStorage,
            expectedPeerFingerprint = hostFp,
            isClientMode = deterministicClientMode,
            scope = repoScope,
            bootstrapToken = bootstrapToken,
            networkId = hubRouteNetId,
            usePublicCaForOuterRelay = usePublicCa
        ).apply {
            keyManagers = localKeyManagers
        }
        rc.onTunnelFailed = { errMsg ->
            finish(false, errMsg, rc)
        }
        rc.onTunnelEstablished = {
            val pairReqData = mutableMapOf<String, Any?>(
                "device_id" to identity.deviceId,
                "device_name" to identity.deviceName,
                "device_type" to "android",
                "transfer_port" to (
                    serviceRef?.peerHostManager?.activeMediaPort?.takeIf { it in 1..65535 }
                        ?: org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
                    ),
                "manifest" to org.snow.network.DeviceNode.buildAndroidManifest(appContext).toMap()
            )
            (_permanentDeviceSnowId.value.takeIf { it.isNotBlank() }
                ?: runCatching { getPermanentDeviceKeyIdentity().snowId }.getOrNull())?.let { localSnow ->
                pairReqData["snow_id"] = localSnow
            }
            val localFp = _peerHostState.value.certFingerprint
                .takeIf { it.isNotBlank() && it != "--" }
                ?: runCatching {
                    org.snow.security.AndroidSelfSignedCertGenerator.loadOrCreate(activePeerHostCertStorage).fingerprint
                }.getOrNull()
            localFp?.replace(":", "")?.replace(" ", "")?.trim()?.uppercase()
                ?.takeIf { it.length == 64 && it.all { ch -> ch in '0'..'9' || ch in 'A'..'F' } }
                ?.let { cleanFp ->
                    pairReqData["cert_fingerprint"] = cleanFp
                }
            if (!handshakeToken.isNullOrBlank()) {
                pairReqData["handshake_token"] = handshakeToken.trim()
            } else if (!pin.isNullOrBlank()) {
                pairReqData["pin"] = pin.trim()
            }
            val pairingMode = _selectedPairingMode.value
            if (pairingMode != "pair_only") {
                getEffectiveNetworkId()?.let { localNet ->
                    pairReqData["client_network_id"] = localNet
                }
            }
            pairReqData["pairing_mode"] = pairingMode
            val dispatched = rc.sendRequest(hostDevId, "pair_request", pairReqData) { respMsg ->
                val pState = pairingFlow.handlePairingResponse(respMsg, fallbackDeviceId = hostDevId)
                if (pState is PairingState.Paired) {
                    val resolvedPeerId = pState.desktopId.takeIf { it.isNotBlank() && it != "unknown" } ?: hostDevId
                    persistPairedPeerSymmetricCredentials(resolvedPeerId, pState.authToken, hostFp)
                    pState.authToken?.takeIf { it.isNotBlank() }?.let { tok ->
                        activeTokenStorage.saveTokenForDevice(hostDevId, tok)
                        SharedPreferencesTokenStorage(
                            appContext,
                            prefName = SharedPreferencesTokenStorage.PEER_HOST_PREFS_NAME
                        ).saveTokenForDevice(hostDevId, tok)
                    }
                    activeCertPinStorage.pinFingerprintForDevice(hostDevId, hostFp)
                    applyNegotiatedNetworkOutcome(pState)
                    val isDirectPeer = pState.relationship.equals("direct_peer", ignoreCase = true) ||
                        pState.networkAction.equals("PAIR_ONLY", ignoreCase = true)
                    recordSuccessfulConnection(
                        host = relayWsUrl,
                        port = 443,
                        sessionId = pState.sessionId,
                        tier = pState.trustTier,
                        peerDeviceName = pState.desktopName,
                        peerDeviceType = pState.deviceType ?: hostDeviceType,
                        peerDeviceId = pState.desktopId.takeIf { it.isNotBlank() && it != "unknown" } ?: hostDevId,
                        peerSnowId = pState.peerSnowId ?: hostSnowId,
                        peerPermissionProfile = pState.permissionProfile,
                        peerNetworkId = if (isDirectPeer) null else (pState.hostNetworkId ?: pState.peerNetworkId),
                        peerTransferPort = hostTransferPort,
                        peerRelationship = pState.relationship,
                        networkConflict = pState.networkConflict
                    )
                    val sPrefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
                    sPrefs.edit().apply {
                        putString("remote_relay_target_peer", hostDevId)
                        if (!isDirectPeer) {
                            (pState.peerNetworkId ?: hubRouteNetId.takeIf { it.isNotBlank() })?.let {
                                putString("remote_relay_group_id", it)
                            }
                        }
                    }.apply()
                    rc.disconnect()
                    appContext.getSharedPreferences("snow_relay_security", Context.MODE_PRIVATE)
                        .edit()
                        .remove("relay_hub_token_routing_sig")
                        .apply()
                    if (isRemoteRelayEnabled()) {
                        val effRelay = getEffectiveRelayEndpointForHub().ifBlank { relayWsUrl }
                        if (effRelay.isNotBlank()) serviceRef?.startRelay(effRelay)
                    }
                    finish(true, null, null)
                } else {
                    val errText = when (pState) {
                        is PairingState.WrongPin -> pState.message
                        is PairingState.Expired -> pState.message
                        is PairingState.Locked -> pState.message
                        is PairingState.Error -> pState.message
                        else -> "Rendezvous E2E pairing rejected."
                    }
                    finish(false, errText, rc)
                }
            }
            if (!dispatched) {
                finish(false, "Failed sending E2E pair_request over tunnel.", rc)
            }
        }
        rc.connect()
        repoScope.launch(Dispatchers.IO) {
            kotlinx.coroutines.delay(10_000L)
            finish(false, "Rendezvous E2E pairing timed out.", rc)
        }
    }

    fun setRemoteRelayEndpoint(endpoint: String) {
        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        prefs.edit().putString(PREF_KEY_REMOTE_RELAY_ENDPOINT, endpoint.trim()).apply()
    }

    fun updateRemoteRelayConfig(enabled: Boolean, endpoint: String) {
        setRemoteRelayEnabled(enabled)
        setRemoteRelayEndpoint(endpoint)
        if (enabled && endpoint.isNotBlank()) {
            serviceRef?.startRelay(endpoint)
        } else {
            serviceRef?.stopRelay()
        }
    }

    fun refreshDiscovery(resumeUdp: Boolean = true) {
        val svc = serviceRef ?: return
        if (resumeUdp) {
            svc.discoveryManager.startListening()
        }
        svc.promoteLocalRouteFromDiscoveryIfAvailable()
    }

    fun getRelayTokenStorage(keyStoreManager: org.snow.security.KeyStoreManager? = null): org.snow.security.TokenStorage {
        return if (keyStoreManager != null) {
            org.snow.security.SharedPreferencesTokenStorage(
                appContext.getSharedPreferences("snow_relay_security", Context.MODE_PRIVATE),
                keyStoreManager
            )
        } else {
            org.snow.security.SharedPreferencesTokenStorage(appContext, prefName = "snow_relay_security")
        }
    }

    private val seenClipboardEventIdsLock = Any()
    private val seenClipboardEventIds = ArrayDeque<String>(128)
    internal var clipboardPeerActionSenderForTest: (suspend (targetDeviceId: String, action: String, payload: Map<String, Any?>) -> Pair<Map<String, Any?>?, String?>)? = null

    internal fun hasSeenClipboardEventId(eventId: String?): Boolean {
        val clean = eventId?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        synchronized(seenClipboardEventIdsLock) {
            return seenClipboardEventIds.contains(clean)
        }
    }

    private fun markAndCheckSeenClipboardEventId(eventId: String?): Boolean {
        val clean = eventId?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        synchronized(seenClipboardEventIdsLock) {
            if (seenClipboardEventIds.contains(clean)) return true
            if (seenClipboardEventIds.size >= 128) {
                seenClipboardEventIds.removeFirst()
            }
            seenClipboardEventIds.addLast(clean)
            return false
        }
    }

    internal data class BroadcastClipboardTarget(
        val deviceId: String,
        val isAndroid: Boolean
    )

    internal fun collectAllBroadcastClipboardTargets(excludeDeviceIds: Set<String> = emptySet()): List<BroadcastClipboardTarget> {
        val excluded = excludeDeviceIds.map { it.trim().lowercase() }.toMutableSet()
        excluded.add(identity.deviceId.trim().lowercase())
        val map = LinkedHashMap<String, BroadcastClipboardTarget>()

        fun addTarget(devId: String?, dtype: String?, port: Int = 8765, isInbound: Boolean = false) {
            val clean = devId?.trim()?.takeIf { it.isNotBlank() } ?: return
            val lower = clean.lowercase()
            if (excluded.contains(lower)) return
            val explicitType = dtype?.trim()?.takeIf { it.isNotBlank() }
            val isAndroid = when {
                explicitType.equals("pc", true) ||
                    explicitType.equals("windows", true) ||
                    explicitType.equals("desktop", true) ||
                    explicitType.equals("linux", true) ||
                    explicitType.equals("mac", true) ||
                    explicitType.equals("macos", true) -> false
                explicitType.equals("android", true) || explicitType.equals("phone", true) -> true
                else -> resolveIsAndroidPeer(clean, dtype = explicitType, port = port, isInbound = isInbound)
            }
            val prev = map[lower]
            if (prev == null) {
                map[lower] = BroadcastClipboardTarget(deviceId = clean, isAndroid = isAndroid)
            }
        }

        _connectedPeerSessions.value.values.forEach { s ->
            addTarget(s.deviceId, s.deviceType, s.port, s.isInbound)
        }

        val client = serviceRef?.client
        val clientAuth = client?.authState?.value as? AuthState.Authenticated
        if (client != null && client.connectionState.value == ConnectionState.CONNECTED && clientAuth != null) {
            val outId = clientAuth.peerDeviceId?.takeIf { it.isNotBlank() } ?: client.activeTargetDeviceId()
            addTarget(outId, clientAuth.peerDeviceType, client.currentTargetPort, isInbound = false)
        }
        serviceRef?.peerClients?.forEach { (pid, poolCli) ->
            val pAuth = poolCli.authState.value as? AuthState.Authenticated
            if (poolCli.connectionState.value == ConnectionState.CONNECTED && pAuth != null) {
                addTarget(pAuth.peerDeviceId?.takeIf { it.isNotBlank() } ?: pid, pAuth.peerDeviceType, poolCli.currentTargetPort, isInbound = false)
            }
        }

        serviceRef?.peerHostManager?.listAuthenticatedPeerInfos()?.forEach { p ->
            addTarget(p.peerDeviceId, p.peerDeviceType, p.peerPort, isInbound = true)
        }
        serviceRef?.peerHostManager?.listAuthenticatedPeers()?.forEach { pid ->
            addTarget(pid, null, org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT, isInbound = true)
        }

        val rc = serviceRef?.relayClient
        if (rc != null && rc.isSessionAndTunnelVerified()) {
            _savedDevices.value.forEach { d ->
                if (rc.isPeerTunnelEstablished(d.deviceId)) {
                    addTarget(d.deviceId, d.deviceType, d.port, isInbound = false)
                }
            }
            if (rc.targetPeerId.isNotBlank()) {
                addTarget(rc.targetPeerId, null, 8765, isInbound = false)
            }
        }
        return map.values.toList()
    }

    internal suspend fun broadcastClipboardToAllPeers(
        textPayload: Map<String, Any?>,
        pcAction: String = "desktop_clipboard_set",
        androidAction: String = "clipboard_push",
        excludeDeviceIds: Set<String> = emptySet()
    ): Pair<Int, String?> {
        val originId = (textPayload["origin_device_id"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: identity.deviceId
        val eventId = (textPayload["event_id"] as? String)?.trim()?.takeIf { it.isNotBlank() }
            ?: "cb_${UUID.randomUUID().toString().replace("-", "").take(16)}"
        val rawText = (textPayload["text"] as? String) ?: (textPayload["content"] as? String)
        markAndCheckSeenClipboardEventId(eventId)
        if (!rawText.isNullOrEmpty()) {
            recordIncomingClipboardText(rawText)
        }
        val targets = collectAllBroadcastClipboardTargets(excludeDeviceIds + originId)
        if (targets.isEmpty()) {
            return 0 to "Not connected to any peer device."
        }
        var okCount = 0
        var lastErr: String? = null
        for (target in targets) {
            val action = if (target.isAndroid) androidAction else pcAction
            val body = HashMap<String, Any?>(textPayload).apply {
                put("origin_device_id", originId)
                put("event_id", eventId)
                if (target.isAndroid && !containsKey("type")) {
                    put("type", "text")
                }
            }
            val senderOverride = clipboardPeerActionSenderForTest
            val (_, err) = if (senderOverride != null) {
                senderOverride.invoke(target.deviceId, action, body)
            } else {
                dispatchBidirectionalPeerAction(target.deviceId, action, body)
            }
            if (err == null) {
                okCount++
                if (target.isAndroid && androidAction == "clipboard_push") {
                    val noteBody = mapOf(
                        "origin_device_id" to originId,
                        "event_id" to eventId,
                        "preview" to (rawText ?: "").take(80)
                    )
                    if (senderOverride != null) {
                        senderOverride.invoke(target.deviceId, "clipboard_buffer_updated", noteBody)
                    } else {
                        try { dispatchBidirectionalPeerAction(target.deviceId, "clipboard_buffer_updated", noteBody, 5_000L) } catch (_: Exception) {}
                    }
                }
            } else {
                lastErr = err
                if (!isPermanentClipboardError(err)) {
                    queueOfflineClipboardForPeer(target.deviceId, body)
                }
            }
        }
        // Also queue for any saved offline peer not in currently connected targets (bounded 10/peer)
        val connectedLower = targets.mapTo(HashSet()) { it.deviceId.lowercase() }
        val exclLower = (excludeDeviceIds + originId + identity.deviceId).mapTo(HashSet()) { it.trim().lowercase() }
        for (saved in _savedDevices.value) {
            val sid = saved.deviceId.trim()
            if (sid.isNotEmpty() && sid.lowercase() !in connectedLower && sid.lowercase() !in exclLower) {
                val body = HashMap<String, Any?>(textPayload).apply {
                    put("origin_device_id", originId)
                    put("event_id", eventId)
                }
                queueOfflineClipboardForPeer(sid, body)
            }
        }
        return okCount to lastErr
    }

    internal fun exportClipboardBufferMaps(limit: Int = MAX_CLIPBOARD_ITEMS): List<Map<String, Any?>> {
        return _clipboardBufferItems.value.take(limit.coerceIn(1, MAX_CLIPBOARD_ITEMS)).map { dto ->
            mapOf(
                "item_id" to dto.itemId,
                "type" to dto.type,
                "source_device" to dto.sourceDevice,
                "preview_text" to dto.previewText,
                "size_bytes" to dto.sizeBytes,
                "timestamp" to dto.timestamp,
                "is_pinned" to dto.isPinned,
                "event_id" to dto.eventId,
                "seq" to dto.seq,
                "origin_device_id" to dto.originDeviceId,
                "sha256" to dto.sha256,
                "mime_type" to dto.mimeType
            )
        }
    }

    private fun storeLocalClipboardDto(entry: ClipboardItemDto, fullText: String? = null) {
        if (fullText != null) {
            localClipboardFullTextById[entry.itemId] = fullText
        }
        val combined = listOf(entry) + _clipboardBufferItems.value.filterNot { it.itemId == entry.itemId }
        val pinned = combined.filter { it.isPinned }
        val unpinned = combined.filterNot { it.isPinned }
        val trimmed = (pinned + unpinned).sortedByDescending { it.timestamp }.take(MAX_CLIPBOARD_ITEMS)
        _clipboardBufferItems.value = trimmed
        val keepIds = trimmed.mapTo(HashSet()) { it.itemId }
        localClipboardFullTextById.keys.removeAll { it !in keepIds }
    }

    internal suspend fun executeLocalClipboardBufferAction(
        action: String,
        params: Map<String, Any?>
    ): Pair<Map<String, Any?>?, String?> {
        return when (action.trim().lowercase(Locale.ROOT)) {
            "clipboard_buffer_list" -> {
                val limit = ((params["limit"] as? Number)?.toInt() ?: 15).coerceIn(1, MAX_CLIPBOARD_ITEMS)
                val items = exportClipboardBufferMaps(limit)
                mapOf(
                    "status" to "success",
                    "success" to true,
                    "items" to items,
                    "count" to items.size,
                    "device_id" to identity.deviceId
                ) to null
            }
            "clipboard_buffer_add" -> {
                val text = (params["text"] as? String).orEmpty()
                if (text.isBlank()) {
                    return null to "INVALID_PAYLOAD: 'text' must be a non-empty string."
                }
                val bytes = text.toByteArray(Charsets.UTF_8)
                if (bytes.size > MAX_CLIPBOARD_TEXT_BYTES) {
                    return null to "INVALID_PAYLOAD: Clipboard text (${bytes.size} bytes) exceeds 64 KiB limit."
                }
                val isPinned = params["is_pinned"] as? Boolean ?: false
                val itemId = "cb_${UUID.randomUUID().toString().replace("-", "").take(16)}"
                val dto = ClipboardItemDto(
                    itemId = itemId,
                    type = "text",
                    sourceDevice = identity.deviceName,
                    previewText = text.take(160),
                    sizeBytes = bytes.size.toLong(),
                    timestamp = System.currentTimeMillis() / 1000.0,
                    isPinned = isPinned,
                    eventId = itemId,
                    originDeviceId = identity.deviceId
                )
                storeLocalClipboardDto(dto, text)
                val itemMap = exportClipboardBufferMaps(MAX_CLIPBOARD_ITEMS).firstOrNull { it["item_id"] == itemId }
                mapOf(
                    "status" to "success",
                    "success" to true,
                    "item_id" to itemId,
                    "is_pinned" to isPinned,
                    "device_id" to identity.deviceId,
                    "item" to itemMap
                ) to null
            }
            "clipboard_buffer_get" -> {
                val itemId = (params["item_id"] as? String)?.trim().orEmpty()
                if (itemId.isBlank()) {
                    return null to "INVALID_PAYLOAD: 'item_id' is required."
                }
                val dto = _clipboardBufferItems.value.firstOrNull { it.itemId == itemId }
                    ?: return null to "NOT_FOUND: Clipboard item '$itemId' not found."
                val fullText = localClipboardFullTextById[itemId] ?: dto.previewText
                val itemMap = exportClipboardBufferMaps(MAX_CLIPBOARD_ITEMS).firstOrNull { it["item_id"] == itemId }
                mapOf(
                    "status" to "success",
                    "success" to true,
                    "item_id" to itemId,
                    "text_content" to fullText,
                    "item" to itemMap,
                    "device_id" to identity.deviceId
                ) to null
            }
            "clipboard_buffer_pin" -> {
                val itemId = (params["item_id"] as? String)?.trim().orEmpty()
                if (itemId.isBlank()) {
                    return null to "INVALID_PAYLOAD: 'item_id' is required."
                }
                val exists = _clipboardBufferItems.value.any { it.itemId == itemId }
                if (!exists) {
                    return null to "NOT_FOUND: Clipboard item '$itemId' not found."
                }
                val isPinned = params["is_pinned"] as? Boolean ?: true
                _clipboardBufferItems.value = _clipboardBufferItems.value.map {
                    if (it.itemId == itemId) it.copy(isPinned = isPinned) else it
                }
                mapOf(
                    "status" to "success",
                    "success" to true,
                    "item_id" to itemId,
                    "is_pinned" to isPinned,
                    "device_id" to identity.deviceId
                ) to null
            }
            "clipboard_buffer_clear" -> {
                _clipboardBufferItems.value = emptyList()
                localClipboardFullTextById.clear()
                mapOf(
                    "status" to "success",
                    "success" to true,
                    "cleared" to true,
                    "device_id" to identity.deviceId
                ) to null
            }
            "clipboard_buffer_apply" -> {
                val itemId = (params["item_id"] as? String)?.trim().orEmpty()
                if (itemId.isBlank()) {
                    return null to "INVALID_PAYLOAD: 'item_id' is required."
                }
                val dto = _clipboardBufferItems.value.firstOrNull { it.itemId == itemId }
                    ?: return null to "NOT_FOUND: Clipboard item '$itemId' not found."
                val fullText = localClipboardFullTextById[itemId] ?: dto.previewText
                val target = (params["target"] as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
                if (target == "pc") {
                    val sent = broadcastClipboardToAllPeers(
                        textPayload = mapOf(
                            "type" to "text",
                            "text" to fullText,
                            "content" to fullText,
                            "origin_device_id" to identity.deviceId,
                            "event_id" to dto.eventId.ifBlank { itemId }
                        )
                    )
                    if (sent.first <= 0) {
                        return null to "DEVICE_OFFLINE: ${sent.second ?: "No connected PC peer available."}"
                    }
                    return mapOf(
                        "status" to "success",
                        "success" to true,
                        "applied" to true,
                        "item_id" to itemId,
                        "target" to "pc",
                        "peer_count" to sent.first
                    ) to null
                }
                recordIncomingClipboardText(fullText)
                val handler = serviceRef?.capabilityDispatcher?.clipboardHandler
                if (handler != null) {
                    val res = handler.pushClipboard(fullText)
                    if (res["status"] != "success") {
                        return null to (res["error"]?.toString() ?: "CLIPBOARD_APPLY_FAILED")
                    }
                } else {
                    withContext(Dispatchers.Main) {
                        val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            ?: error("ClipboardManager unavailable")
                        cm.setPrimaryClip(ClipData.newPlainText("SNOW", fullText))
                    }
                }
                mapOf(
                    "status" to "success",
                    "success" to true,
                    "applied" to true,
                    "item_id" to itemId,
                    "target" to target.ifBlank { "android" },
                    "device_id" to identity.deviceId
                ) to null
            }
            "clipboard_search" -> {
                val subAction = (params["action"] as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
                when (subAction) {
                    "search", "" -> {
                        val query = (params["query"] as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
                        val pinnedOnly = params["pinned_only"] as? Boolean ?: false
                        val typeFilter = ((params["content_type"] as? String) ?: (params["type"] as? String))
                    ?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
                        val limit = ((params["limit"] as? Number)?.toInt() ?: 15).coerceIn(1, 30)
                        val matched = _clipboardBufferItems.value.filter { dto ->
                            val hay = (localClipboardFullTextById[dto.itemId] ?: dto.previewText).lowercase(Locale.ROOT)
                            (!pinnedOnly || dto.isPinned) &&
                                (typeFilter == null || dto.type.equals(typeFilter, ignoreCase = true)) &&
                                (query.isEmpty() || hay.contains(query))
                        }.take(limit)
                        val items = matched.map { dto ->
                            mapOf(
                                "item_id" to dto.itemId,
                                "type" to dto.type,
                                "source_device" to dto.sourceDevice,
                                "preview_text" to dto.previewText,
                                "size_bytes" to dto.sizeBytes,
                                "timestamp" to dto.timestamp,
                                "is_pinned" to dto.isPinned,
                                "origin_device_id" to dto.originDeviceId
                            )
                        }
                        mapOf(
                            "status" to "success",
                            "success" to true,
                            "action" to "search",
                            "items" to items,
                            "count" to items.size,
                            "device_id" to identity.deviceId
                        ) to null
                    }
                    "pin", "unpin" -> {
                        val itemId = (params["item_id"] as? String)?.trim().orEmpty()
                        if (itemId.isBlank()) {
                            return null to "INVALID_PAYLOAD: 'item_id' is required for $subAction."
                        }
                        val exists = _clipboardBufferItems.value.any { it.itemId == itemId }
                        if (!exists) {
                            return null to "NOT_FOUND: Clipboard item '$itemId' not found."
                        }
                        val pinState = subAction == "pin"
                        _clipboardBufferItems.value = _clipboardBufferItems.value.map {
                            if (it.itemId == itemId) it.copy(isPinned = pinState) else it
                        }
                        mapOf(
                            "status" to "success",
                            "success" to true,
                            "action" to subAction,
                            "item_id" to itemId,
                            "is_pinned" to pinState,
                            "device_id" to identity.deviceId
                        ) to null
                    }
                    "broadcast" -> {
                        val itemIdArg = (params["item_id"] as? String)?.trim().orEmpty()
                        val rawText = params["text"] as? String
                        val resolvedText = when {
                            !rawText.isNullOrBlank() -> rawText
                            itemIdArg.isNotEmpty() -> {
                                val dto = _clipboardBufferItems.value.firstOrNull { it.itemId == itemIdArg }
                                    ?: return null to "NOT_FOUND: Clipboard item '$itemIdArg' not found."
                                localClipboardFullTextById[itemIdArg] ?: dto.previewText
                            }
                            else -> return null to "INVALID_PAYLOAD: Provide 'text' or 'item_id' to broadcast."
                        }
                        val bytes = resolvedText.toByteArray(Charsets.UTF_8)
                        if (bytes.size > MAX_CLIPBOARD_TEXT_BYTES) {
                            return null to "INVALID_PAYLOAD: Clipboard text (${bytes.size} bytes) exceeds 64 KiB limit."
                        }
                        val eventId = itemIdArg.ifBlank { "cb_${UUID.randomUUID().toString().replace("-", "").take(16)}" }
                        val dto = ClipboardItemDto(
                            itemId = eventId,
                            type = "text",
                            sourceDevice = identity.deviceName,
                            previewText = resolvedText.take(160),
                            sizeBytes = bytes.size.toLong(),
                            timestamp = System.currentTimeMillis() / 1000.0,
                            isPinned = false,
                            eventId = eventId,
                            originDeviceId = identity.deviceId
                        )
                        storeLocalClipboardDto(dto, resolvedText)
                        recordIncomingClipboardText(resolvedText)
                        val sent = broadcastClipboardToAllPeers(
                            textPayload = mapOf(
                                "type" to "text",
                                "text" to resolvedText,
                                "content" to resolvedText,
                                "origin_device_id" to identity.deviceId,
                                "event_id" to eventId
                            )
                        )
                        mapOf(
                            "status" to "success",
                            "success" to true,
                            "action" to "broadcast",
                            "item_id" to eventId,
                            "origin_device_id" to identity.deviceId,
                            "peer_count" to sent.first,
                            "broadcast_note" to (if (sent.first == 0) (sent.second ?: "Stored locally (no online peers)") else "Broadcast to ${sent.first} peer(s)")
                        ) to null
                    }
                    else -> null to "INVALID_PAYLOAD: Unsupported clipboard_search action '$subAction'."
                }
            }
            "sync_clipboard", "snow_sync_clipboard" -> {
                val suppliedText = (params["text"] as? String)
                val isPinned = (params["is_pinned"] as? Boolean) ?: (params["pin"] as? Boolean) ?: false
                val targetDev = (params["target_device"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    ?: (params["device_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                val effectiveText = if (!suppliedText.isNullOrBlank()) {
                    suppliedText
                } else {
                    val top = _clipboardBufferItems.value.firstOrNull()
                    if (top != null) {
                        localClipboardFullTextById[top.itemId] ?: top.previewText
                    } else {
                        ""
                    }
                }
                if (effectiveText.isBlank()) {
                    return null to "INVALID_PAYLOAD: Provide non-empty 'text' or have an existing item in clipboard buffer to sync."
                }
                val bytes = effectiveText.toByteArray(Charsets.UTF_8)
                if (bytes.size > MAX_CLIPBOARD_TEXT_BYTES) {
                    return null to "INVALID_PAYLOAD: Clipboard text (${bytes.size} bytes) exceeds 64 KiB limit."
                }
                if (!suppliedText.isNullOrBlank()) {
                    try {
                        serviceRef?.capabilityDispatcher?.clipboardHandler?.pushClipboard(effectiveText)
                    } catch (_: Exception) {}
                    recordIncomingClipboardText(effectiveText)
                }
                val eventId = "cb_${UUID.randomUUID().toString().replace("-", "").take(16)}"
                val dto = ClipboardItemDto(
                    itemId = eventId,
                    type = "text",
                    sourceDevice = identity.deviceName,
                    previewText = effectiveText.take(160),
                    sizeBytes = bytes.size.toLong(),
                    timestamp = System.currentTimeMillis() / 1000.0,
                    isPinned = isPinned,
                    eventId = eventId,
                    originDeviceId = identity.deviceId
                )
                storeLocalClipboardDto(dto, effectiveText)
                val selfSnowId = runCatching { getPermanentDeviceKeyIdentity().snowId }.getOrNull().orEmpty()
                val targetFilter = if (targetDev != null &&
                    !targetDev.equals(identity.deviceId, ignoreCase = true) &&
                    (selfSnowId.isBlank() || !targetDev.equals(selfSnowId, ignoreCase = true))
                ) {
                    val peers = collectAllBroadcastClipboardTargets()
                    val resolvedTargetId = _savedDevices.value.firstOrNull {
                        it.deviceId.equals(targetDev, ignoreCase = true) ||
                            (!it.snowId.isNullOrBlank() && it.snowId.equals(targetDev, ignoreCase = true))
                    }?.deviceId
                    val matched = peers.firstOrNull { peer ->
                        peer.deviceId.equals(targetDev, ignoreCase = true) ||
                            (resolvedTargetId != null && peer.deviceId.equals(resolvedTargetId, ignoreCase = true))
                    }
                    if (matched == null) {
                        return null to "DEVICE_OFFLINE: Target device '$targetDev' is not currently connected for clipboard sync."
                    }
                    val excludeOthers = peers.filterNot { it.deviceId == matched.deviceId }.map { it.deviceId }.toSet()
                    excludeOthers
                } else {
                    emptySet()
                }
                val sent = broadcastClipboardToAllPeers(
                    textPayload = mapOf(
                        "type" to "text",
                        "text" to effectiveText,
                        "content" to effectiveText,
                        "origin_device_id" to identity.deviceId,
                        "event_id" to eventId
                    ),
                    excludeDeviceIds = targetFilter
                )
                mapOf(
                    "status" to "success",
                    "success" to true,
                    "action" to "sync_clipboard",
                    "item_id" to eventId,
                    "is_pinned" to isPinned,
                    "synced_peers" to sent.first,
                    "storage_mode" to if (sent.first > 0) "mesh_broadcast" else "standalone_local",
                    "note" to (if (sent.first == 0) (sent.second ?: "Saved locally to clipboard buffer (no peers online)") else "Synced to ${sent.first} peer(s)")
                ) to null
            }
            else -> null to "UNSUPPORTED_ACTION: '$action' is not handled by local clipboard buffer."
        }
    }

    internal suspend fun executeLocalTransferFile(params: Map<String, Any?>): Pair<Map<String, Any?>?, String?> {
        val rawPath = ((params["source_path"] as? String)
            ?: (params["path"] as? String)
            ?: (params["file_path"] as? String))?.trim().orEmpty()
        if (rawPath.isEmpty()) {
            return null to "INVALID_PAYLOAD: 'source_path' (or 'path') is required for snow_transfer_file."
        }
        val rawDir = ((params["direction"] as? String) ?: "send").trim().lowercase(Locale.ROOT)
        val isReceive = rawDir in setOf("receive", "from_device", "pull", "download")
        val targetId = ((params["target_device"] as? String)
            ?: (params["device_id"] as? String))?.trim()?.takeIf { it.isNotEmpty() }
        val sourceId = (params["source_device"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
        val effectivePeerHint = if (isReceive) (sourceId ?: targetId) else (targetId ?: sourceId)

        val svc = serviceRef ?: return null to "DEVICE_OFFLINE: Background transport service is not active."
        val fh = svc.capabilityDispatcher.fileHandler
        val peerCtx = resolveTargetPeerContext(effectivePeerHint)
        val savedPeer = effectivePeerHint?.let { hint ->
            _savedDevices.value.firstOrNull {
                it.deviceId.equals(hint, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(hint, ignoreCase = true))
            }
        }
        val rc = svc.relayClient
        val relayReady = rc?.reachabilityState?.value == org.snow.network.ReachabilityState.ONLINE_RELAYED
        val resolvedPeerId = peerCtx?.deviceId ?: savedPeer?.deviceId
            ?: (if (relayReady) rc?.targetPeerId?.takeIf { it.isNotBlank() } else null)
        if (resolvedPeerId.isNullOrBlank()) {
            return null to "DEVICE_OFFLINE: No target peer is connected for file transfer."
        }

        val isRelayMode = peerCtx == null ||
            peerCtx.transportKind == "relay" ||
            DiscoveryManager.isRelayEndpoint(peerCtx.host) ||
            (svc.client.connectionState.value != ConnectionState.CONNECTED && relayReady)

        if (isReceive) {
            val isPeerWindows = (peerCtx?.deviceType ?: savedPeer?.deviceType).equals("windows", ignoreCase = true) ||
                (peerCtx?.deviceType ?: savedPeer?.deviceType).equals("pc", ignoreCase = true)
            val actionName = if (isPeerWindows) "android_file_send" else "file_receive_request"
            val parts = rawPath.replace('\\', '/').trim('/').split('/').filter { it.isNotEmpty() }
            val reqData: Map<String, Any?> = if (isPeerWindows) {
                mapOf("device_id" to identity.deviceId, "file_path" to rawPath)
            } else {
                mapOf(
                    "file_name" to (parts.lastOrNull() ?: rawPath),
                    "subpath" to parts.dropLast(1).joinToString("/"),
                    "scope" to "transfers",
                    "transfer_port" to resolveActiveTransferPort(identity.deviceId),
                    "relay_mode" to isRelayMode,
                    "relay_source_id" to identity.deviceId
                )
            }
            val (peerResp, peerErr) = dispatchBidirectionalPeerAction(resolvedPeerId, actionName, reqData, 30_000L)
            if (peerErr != null || peerResp == null) {
                return null to "PEER_EXECUTION_FAILED: ${peerErr ?: "Peer rejected file receive request."}"
            }
            return mapOf(
                "status" to "success",
                "success" to true,
                "direction" to "receive",
                "source_peer_id" to resolvedPeerId,
                "source_path" to rawPath,
                "peer_response" to peerResp
            ) to null
        }

        // Direction: send from local Android SAF Transfer Folder -> peer
        val (segments, pathErr) = fh.validateRelativeSafSegments(rawPath, allowEmpty = false)
        if (pathErr != null || segments == null || segments.isEmpty()) {
            val eStatus = pathErr?.get("status")?.toString() ?: "INVALID_PATH"
            val eMsg = pathErr?.get("error")?.toString() ?: "Invalid relative SAF path."
            return null to "$eStatus: $eMsg"
        }
        val (safRoot, safErr) = fh.resolveSafRootForM44(requireWrite = false)
        if (safErr != null || safRoot == null) {
            val eStatus = safErr?.get("status")?.toString() ?: "SAF_FOLDER_NOT_CONFIGURED"
            val eMsg = safErr?.get("error")?.toString() ?: "Transfer Folder not configured."
            return null to "$eStatus: $eMsg"
        }
        var node: org.snow.capabilities.AndroidFileHandler.SafNode = safRoot
        for (seg in segments) {
            val next = node.findChild(seg)
            if (next == null || !next.exists) {
                return null to "FILE_NOT_FOUND: '$rawPath' was not found in Android Transfer Folder."
            }
            node = next
        }
        if (!node.isFile) {
            return null to "INVALID_PAYLOAD: '$rawPath' is a directory, not a file."
        }
        val fileName = node.name ?: segments.last()
        val stagingFile = File(org.snow.ui.files.SafFolderManager(appContext).getStagingDir(), "mcp_send_${UUID.randomUUID().toString().replace("-", "").take(10)}_$fileName")
        val transferId = "mcpxfer_${UUID.randomUUID().toString().replace("-", "").take(12)}"
        try {
            val ins = node.openInputStream()
                ?: return null to "READ_FAILED: Cannot open '$rawPath' input stream."
            ins.use { input ->
                stagingFile.outputStream().use { output ->
                    input.copyTo(output)
                }
            }
            val sizeBytes = stagingFile.length()
            val sha256 = FileTransferClient.computeSha256(stagingFile)
            val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)
            if (!isRelayMode && transferClient != null && peerCtx != null && peerCtx.host.isNotBlank()) {
                val port = peerCtx.transferPort.takeIf { it in 1..65535 } ?: resolveActiveTransferPort(resolvedPeerId)
                val upRes = transferClient.uploadFile(peerCtx.host, port, stagingFile)
                if (upRes is FileTransferClient.TransferResult.Success || upRes is FileTransferClient.TransferResult.Duplicate) {
                    return mapOf(
                        "status" to "success",
                        "success" to true,
                        "direction" to "send",
                        "transfer_id" to transferId,
                        "target_device_id" to resolvedPeerId,
                        "file_name" to fileName,
                        "bytes_transferred" to sizeBytes,
                        "sha256" to sha256,
                        "transport" to "direct_https"
                    ) to null
                }
            }
            if (rc != null && relayReady) {
                if (sizeBytes > org.snow.network.RelayClient.MAX_RELAY_TRANSFER_BYTES) {
                    return null to "PAYLOAD_TOO_LARGE: File exceeds 100 MiB relay transfer limit."
                }
                val rRes = rc.sendStreamViaRelay(
                    targetPeerId = resolvedPeerId,
                    streamOpener = { stagingFile.inputStream() },
                    totalSize = sizeBytes,
                    transferId = transferId,
                    kind = "file",
                    fileName = fileName,
                    sha256 = sha256
                )
                val rSt = (rRes["status"] as? String)?.lowercase(Locale.ROOT).orEmpty()
                if (rSt in setOf("ok", "accepted", "success")) {
                    return mapOf(
                        "status" to "success",
                        "success" to true,
                        "direction" to "send",
                        "transfer_id" to transferId,
                        "target_device_id" to resolvedPeerId,
                        "file_name" to fileName,
                        "bytes_transferred" to sizeBytes,
                        "sha256" to sha256,
                        "transport" to "remote_relay"
                    ) to null
                }
                return null to "TRANSFER_FAILED: ${(rRes["error"] ?: "Relay file upload failed")}"
            }
            return null to "DEVICE_OFFLINE: No reachable direct or relay transport for '$resolvedPeerId'."
        } finally {
            try { stagingFile.delete() } catch (_: Exception) {}
        }
    }

    internal fun onInboundPeerClipboardEvent(callerDeviceId: String, action: String, data: Map<String, Any?>) {
        val originId = (data["origin_device_id"] as? String)?.trim().orEmpty()
        val eventId = (data["event_id"] as? String)?.trim().orEmpty()
        if (originId.equals(identity.deviceId, ignoreCase = true)) {
            SafeLog.i(TAG, "Suppressed self-origin inbound clipboard event (event=$eventId).")
            return
        }
        if (markAndCheckSeenClipboardEventId(eventId)) {
            SafeLog.i(TAG, "Suppressed duplicate inbound clipboard event=$eventId.")
            return
        }
        val clipType = (data["type"] as? String)?.trim()?.lowercase() ?: "text"
        val text = (data["text"] as? String) ?: (data["content"] as? String) ?: ""
        val sha = (data["sha256"] as? String)?.trim().orEmpty()
        val canonicalSha = (data["canonical_sha256"] as? String)?.trim()
        if (clipType == "text" && text.isNotEmpty()) {
            recordIncomingClipboardText(text)
            val entry = ClipboardItemDto(
                itemId = eventId.ifBlank { "cb_${System.currentTimeMillis()}" },
                type = "text",
                sourceDevice = originId.ifBlank { callerDeviceId },
                previewText = text.take(160),
                sizeBytes = text.toByteArray(Charsets.UTF_8).size.toLong(),
                timestamp = System.currentTimeMillis() / 1000.0,
                isPinned = false,
                eventId = eventId,
                originDeviceId = originId.ifBlank { callerDeviceId }
            )
            storeLocalClipboardDto(entry, text)
        } else if (clipType == "image" && sha.isNotEmpty()) {
            recordIncomingClipboardImageSha256(sha, canonicalSha)
        }
        // Propagate to remaining connected peers (excluding caller and origin to prevent echo loops)
        if (action == "clipboard_push" && text.isNotEmpty()) {
            val forwardPayload = mapOf(
                "type" to "text",
                "text" to text,
                "content" to text,
                "origin_device_id" to originId.ifBlank { callerDeviceId },
                "event_id" to eventId.ifBlank { "cb_${UUID.randomUUID().toString().replace("-", "").take(16)}" }
            )
            repoScope.launch(Dispatchers.IO) {
                broadcastClipboardToAllPeers(
                    textPayload = forwardPayload,
                    excludeDeviceIds = setOf(callerDeviceId, originId)
                )
            }
        }
    }

    fun pushClipboard(text: String, onComplete: (Boolean, String?) -> Unit) {
        val hasAnyTarget = recomputeEffectiveUiConnectionState() == ConnectionState.CONNECTED ||
            collectAllBroadcastClipboardTargets().isNotEmpty()
        if (!hasAnyTarget) {
            onComplete(false, "Not connected to peer device.")
            return
        }
        val eventId = "cb_${UUID.randomUUID().toString().replace("-", "").take(16)}"
        val localEntry = ClipboardItemDto(
            itemId = eventId,
            type = "text",
            sourceDevice = identity.deviceName,
            previewText = text.take(160),
            sizeBytes = text.toByteArray(Charsets.UTF_8).size.toLong(),
            timestamp = System.currentTimeMillis() / 1000.0,
            isPinned = false,
            eventId = eventId,
            originDeviceId = identity.deviceId
        )
        storeLocalClipboardDto(localEntry, text)
        recordIncomingClipboardText(text)
        markAndCheckSeenClipboardEventId(eventId)

        appendLog("INFO", TAG, "Broadcasting clipboard across connected peers...")
        repoScope.launch {
            val (okCount, lastErr) = broadcastClipboardToAllPeers(
                textPayload = mapOf(
                    "type" to "text",
                    "text" to text,
                    "content" to text,
                    "origin_device_id" to identity.deviceId,
                    "event_id" to eventId
                )
            )
            withContext(Dispatchers.Main) {
                if (okCount > 0) {
                    appendLog("INFO", TAG, "Clipboard pushed to $okCount peer(s).")
                    onComplete(true, null)
                } else {
                    val err = lastErr ?: "Failed pushing clipboard"
                    appendLog("ERROR", TAG, err)
                    onComplete(false, err)
                }
            }
        }
    }

    @JvmOverloads
    fun pushCurrentClipboard(userInitiated: Boolean = false, onComplete: (Boolean, String?) -> Unit) {
        val client = serviceRef?.client
        val peerCtx = resolveTargetPeerContext()
        val targetHost = peerCtx?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ?: client?.currentTargetHost?.takeIf { it.isNotBlank() }
            ?: connectedHost
        val targetIsAndroid = resolveTargetDeviceType(activeSelectedDevice(), _uiConnectionState.value) == TargetDeviceType.ANDROID_PEER ||
            peerCtx?.deviceType.equals("phone", ignoreCase = true) ||
            peerCtx?.deviceType.equals("android", ignoreCase = true)
        val transferPort = resolveActiveTransferPort(peerCtx?.deviceId)
        val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)

        if (recomputeEffectiveUiConnectionState() != ConnectionState.CONNECTED && peerCtx == null && collectAllBroadcastClipboardTargets().isEmpty()) {
            onComplete(false, "Not connected to peer device.")
            return
        }

        val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clip = cm?.primaryClip
        if (clip == null || clip.itemCount == 0) {
            onComplete(false, "Android clipboard is empty.")
            return
        }

        val item = clip.getItemAt(0)
        val uri = item.uri
        val clipDescriptionMime = clip.description?.let { desc ->
            (0 until desc.mimeTypeCount).map { desc.getMimeType(it) }.firstOrNull { it.startsWith("image/") }
        }
        val resolvedMime = clipDescriptionMime ?: uri?.let { appContext.contentResolver.getType(it) }
        val isImage = (resolvedMime?.startsWith("image/") == true) || (uri != null && (clipDescriptionMime != null || appContext.contentResolver.getType(uri)?.startsWith("image/") == true))

        // 1. If it's an image
        if (!userInitiated && isImage && uri != null && isOwnFileProviderUri(uri)) {
            appendLog("DEBUG", TAG, "Ignoring push for own SNOW clipboard FileProvider URI.")
            onComplete(false, "Image already originated from SNOW clipboard.")
            return
        }
        if (isImage && uri != null && (transferClient != null || serviceRef?.relayClient?.isSessionAndTunnelVerified() == true || collectAllBroadcastClipboardTargets().isNotEmpty())) {
            appendLog("INFO", TAG, "Uploading clipboard image across connected peers...")
            repoScope.launch(Dispatchers.IO) {
                var toCleanup: java.io.File? = null
                try {
                    val stagingDir = java.io.File(appContext.cacheDir, "safe_staging")
                    SafeStagingManager.cleanupStaleFiles(stagingDir)
                    val rawName = "clip_${System.currentTimeMillis()}.png"
                    val stagedFile = SafeStagingManager.createStagedFile(stagingDir, rawName)
                    toCleanup = stagedFile
                    appContext.contentResolver.openInputStream(uri)?.use { input ->
                        stagedFile.outputStream().use { output ->
                            input.copyTo(output)
                        }
                    }
                    val fileSize = stagedFile.length()
                    if (fileSize <= 0L) {
                        repoScope.launch(Dispatchers.Main) {
                            onComplete(false, "Clipboard image is empty or inaccessible.")
                        }
                        return@launch
                    }
                    if (fileSize > MAX_CLIPBOARD_IMAGE_BYTES) {
                        repoScope.launch(Dispatchers.Main) {
                            onComplete(false, "Image exceeds 15 MiB limit.")
                        }
                        return@launch
                    }
                    val localSha256 = FileTransferClient.computeSha256(stagedFile)
                    val localCanonical = computeCanonicalImageDigestForFile(stagedFile)
                    if (!userInitiated && isDuplicateImageClipboard(localSha256, localCanonical)) {
                        appendLog("DEBUG", TAG, "Skipping clipboard image upload (matches last synced raw/canonical SHA-256).")
                        repoScope.launch(Dispatchers.Main) {
                            onComplete(true, "Image already synced")
                        }
                        return@launch
                    }

                    val allTargets = collectAllBroadcastClipboardTargets().ifEmpty {
                        listOfNotNull(
                            peerCtx?.deviceId?.let {
                                BroadcastClipboardTarget(deviceId = it, isAndroid = targetIsAndroid)
                            }
                        )
                    }
                    val eventId = "cb_${UUID.randomUUID().toString().replace("-", "").take(16)}"
                    markAndCheckSeenClipboardEventId(eventId)
                    var anySuccess = false
                    var lastErr: String? = null

                    if (allTargets.isEmpty()) {
                        var upRes: FileTransferClient.TransferResult? = null
                        if (transferClient != null && targetHost.isNotBlank()) {
                            upRes = transferClient.uploadFile(serverHost = targetHost, transferPort = transferPort, file = stagedFile)
                        }
                        handleUploadedClipboardImage(
                            upRes = upRes ?: FileTransferClient.TransferResult.Error(null, "Upload unavailable"),
                            stagedName = stagedFile.name,
                            client = client,
                            canonicalSha256 = localCanonical,
                            userInitiated = userInitiated,
                            targetDeviceId = peerCtx?.deviceId,
                            targetIsAndroid = targetIsAndroid,
                            transferPort = transferPort,
                            onComplete = onComplete
                        )
                        return@launch
                    }

                    val rc = serviceRef?.relayClient
                    for (t in allTargets) {
                        val tSess = _connectedPeerSessions.value.values.firstOrNull { it.deviceId.equals(t.deviceId, ignoreCase = true) }
                        val tSaved = _savedDevices.value.firstOrNull { it.deviceId.equals(t.deviceId, ignoreCase = true) }
                        val tHost = tSess?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                            ?: tSaved?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                            ?: targetHost.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                            ?: ""
                        val tPort = resolveActiveTransferPort(t.deviceId)
                        val tIsRelayOnly = tSess?.transportKind == "relay" ||
                            tSaved?.connectionMode in setOf("remote", "remote_relay", "remote_only") ||
                            tHost.isBlank()
                        val actionName = if (t.isAndroid) "clipboard_push" else "desktop_clipboard_set"
                        var delivered = false

                        if (!tIsRelayOnly && transferClient != null && tHost.isNotBlank()) {
                            val upRes = transferClient.uploadFile(serverHost = tHost, transferPort = tPort, file = stagedFile)
                            if (upRes is FileTransferClient.TransferResult.Success || upRes is FileTransferClient.TransferResult.Duplicate) {
                                val tid = (upRes as? FileTransferClient.TransferResult.Success)?.transferId
                                val sha = (upRes as? FileTransferClient.TransferResult.Success)?.sha256
                                    ?: (upRes as FileTransferClient.TransferResult.Duplicate).sha256
                                val meta = buildMap<String, Any?> {
                                    put("type", "image")
                                    if (tid != null) put("transfer_id", tid)
                                    put("sha256", sha)
                                    put("file_name", stagedFile.name)
                                    put("transfer_port", tPort)
                                    put("origin_device_id", identity.deviceId)
                                    put("event_id", eventId)
                                    if (!localCanonical.isNullOrBlank()) put("canonical_sha256", localCanonical)
                                    if (userInitiated) put("user_initiated", true)
                                }
                                val (_, err) = dispatchBidirectionalPeerAction(t.deviceId, actionName, meta)
                                if (err == null) {
                                    delivered = true
                                    anySuccess = true
                                } else {
                                    lastErr = err
                                }
                            }
                        }

                        if (!delivered && rc != null && rc.isHubAuthenticated()) {
                            val clipTxId = "clip_${UUID.randomUUID().toString().replace("-", "").take(12)}"
                            val relayRes = rc.sendFileViaRelay(
                                targetPeerId = t.deviceId,
                                sourceFile = stagedFile,
                                transferId = clipTxId,
                                kind = "clipboard_image",
                                fileName = stagedFile.name,
                                mimeType = "image/png",
                                sha256 = localSha256
                            )
                            val st = (relayRes["status"] as? String)?.lowercase().orEmpty()
                            if (st == "ok" || st == "accepted" || st == "success") {
                                val payload = buildMap<String, Any?> {
                                    put("type", "image")
                                    put("transfer_id", clipTxId)
                                    put("sha256", localSha256)
                                    put("file_name", stagedFile.name)
                                    put("size", fileSize)
                                    put("relay_mode", true)
                                    put("relay_staged", true)
                                    put("origin_device_id", identity.deviceId)
                                    put("event_id", eventId)
                                    if (!localCanonical.isNullOrBlank()) put("canonical_sha256", localCanonical)
                                    if (userInitiated) put("user_initiated", true)
                                }
                                val (_, rErr) = dispatchBidirectionalPeerAction(t.deviceId, actionName, payload)
                                if (rErr == null) {
                                    anySuccess = true
                                } else {
                                    lastErr = rErr
                                }
                            }
                        }
                    }

                    withContext(Dispatchers.Main) {
                        if (anySuccess) {
                            recordIncomingClipboardImageSha256(localSha256, localCanonical)
                            onComplete(true, "Image pushed")
                        } else {
                            onComplete(false, lastErr ?: "Failed pushing clipboard image")
                        }
                    }
                } catch (e: Exception) {
                    repoScope.launch(Dispatchers.Main) {
                        onComplete(false, "Failed pushing image: ${e.message}")
                    }
                } finally {
                    SafeStagingManager.cleanupStagedFile(toCleanup)
                }
            }
            return
        }

        // 2. Otherwise text
        val text = item.text?.toString() ?: item.coerceToText(appContext)?.toString() ?: ""
        if (text.isNotBlank()) {
            pushClipboard(text, onComplete)
        } else {
            onComplete(false, "Clipboard content is not text or a supported image.")
        }
    }

    internal var clipboardRequestDispatchOverrideForTest: ((String, Map<String, Any?>, (org.snow.protocol.SnowMessage) -> Unit) -> Unit)? = null

    internal fun pushStagedImageFileToDesktop(
        stagedFile: java.io.File,
        transferClient: FileTransferClient,
        targetHost: String,
        client: org.snow.network.SnowWebSocketClient,
        userInitiated: Boolean = false,
        onComplete: (Boolean, String?) -> Unit
    ) {
        val localSha256 = FileTransferClient.computeSha256(stagedFile)
        val localCanonical = computeCanonicalImageDigestForFile(stagedFile)
        if (!userInitiated && isDuplicateImageClipboard(localSha256, localCanonical)) {
            appendLog("DEBUG", TAG, "Skipping clipboard image upload (matches last synced raw/canonical SHA-256).")
            repoScope.launch(Dispatchers.Main) {
                onComplete(true, "Image already synced")
            }
            return
        }
        val peerCtx = resolveTargetPeerContext()
        val transferPort = resolveActiveTransferPort(peerCtx?.deviceId)
        val upRes = kotlinx.coroutines.runBlocking {
            transferClient.uploadFile(
                serverHost = targetHost,
                transferPort = transferPort,
                file = stagedFile
            )
        }
        handleUploadedClipboardImage(
            upRes = upRes,
            stagedName = stagedFile.name,
            client = client,
            canonicalSha256 = localCanonical,
            userInitiated = userInitiated,
            targetDeviceId = peerCtx?.deviceId,
            targetIsAndroid = resolveTargetDeviceType() == TargetDeviceType.ANDROID_PEER,
            transferPort = transferPort,
            onComplete = onComplete
        )
    }

    private fun handleUploadedClipboardImage(
        upRes: FileTransferClient.TransferResult,
        stagedName: String,
        client: org.snow.network.SnowWebSocketClient?,
        canonicalSha256: String? = null,
        userInitiated: Boolean = false,
        targetDeviceId: String? = null,
        targetIsAndroid: Boolean = false,
        transferPort: Int = 8766,
        onComplete: (Boolean, String?) -> Unit
    ) {
        val action = if (targetIsAndroid) "clipboard_push" else "desktop_clipboard_set"
        fun dispatchClipMeta(payload: Map<String, Any?>, sha: String) {
            val override = clipboardRequestDispatchOverrideForTest
            if (override != null) {
                override.invoke(action, payload) { resp ->
                    repoScope.launch(Dispatchers.Main) {
                        if (resp.isSuccess) {
                            recordIncomingClipboardImageSha256(sha, canonicalSha256)
                            appendLog("INFO", TAG, "Image pushed to peer clipboard.")
                            onComplete(true, "Image pushed")
                        } else {
                            val err = resp.payload?.get("error") as? String ?: "Failed setting image on peer"
                            onComplete(false, err)
                        }
                    }
                }
                return
            }
            if (targetDeviceId != null || client == null || client.connectionState.value != ConnectionState.CONNECTED) {
                repoScope.launch {
                    val (_, err) = dispatchBidirectionalPeerAction(targetDeviceId, action, payload)
                    withContext(Dispatchers.Main) {
                        if (err == null) {
                            recordIncomingClipboardImageSha256(sha, canonicalSha256)
                            appendLog("INFO", TAG, "Image pushed to peer clipboard.")
                            onComplete(true, "Image pushed")
                        } else {
                            onComplete(false, err)
                        }
                    }
                }
                return
            }
            client.sendRequest(action, payload) { resp ->
                repoScope.launch(Dispatchers.Main) {
                    if (resp.isSuccess) {
                        recordIncomingClipboardImageSha256(sha, canonicalSha256)
                        appendLog("INFO", TAG, "Image pushed to peer clipboard.")
                        onComplete(true, "Image pushed")
                    } else {
                        val err = resp.payload?.get("error") as? String ?: "Failed setting image on peer"
                        onComplete(false, err)
                    }
                }
            }
        }
        when (upRes) {
            is FileTransferClient.TransferResult.Success -> {
                val payload = buildMap<String, Any?> {
                    put("type", "image")
                    put("transfer_id", upRes.transferId)
                    put("sha256", upRes.sha256)
                    put("file_name", stagedName)
                    put("transfer_port", transferPort)
                    if (!canonicalSha256.isNullOrBlank()) put("canonical_sha256", canonicalSha256)
                    if (userInitiated) put("user_initiated", true)
                }
                dispatchClipMeta(payload, upRes.sha256)
            }
            is FileTransferClient.TransferResult.Duplicate -> {
                val payload = buildMap<String, Any?> {
                    put("type", "image")
                    put("sha256", upRes.sha256)
                    put("file_name", stagedName)
                    put("transfer_port", transferPort)
                    if (!canonicalSha256.isNullOrBlank()) put("canonical_sha256", canonicalSha256)
                    if (userInitiated) put("user_initiated", true)
                }
                dispatchClipMeta(payload, upRes.sha256)
            }
            is FileTransferClient.TransferResult.Error -> {
                repoScope.launch(Dispatchers.Main) {
                    onComplete(false, "Upload failed: ${upRes.message}")
                }
            }
        }
    }

    fun pullClipboard(onComplete: (Boolean, String?) -> Unit) {
        val client = serviceRef?.client
        val peerCtx = resolveTargetPeerContext()
        val targetHost = peerCtx?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ?: client?.currentTargetHost?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ?: connectedHost.takeIf { !DiscoveryManager.isRelayEndpoint(it) }
            ?: ""
        val defaultTransferPort = resolveActiveTransferPort(peerCtx?.deviceId)
        val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)
        val targetIsAndroid = resolveTargetDeviceType(activeSelectedDevice(), _uiConnectionState.value) == TargetDeviceType.ANDROID_PEER ||
            peerCtx?.deviceType.equals("phone", ignoreCase = true) ||
            peerCtx?.deviceType.equals("android", ignoreCase = true)
        val rc = serviceRef?.relayClient
        val isRelayCtx = peerCtx?.transportKind == "relay" ||
            DiscoveryManager.isRelayEndpoint(peerCtx?.host) ||
            targetHost.isBlank() ||
            ((client == null || client.connectionState.value != ConnectionState.CONNECTED) && rc?.isSessionAndTunnelVerified() == true)

        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            onComplete(false, "Not connected to peer device.")
            return
        }

        appendLog("INFO", TAG, "Pulling clipboard from ${if (targetIsAndroid) "Android peer" else "PC"}...")
        val action = if (targetIsAndroid) "clipboard_pull" else "desktop_clipboard_get"
        val params = if (targetIsAndroid) mapOf("principal" to "OWNER_MANUAL") else emptyMap<String, Any?>()
        repoScope.launch(Dispatchers.IO) {
            val (respPayload, err) = dispatchBidirectionalPeerAction(peerCtx?.deviceId, action, params)
            if (err != null || respPayload == null) {
                withContext(Dispatchers.Main) {
                    val msg = err ?: "Pull failed"
                    appendLog("ERROR", TAG, msg)
                    onComplete(false, msg)
                }
                return@launch
            }
            val data = (respPayload["data"] as? Map<*, *>) ?: respPayload
            val type = data["type"] as? String
            if (type == "image") {
                val transferId = data["transfer_id"] as? String
                val sha256 = data["sha256"] as? String ?: ""
                val transferPort = (data["transfer_port"] as? Number)?.toInt()?.takeIf { it > 0 } ?: defaultTransferPort
                if (transferId != null) {
                    val cacheDir = File(appContext.cacheDir, "clipboard").apply { mkdirs() }
                    val localFile = File(cacheDir, "clip_${sha256.take(16)}.png")
                    var dlRes: FileTransferClient.TransferResult? = null
                    if (!isRelayCtx && transferClient != null && targetHost.isNotBlank()) {
                        dlRes = transferClient.downloadFile(
                            serverHost = targetHost,
                            transferPort = transferPort,
                            transferId = transferId,
                            destinationFile = localFile,
                            expectedSha256 = sha256
                        )
                    }
                    if (dlRes !is FileTransferClient.TransferResult.Success && rc != null && rc.isSessionAndTunnelVerified()) {
                        val pullPeer = peerCtx?.deviceId ?: rc.targetPeerId
                        if (pullPeer.isNotBlank()) {
                            val pullResp = rc.sendRequestAwait(pullPeer, "relay_file_pull", mapOf("transfer_id" to transferId, "sha256" to sha256, "file_name" to localFile.name), 15_000L)
                            if (pullResp != null && pullResp.isSuccess) {
                                val waitEnd = System.currentTimeMillis() + 10_000L
                                var staged = stagedIncomingClipRelayFiles.remove(transferId)
                                    ?: serviceRef?.capabilityDispatcher?.consumeStagedClipboardFile(transferId)
                                while (staged == null && System.currentTimeMillis() < waitEnd) {
                                    kotlinx.coroutines.delay(60L)
                                    staged = stagedIncomingClipRelayFiles.remove(transferId)
                                        ?: serviceRef?.capabilityDispatcher?.consumeStagedClipboardFile(transferId)
                                }
                                if (staged != null) {
                                    staged.first.copyTo(localFile, overwrite = true)
                                    try { staged.first.delete() } catch (_: Exception) {}
                                    dlRes = FileTransferClient.TransferResult.Success(transferId = transferId, sha256 = staged.second, file = localFile)
                                }
                            }
                        }
                    }
                    if (dlRes is FileTransferClient.TransferResult.Success) {
                        val pulledCanonical = computeCanonicalImageDigestForFile(dlRes.file)
                            ?: (data["canonical_sha256"] as? String)
                        withContext(Dispatchers.Main) {
                            try {
                                val contentUri = androidx.core.content.FileProvider.getUriForFile(
                                    appContext,
                                    "${appContext.packageName}.fileprovider",
                                    dlRes.file
                                )
                                val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                val clip = ClipData.newUri(appContext.contentResolver, "Image", contentUri)
                                cm.setPrimaryClip(clip)
                                ClipboardHandler.grantImeUriPermission(appContext, contentUri)
                                ClipboardHandler.postShareFallbackNotification(
                                    appContext,
                                    contentUri,
                                    "image/png",
                                    isUserInitiated = true
                                )
                                recordIncomingClipboardImageSha256(sha256.ifBlank { dlRes.sha256 }, pulledCanonical)
                                appendLog("INFO", TAG, "Pulled image from peer to clipboard.")
                                onComplete(true, "Image pulled to phone clipboard.")
                            } catch (e: Exception) {
                                onComplete(false, "Failed setting image to clipboard: ${e.message}")
                            }
                        }
                        return@launch
                    } else {
                        withContext(Dispatchers.Main) {
                            onComplete(false, "Failed downloading image from peer.")
                        }
                        return@launch
                    }
                }
            }

            // Otherwise text
            val text = (data["text"] as? String) ?: (data["content"] as? String) ?: ""
            withContext(Dispatchers.Main) {
                if (text.isEmpty()) {
                    onComplete(false, "Peer clipboard is empty.")
                } else {
                    recordIncomingClipboardText(text)
                    ClipboardHandler(appContext).pushClipboard(text)
                    appendLog("INFO", TAG, "Copied peer clipboard to phone.")
                    onComplete(true, text)
                }
            }
        }
    }

    // --- Phase 26B: Shared Clipboard Buffer Operations ---

    fun fetchClipboardBuffer(onComplete: ((Boolean, String?) -> Unit)? = null) {
        val sent = sendToActivePeerOrRelay("clipboard_buffer_list", mapOf("limit" to MAX_CLIPBOARD_ITEMS)) { resp ->
            if (resp.isSuccess) {
                val data = resp.payload?.get("data") as? Map<*, *> ?: resp.payload
                val rawItems = data?.get("items") as? List<*> ?: emptyList<Any>()
                val parsed = parseClipboardBufferItems(rawItems)
                _clipboardBufferItems.value = parsed
                prefetchClipboardThumbnails(parsed)
                onComplete?.let { cb ->
                    repoScope.launch(Dispatchers.Main) { cb(true, "Fetched ${parsed.size} items") }
                }
            } else {
                val errMsg = resp.error?.message ?: "Failed fetching clipboard buffer"
                onComplete?.let { cb ->
                    repoScope.launch(Dispatchers.Main) { cb(false, errMsg) }
                }
            }
        }
        if (!sent) {
            onComplete?.invoke(false, "Client disconnected")
        }
    }

    fun applyBufferItemToClipboard(item: ClipboardItemDto, onComplete: (Boolean, String?) -> Unit) {
        val client = serviceRef?.client
        val peerCtx = resolveTargetPeerContext()
        if ((client == null || _connectionState.value != ConnectionState.CONNECTED) && peerCtx == null) {
            onComplete(false, "Client disconnected or offline")
            return
        }
        if (item.type == "file" || item.type == "file_bundle") {
            val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)
            val fallbackTransferPort = resolveActiveTransferPort(peerCtx?.deviceId)
            val targetHost = peerCtx?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                ?: client?.currentTargetHost?.takeIf { it.isNotBlank() } ?: connectedHost
            val targetDevice = identity.deviceId
            sendToActivePeerOrRelay("clipboard_buffer_apply", mapOf("item_id" to item.itemId, "target" to targetDevice, "stage_only" to true), peerCtx?.deviceId) { resp ->
                if (resp.isSuccess && transferClient != null) {
                    val data = resp.payload?.get("data") as? Map<*, *> ?: resp.payload
                    val rawFiles = data?.get("files")
                    val validated = validateIncomingFileBundlePayload(rawFiles)
                    if (validated.isFailure) {
                        repoScope.launch(Dispatchers.Main) {
                            onComplete(false, validated.exceptionOrNull()?.message ?: "Invalid file manifest")
                        }
                        return@sendToActivePeerOrRelay
                    }
                    repoScope.launch(Dispatchers.IO) {
                        val result = applyRemoteClipboardBundle(
                            entries = validated.getOrThrow(),
                            transferClient = transferClient,
                            serverHost = targetHost,
                            defaultTransferPort = (data?.get("transfer_port") as? Number)?.toInt() ?: fallbackTransferPort,
                            eventId = (data?.get("event_id") as? String) ?: item.eventId,
                            seq = (data?.get("seq") as? Number)?.toLong() ?: item.seq,
                            notifyUser = true
                        )
                        repoScope.launch(Dispatchers.Main) {
                            if (result.isSuccess) {
                                val saved = result.getOrNull().orEmpty()
                                val msg = when {
                                    saved.isEmpty() -> "Saved to Transfer Folder"
                                    saved.size == 1 -> "Saved ${saved[0]} to Transfer Folder"
                                    else -> "Saved ${saved.size} files to Transfer Folder (${saved.take(3).joinToString(", ")})"
                                }
                                onComplete(true, msg)
                            } else {
                                onComplete(false, result.exceptionOrNull()?.message ?: "Failed saving clipboard files")
                            }
                        }
                    }
                } else {
                    val errMsg = resp.error?.message ?: "Failed preparing clipboard files"
                    repoScope.launch(Dispatchers.Main) {
                        onComplete(false, errMsg)
                    }
                }
            }
            return
        }
        if (item.type == "image") {
            if (item.sizeBytes > MAX_CLIPBOARD_IMAGE_BYTES) {
                onComplete(false, "Image exceeds 15 MiB clipboard limit")
                return
            }
            val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)
            val fallbackTransferPort = resolveActiveTransferPort(peerCtx?.deviceId)
            val targetHost = peerCtx?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                ?: client?.currentTargetHost?.takeIf { it.isNotBlank() } ?: connectedHost
            val targetDevice = identity.deviceId
            sendToActivePeerOrRelay("clipboard_buffer_apply", mapOf("item_id" to item.itemId, "target" to targetDevice, "stage_only" to true), peerCtx?.deviceId) { resp ->
                if (resp.isSuccess) {
                    val data = resp.payload?.get("data") as? Map<*, *> ?: resp.payload
                    val transferId = data?.get("transfer_id") as? String
                    val sha256 = (data?.get("sha256") as? String) ?: ""
                    val transferPort = (data?.get("transfer_port") as? Number)?.toInt() ?: fallbackTransferPort
                    val mimeType = data?.get("mime_type") as? String
                    val eventId = (data?.get("event_id") as? String) ?: item.eventId
                    val seq = (data?.get("seq") as? Number)?.toLong() ?: item.seq
                    if (transferId != null && (targetHost.isNotBlank() || serviceRef?.relayClient?.isSessionAndTunnelVerified() == true)) {
                        repoScope.launch(Dispatchers.IO) {
                            val cacheDir = org.snow.capabilities.ClipboardHandler.getClipboardCacheDir(appContext)
                            val ext = if (mimeType?.contains("jpeg") == true || mimeType?.contains("jpg") == true) "jpg" else "png"
                            val localFile = clipboardImageCacheFile(cacheDir, item.itemId, ext)
                            org.snow.capabilities.ClipboardHandler.pruneImageCache(cacheDir, preserveFileName = localFile.name)

                            var dlRes: FileTransferClient.TransferResult? = if (transferClient != null && targetHost.isNotBlank() && !DiscoveryManager.isRelayEndpoint(targetHost)) {
                                transferClient.downloadFile(
                                    serverHost = targetHost,
                                    transferPort = transferPort,
                                    transferId = transferId,
                                    destinationFile = localFile,
                                    expectedSha256 = sha256
                                )
                            } else null
                            val rc = serviceRef?.relayClient
                            if (dlRes !is FileTransferClient.TransferResult.Success && rc != null && rc.isSessionAndTunnelVerified()) {
                                val pullPeer = peerCtx?.deviceId ?: rc.targetPeerId
                                if (pullPeer.isNotBlank()) {
                                    rc.sendRequestAwait(pullPeer, "relay_file_pull", mapOf("transfer_id" to transferId, "sha256" to sha256, "file_name" to localFile.name), 15_000L)
                                    val waitEnd = System.currentTimeMillis() + 10_000L
                                    var staged = stagedIncomingClipRelayFiles.remove(transferId)
                                        ?: serviceRef?.capabilityDispatcher?.consumeStagedClipboardFile(transferId)
                                    while (staged == null && System.currentTimeMillis() < waitEnd) {
                                        kotlinx.coroutines.delay(60L)
                                        staged = stagedIncomingClipRelayFiles.remove(transferId)
                                            ?: serviceRef?.capabilityDispatcher?.consumeStagedClipboardFile(transferId)
                                    }
                                    if (staged != null) {
                                        staged.first.copyTo(localFile, overwrite = true)
                                        try { staged.first.delete() } catch (_: Exception) {}
                                        dlRes = FileTransferClient.TransferResult.Success(transferId = transferId, sha256 = staged.second, file = localFile)
                                    }
                                }
                            }
                            if (dlRes is FileTransferClient.TransferResult.Success) {
                                if (dlRes.file.length() > MAX_CLIPBOARD_IMAGE_BYTES) {
                                    dlRes.file.delete()
                                    repoScope.launch(Dispatchers.Main) {
                                        onComplete(false, "Downloaded image exceeds 15 MiB limit")
                                    }
                                    return@launch
                                }
                                val appliedCanonical = computeCanonicalImageDigestForFile(dlRes.file)
                                    ?: (data?.get("canonical_sha256") as? String)
                                repoScope.launch(Dispatchers.Main) {
                                    try {
                                        val contentUri = androidx.core.content.FileProvider.getUriForFile(
                                            appContext,
                                            "${appContext.packageName}.fileprovider",
                                            dlRes.file
                                        )
                                        val resolvedMime = if (ext == "jpg") "image/jpeg" else "image/png"
                                        val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        val clip = ClipData(
                                            android.content.ClipDescription("SNOW Shared Clipboard", arrayOf(resolvedMime)),
                                            ClipData.Item(contentUri)
                                        )
                                        cm.setPrimaryClip(clip)
                                        org.snow.capabilities.ClipboardHandler.grantImeUriPermission(appContext, contentUri)
                                        org.snow.capabilities.ClipboardHandler.postShareFallbackNotification(appContext, contentUri, resolvedMime, isUserInitiated = true)

                                        recordIncomingClipboardImageSha256(sha256.ifBlank { dlRes.sha256 }, appliedCanonical)
                                        if (seq > 0L && eventId.isNotBlank()) {
                                            sendClipboardAck(seq, eventId, client)
                                        }
                                        appendLog("INFO", TAG, "Applied image buffer item to Android clipboard (${dlRes.file.length()} bytes, $resolvedMime).")
                                        onComplete(true, "Copied image to Android clipboard")
                                    } catch (e: Exception) {
                                        SafeLog.e(TAG, "Failed applying image buffer item: ${e.message}", e)
                                        onComplete(false, "Failed copying to clipboard: ${e.message}")
                                    }
                                }
                            } else {
                                repoScope.launch(Dispatchers.Main) {
                                    onComplete(false, "Failed downloading image buffer item")
                                }
                            }
                        }
                    } else {
                        repoScope.launch(Dispatchers.Main) {
                            onComplete(false, "Image transfer details unavailable")
                        }
                    }
                } else {
                    val errMsg = resp.error?.message ?: "Failed applying image buffer item"
                    repoScope.launch(Dispatchers.Main) {
                        onComplete(false, errMsg)
                    }
                }
            }
            return
        }

        // Fetch full text content via clipboard_buffer_get rather than preview truncation
        sendToActivePeerOrRelay("clipboard_buffer_get", mapOf("item_id" to item.itemId), peerCtx?.deviceId) { resp ->
            if (resp.isSuccess) {
                val data = resp.payload?.get("data") as? Map<*, *> ?: resp.payload
                val textContent = data?.get("text_content") as? String
                if (textContent != null) {
                    val bytes = textContent.toByteArray(Charsets.UTF_8)
                    if (bytes.size > MAX_CLIPBOARD_TEXT_BYTES) {
                        repoScope.launch(Dispatchers.Main) {
                            onComplete(false, "Item exceeds 64 KiB clipboard limit")
                        }
                        return@sendToActivePeerOrRelay
                    }
                    repoScope.launch(Dispatchers.Main) {
                        try {
                            val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val clip = ClipData.newPlainText("SNOW Shared Clipboard", textContent)
                            cm.setPrimaryClip(clip)
                            recordIncomingClipboardText(textContent)
                            if (item.seq > 0L && item.eventId.isNotBlank()) {
                                sendClipboardAck(item.seq, item.eventId, client)
                            }
                            appendLog("INFO", TAG, "Applied full text buffer item to Android clipboard (${bytes.size} bytes).")
                            onComplete(true, "Copied full text to Android clipboard")
                        } catch (e: Exception) {
                            SafeLog.e(TAG, "Failed applying buffer item: ${e.message}", e)
                            onComplete(false, "Failed copying to clipboard: ${e.message}")
                        }
                    }
                } else {
                    repoScope.launch(Dispatchers.Main) {
                        onComplete(false, "Empty or missing text content in response")
                    }
                }
            } else {
                val errMsg = resp.error?.message ?: "Failed retrieving full clipboard item"
                repoScope.launch(Dispatchers.Main) {
                    onComplete(false, errMsg)
                }
            }
        }
    }

    fun pinClipboardBufferItem(itemId: String, isPinned: Boolean, onComplete: ((Boolean, String?) -> Unit)? = null) {
        val peerCtx = resolveTargetPeerContext()
        val sent = sendToActivePeerOrRelay(
            "clipboard_buffer_pin",
            mapOf("item_id" to itemId, "is_pinned" to isPinned),
            peerCtx?.deviceId
        ) { resp ->
            repoScope.launch(Dispatchers.Main) {
                if (resp.isSuccess) {
                    fetchClipboardBuffer()
                    onComplete?.invoke(true, null)
                } else {
                    onComplete?.invoke(false, resp.error?.message ?: "Failed to pin item")
                }
            }
        }
        if (!sent) {
            onComplete?.invoke(false, "Client disconnected")
        }
    }

    fun clearClipboardBuffer(onComplete: ((Boolean, String?) -> Unit)? = null) {
        val peerCtx = resolveTargetPeerContext()
        val sent = sendToActivePeerOrRelay("clipboard_buffer_clear", emptyMap(), peerCtx?.deviceId) { resp ->
            repoScope.launch(Dispatchers.Main) {
                if (resp.isSuccess) {
                    _clipboardBufferItems.value = emptyList()
                    onComplete?.invoke(true, null)
                } else {
                    onComplete?.invoke(false, resp.error?.message ?: "Failed to clear clipboard")
                }
            }
        }
        if (!sent) {
            onComplete?.invoke(false, "Client disconnected")
        }
    }

    fun clipboardImageCacheFile(cacheDir: File, itemId: String, ext: String = "png"): File {
        val safeId = itemId.replace(Regex("[^A-Za-z0-9_-]"), "_")
        val cleanExt = if (ext.equals("jpg", ignoreCase = true) || ext.equals("jpeg", ignoreCase = true)) "jpg" else "png"
        return File(cacheDir, "clip_item_${safeId}.$cleanExt")
    }

    fun findCachedClipboardImageFile(cacheDir: File, itemId: String): File? {
        val safeId = itemId.replace(Regex("[^A-Za-z0-9_-]"), "_")
        for (ext in listOf("png", "jpg", "jpeg")) {
            val exact = File(cacheDir, "clip_item_${safeId}.$ext")
            if (exact.exists() && exact.length() > 0) return exact
        }
        val shortPrefix = itemId.take(8)
        return cacheDir.listFiles { f ->
            f.isFile && (f.name.contains(safeId) || (shortPrefix.isNotBlank() && f.name.contains(shortPrefix)))
        }?.firstOrNull()
    }

    fun createShareIntentForClipboardItem(item: ClipboardItemDto): Intent {
        val intent = Intent(Intent.ACTION_SEND)
        if (item.type == "image") {
            val cacheDir = org.snow.capabilities.ClipboardHandler.getClipboardCacheDir(appContext)
            val file = findCachedClipboardImageFile(cacheDir, item.itemId)
            if (file != null && file.exists()) {
                val uri = androidx.core.content.FileProvider.getUriForFile(
                    appContext,
                    "${appContext.packageName}.fileprovider",
                    file
                )
                intent.type = if (file.extension.equals("jpg", ignoreCase = true) || file.extension.equals("jpeg", ignoreCase = true)) {
                    "image/jpeg"
                } else {
                    "image/png"
                }
                intent.putExtra(Intent.EXTRA_STREAM, uri)
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            } else {
                intent.type = "text/plain"
                intent.putExtra(Intent.EXTRA_TEXT, item.previewText)
            }
        } else {
            intent.type = "text/plain"
            intent.putExtra(Intent.EXTRA_TEXT, item.previewText)
        }
        return Intent.createChooser(intent, "Share via SNOW")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }

    fun shareClipboardItem(item: ClipboardItemDto, onComplete: ((Boolean, String?) -> Unit)? = null) {
        if (item.type != "image") {
            appContext.startActivity(createShareIntentForClipboardItem(item))
            onComplete?.invoke(true, null)
            return
        }
        val cacheDir = org.snow.capabilities.ClipboardHandler.getClipboardCacheDir(appContext)
        val cached = findCachedClipboardImageFile(cacheDir, item.itemId)
        if (cached != null && cached.exists()) {
            appContext.startActivity(createShareIntentForClipboardItem(item))
            onComplete?.invoke(true, null)
            return
        }
        val client = serviceRef?.client
        val peerCtx = resolveTargetPeerContext()
        val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)
        val fallbackTransferPort = resolveActiveTransferPort(peerCtx?.deviceId)
        val targetHost = peerCtx?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ?: client?.currentTargetHost?.takeIf { it.isNotBlank() } ?: connectedHost
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            onComplete?.invoke(false, "Connect to host to share uncached clipboard image.")
            return
        }
        sendToActivePeerOrRelay("clipboard_buffer_apply", mapOf("item_id" to item.itemId, "target" to identity.deviceId, "stage_only" to true), peerCtx?.deviceId) { resp ->
            if (!resp.isSuccess) {
                repoScope.launch(Dispatchers.Main) {
                    onComplete?.invoke(false, resp.error?.message ?: "Failed preparing clipboard image")
                }
                return@sendToActivePeerOrRelay
            }
            val data = resp.payload?.get("data") as? Map<*, *> ?: resp.payload
            val transferId = data?.get("transfer_id") as? String
            val sha256 = (data?.get("sha256") as? String) ?: ""
            val transferPort = (data?.get("transfer_port") as? Number)?.toInt() ?: fallbackTransferPort
            val mimeType = data?.get("mime_type") as? String
            if (transferId.isNullOrBlank()) {
                repoScope.launch(Dispatchers.Main) {
                    onComplete?.invoke(false, "Image transfer ID unavailable")
                }
                return@sendToActivePeerOrRelay
            }
            repoScope.launch(Dispatchers.IO) {
                val ext = if (mimeType?.contains("jpeg") == true || mimeType?.contains("jpg") == true) "jpg" else "png"
                val localFile = clipboardImageCacheFile(cacheDir, item.itemId, ext)
                org.snow.capabilities.ClipboardHandler.pruneImageCache(cacheDir, preserveFileName = localFile.name)
                val dlRes = if (transferClient != null && targetHost.isNotBlank()) {
                    transferClient.downloadFile(
                        serverHost = targetHost,
                        transferPort = transferPort,
                        transferId = transferId,
                        destinationFile = localFile,
                        expectedSha256 = sha256
                    )
                } else null
                repoScope.launch(Dispatchers.Main) {
                    if (dlRes is FileTransferClient.TransferResult.Success) {
                        appContext.startActivity(createShareIntentForClipboardItem(item))
                        onComplete?.invoke(true, null)
                    } else {
                        onComplete?.invoke(false, "Failed downloading image for sharing")
                    }
                }
            }
        }
    }

    // --- Terminal Console with Stage 19A Confirmation Tickets ---

    fun executeTerminalCommand(
        command: String,
        ticket: String? = null,
        onResult: (TerminalResult) -> Unit = {}
    ) {
        val peerCtx = resolveTargetPeerContext()
        val cleanCmd = command.trim()
        if (cleanCmd.isEmpty()) {
            onResult(TerminalResult.Error("Command cannot be empty."))
            return
        }

        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            onResult(TerminalResult.Error("Desktop core is not connected."))
            return
        }

        val currentLines = _terminalState.value.outputLines.toMutableList()
        currentLines.add(TerminalOutputLine("$ $cleanCmd", isSystem = true))

        _terminalState.value = _terminalState.value.copy(
            isRunning = true,
            activeCommand = cleanCmd,
            outputLines = currentLines
        )

        val params = mutableMapOf<String, Any>(
            "command" to cleanCmd,
            "confirmed" to true
        )
        if (ticket != null) {
            params["confirmation_ticket"] = ticket
        }

        appendLog("INFO", TAG, "Executing terminal command: $cleanCmd")

        sendToActivePeerOrRelay("desktop_exec", params, peerCtx?.deviceId, 30_000L) { resp ->
            repoScope.launch {
                val payload = resp.payload
                val data = payload?.get("data") as? Map<*, *>
                val opStatus = (data?.get("status") as? String) ?: (payload?.get("status") as? String)
                val stdout = (data?.get("stdout") as? String) ?: ""
                val stderr = (data?.get("stderr") as? String) ?: ""
                val exitCode = (data?.get("exit_code") as? Number)?.toInt()
                val err = payload?.get("error") as? String ?: data?.get("error") as? String

                if (opStatus == "CONFIRMATION_REQUIRED") {
                    val serverTicket = data?.get("confirmation_ticket") as? String
                    appendLog("WARN", TAG, "Command requires owner confirmation. Ticket received.")
                    _terminalState.value = _terminalState.value.copy(
                        isRunning = false,
                        pendingTicket = serverTicket,
                        pendingCommand = cleanCmd
                    )
                    onResult(TerminalResult.ConfirmationRequired(cleanCmd, serverTicket))
                    return@launch
                }

                val newLines = _terminalState.value.outputLines.toMutableList()
                if (stdout.isNotEmpty()) {
                    newLines.add(TerminalOutputLine(stdout, isStderr = false))
                }
                if (stderr.isNotEmpty()) {
                    newLines.add(TerminalOutputLine(stderr, isStderr = true))
                }
                if (err != null && stdout.isEmpty() && stderr.isEmpty()) {
                    newLines.add(TerminalOutputLine("Error: $err", isStderr = true))
                }

                _terminalState.value = _terminalState.value.copy(
                    isRunning = false,
                    activeCommand = null,
                    exitCode = exitCode,
                    outputLines = newLines,
                    pendingTicket = null,
                    pendingCommand = null
                )

                if (resp.isSuccess) {
                    onResult(TerminalResult.Success(stdout, stderr, exitCode ?: 0))
                } else {
                    onResult(TerminalResult.Failed(err ?: "Command execution failed", exitCode))
                }
            }
        }
    }

    fun cancelTerminalCommand() {
        _terminalState.value = _terminalState.value.copy(
            isRunning = false,
            activeCommand = null,
            pendingTicket = null,
            pendingCommand = null
        )
        appendLog("INFO", TAG, "Terminal command cancelled by user.")
    }

    // --- Files Explorer and Transfers ---

    @JvmOverloads
    fun listPeerDirectory(
        path: String = "",
        hideHidden: Boolean = true,
        targetDeviceId: String? = null,
        onResult: (List<PcFileItem>?, String?) -> Unit
    ) {
        val peerCtx = resolveTargetPeerContext(targetDeviceId)
        val savedDev = (targetDeviceId?.let { id ->
            _savedDevices.value.firstOrNull { it.deviceId.equals(id, true) || (!it.snowId.isNullOrBlank() && it.snowId.equals(id, true)) }
        }) ?: activeSelectedDevice()
        val devType = resolveTargetDeviceType(savedDev, _uiConnectionState.value)
        if (devType == TargetDeviceType.NONE && peerCtx == null) {
            onResult(null, "Not connected to peer device.")
            return
        }
        val effectiveIsAndroid = devType == TargetDeviceType.ANDROID_PEER ||
            peerCtx?.deviceType.equals("phone", ignoreCase = true) ||
            peerCtx?.deviceType.equals("android", ignoreCase = true)
        val effectiveTargetId = peerCtx?.deviceId ?: savedDev?.deviceId ?: targetDeviceId

        val action = if (effectiveIsAndroid) "file_list" else "desktop_file_list"
        val params = mutableMapOf<String, Any?>()
        if (effectiveIsAndroid) {
            val cleanSubpath = path.trim().replace('\\', '/').trim('/')
            if (cleanSubpath.isNotBlank()) {
                params["path"] = cleanSubpath
                params["subpath"] = cleanSubpath
            }
            params["show_hidden"] = !hideHidden
            params["scope"] = "auto"
            params["principal"] = "OWNER_MANUAL"
        } else {
            if (path.isNotBlank()) {
                params["path"] = path
                params["directory_path"] = path
            }
            params["hide_hidden"] = hideHidden
        }

        repoScope.launch {
            val (resMap, err) = dispatchBidirectionalPeerAction(effectiveTargetId, action, params)
            if (err != null || resMap == null) {
                withContext(Dispatchers.Main) {
                    onResult(null, err ?: "Failed listing directory.")
                }
                return@launch
            }
            val data = (resMap["data"] as? Map<*, *>) ?: resMap
            val statusStr = (data["status"] as? String).orEmpty()
            val errorStr = (data["error"] as? String).orEmpty()
            if (effectiveIsAndroid && errorStr.isNotBlank() && !statusStr.equals("success", ignoreCase = true)) {
                withContext(Dispatchers.Main) {
                    onResult(null, errorStr)
                }
                return@launch
            }
            val currentDir = (data["directory"] as? String)?.takeIf { it.isNotBlank() }
                ?: (data["subpath"] as? String)?.takeIf { it.isNotBlank() }
                ?: path
            val filesList = (data["files"] ?: data["items"]) as? List<*> ?: emptyList<Any>()
            val items = parsePeerFileItems(filesList, currentDir, hideHidden, isAndroid = effectiveIsAndroid)
            withContext(Dispatchers.Main) {
                onResult(items, null)
            }
        }
    }

    private fun parsePeerFileItems(
        filesList: List<*>,
        currentDir: String,
        hideHidden: Boolean,
        isAndroid: Boolean
    ): List<PcFileItem> {
        val items = filesList.mapNotNull { raw ->
            val m = raw as? Map<*, *> ?: return@mapNotNull null
            val name = m["name"] as? String ?: "unknown"
            val type = (m["type"] as? String) ?: (m["item_type"] as? String)
            val isDir = type.equals("directory", ignoreCase = true) ||
                type.equals("dir", ignoreCase = true) ||
                type.equals("folder", ignoreCase = true) ||
                (m["is_dir"] as? Boolean == true) ||
                (m["is_directory"] as? Boolean == true) ||
                (m["isDirectory"] as? Boolean == true)
            val sizeBytes = (m["size_bytes"] as? Number)?.toLong()
                ?: (m["size"] as? Number)?.toLong() ?: 0L

            val explicitPath = m["path"] as? String
            val itemPath = if (!explicitPath.isNullOrBlank()) {
                explicitPath
            } else {
                val sep = if (isAndroid || currentDir.contains("/")) "/" else "\\"
                val cleanDir = currentDir.trimEnd('\\', '/')
                if (cleanDir.isEmpty()) name else "$cleanDir$sep$name"
            }

            val isHidden = name.startsWith(".") || name.startsWith("$") ||
                name.equals("System Volume Information", ignoreCase = true) ||
                name.equals("Documents and Settings", ignoreCase = true) ||
                name.equals("pagefile.sys", ignoreCase = true) ||
                name.equals("swapfile.sys", ignoreCase = true) ||
                name.equals("hiberfil.sys", ignoreCase = true) ||
                name.equals("DumpStack.log.tmp", ignoreCase = true) ||
                name.equals("Desktop.ini", ignoreCase = true) ||
                name.equals("Thumbs.db", ignoreCase = true) ||
                (m["is_hidden"] as? Boolean == true)

            PcFileItem(
                name = name,
                path = itemPath,
                isDirectory = isDir,
                size = sizeBytes,
                modified = (m["modified_at"] as? String) ?: (m["modified"] as? String) ?: (m["last_modified"]?.toString()),
                isHidden = isHidden
            )
        }
        return if (hideHidden) items.filterNot { it.isHidden } else items
    }

    fun listPcDirectory(
        path: String = "",
        hideHidden: Boolean = true,
        onResult: (List<PcFileItem>?, String?) -> Unit
    ) {
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            onResult(null, "Desktop not connected.")
            return
        }

        val params = mutableMapOf<String, Any>()
        if (path.isNotBlank()) {
            params["path"] = path
            params["directory_path"] = path
        }
        params["hide_hidden"] = hideHidden

        sendToActivePeerOrRelay("desktop_file_list", params, peerCtx?.deviceId) { resp ->
            repoScope.launch {
                if (resp.isSuccess) {
                    val data = (resp.payload?.get("data") as? Map<*, *>) ?: resp.payload
                    val currentDir = (data?.get("directory") as? String)?.takeIf { it.isNotBlank() } ?: path
                    val filesList = (data?.get("files") ?: data?.get("items")) as? List<*> ?: emptyList<Any>()
                    val resultItems = parsePeerFileItems(filesList, currentDir, hideHidden, isAndroid = false)
                    onResult(resultItems, null)
                } else {
                    val err = resp.payload?.get("error") as? String ?: "Failed listing directory"
                    onResult(null, err)
                }
            }
        }
    }

    fun startFileDownload(item: PcFileItem, onComplete: (Boolean, String?) -> Unit) {
        val client = serviceRef?.client
        val peerCtx = resolveTargetPeerContext()
        val effectiveTargetId = peerCtx?.deviceId
        val rawPeerHost = peerCtx?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ?: client?.currentTargetHost?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ?: connectedHost.takeIf { !DiscoveryManager.isRelayEndpoint(it) }
            ?: ""
        val fallbackHost = rawPeerHost
        val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)
        val rc = serviceRef?.relayClient
        val hasDirectPeerHost = peerCtx != null &&
            peerCtx.transportKind != "relay" &&
            !DiscoveryManager.isRelayEndpoint(peerCtx.host) &&
            fallbackHost.isNotBlank()
        val isRelayMode = peerCtx?.transportKind == "relay" ||
            DiscoveryManager.isRelayEndpoint(peerCtx?.host) ||
            (!hasDirectPeerHost && (client == null || client.connectionState.value != ConnectionState.CONNECTED) && rc?.isSessionAndTunnelVerified() == true) ||
            fallbackHost.isBlank()

        if ((recomputeEffectiveUiConnectionState() != ConnectionState.CONNECTED && peerCtx == null) ||
            (transferClient == null && !isRelayMode) ||
            (fallbackHost.isBlank() && !isRelayMode)
        ) {
            onComplete(false, "Peer device or file transfer client not ready.")
            return
        }

        val inFlightCount = _activeTransfers.value.count {
            it.status == "IN_PROGRESS" || it.status == "STARTING"
        }
        if (inFlightCount >= 3) {
            onComplete(false, "Maximum 3 concurrent transfers reached. Cancel or wait for one to finish.")
            return
        }

        val fallbackPort = resolveActiveTransferPort(effectiveTargetId)
        val routeBadge = if (isRelayMode) {
            "Remote • Uses Data"
        } else {
            resolveTransportBadge(if (fallbackPort > 0) "$fallbackHost:$fallbackPort" else fallbackHost)
        }

        appendLog("INFO", TAG, "Staging download for remote file: ${item.name} from ${fallbackHost.ifBlank { "relay" }}...")
        repoScope.launch {
            val stageReqData = mutableMapOf<String, Any?>("path" to item.path, "principal" to "OWNER_MANUAL")
            if (isRelayMode) stageReqData["relay_mode"] = true
            val (resMap, stageErr) = dispatchBidirectionalPeerAction(
                targetDeviceId = effectiveTargetId,
                action = "desktop_file_stage_download",
                data = stageReqData
            )
            if (stageErr != null || resMap == null) {
                val errMsg = stageErr ?: "Failed staging file"
                withContext(Dispatchers.Main) {
                    appendLog("ERROR", TAG, errMsg)
                    onComplete(false, errMsg)
                }
                return@launch
            }
            val data = (resMap["data"] as? Map<*, *>) ?: resMap
            val transferId = (data["transfer_id"] as? String)?.takeIf { it.isNotBlank() } ?: ""
            if (transferId.isBlank()) {
                withContext(Dispatchers.Main) {
                    onComplete(false, "Peer returned missing transfer_id for download.")
                }
                return@launch
            }
            val fileName = (data["file_name"] as? String)?.takeIf { it.isNotBlank() } ?: item.name
            val sha256 = data["sha256"] as? String ?: ""
            val transferPort = (data["transfer_port"] as? Number)?.toInt()?.takeIf { it in 1..65535 }
                ?: fallbackPort
            val resolvedHost = (data["host"] as? String)?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
                ?: fallbackHost
            val totalSize = (data["file_size"] as? Number)?.toLong()?.takeIf { it > 0L } ?: item.size
            val stageRelayRoute = isRelayMode || (data["relay_staged"] == true) || resolvedHost.isBlank()
            val effectiveBadge = if (stageRelayRoute) {
                "Remote • Uses Data"
            } else {
                resolveTransportBadge(if (transferPort > 0) "$resolvedHost:$transferPort" else resolvedHost)
            }

            val stagedFile = File(safFolderManager.getStagingDir(), "${transferId}_$fileName")
            val initialInfo = ActiveTransferInfo(
                transferId = transferId,
                fileName = fileName,
                direction = "DOWNLOAD",
                bytesTransferred = 0L,
                totalBytes = totalSize,
                status = "IN_PROGRESS",
                transportLabel = effectiveBadge,
                targetDeviceId = effectiveTargetId,
                serverTransferId = transferId
            )
            mutateActiveTransfers { list ->
                list.filterNot { it.transferId == transferId } + initialInfo
            }

            val dlJob = repoScope.launch(Dispatchers.IO) {
                try {
                    var dlRes: FileTransferClient.TransferResult? = null
                    if (!stageRelayRoute && transferClient != null && resolvedHost.isNotBlank()) {
                        dlRes = transferClient.downloadFile(
                            serverHost = resolvedHost,
                            transferPort = transferPort,
                            transferId = transferId,
                            destinationFile = stagedFile,
                            expectedSha256 = sha256,
                            onProgress = { progress ->
                                mutateActiveTransfers { list ->
                                    list.map { cur ->
                                        if (cur.transferId == transferId) {
                                            cur.copy(
                                                bytesTransferred = progress.bytesTransferred,
                                                totalBytes = progress.totalBytes,
                                                transportLabel = effectiveBadge
                                            )
                                        } else cur
                                    }
                                }
                            }
                        )
                    }
                    if (dlRes !is FileTransferClient.TransferResult.Success &&
                        dlRes !is FileTransferClient.TransferResult.Duplicate &&
                        rc != null &&
                        rc.isSessionAndTunnelVerified()
                    ) {
                        val pullTarget = effectiveTargetId ?: rc.targetPeerId
                        if (pullTarget.isNotBlank()) {
                            mutateActiveTransfers { list ->
                                list.map { if (it.transferId == transferId) it.copy(transportLabel = "Remote • Uses Data") else it }
                            }
                            if (data["relay_staged"] != true) {
                                rc.sendRequestAwait(
                                    pullTarget,
                                    "relay_file_pull",
                                    mapOf(
                                        "transfer_id" to transferId,
                                        "path" to item.path,
                                        "file_name" to fileName,
                                        "sha256" to sha256
                                    ),
                                    20_000L
                                )
                            }
                            val waitEnd = System.currentTimeMillis() + 30_000L
                            var completedFile = completedRelayDownloads.remove(transferId)
                                ?: serviceRef?.capabilityDispatcher?.fileHandler?.consumeStagedRelayFile(transferId)?.file
                            while (completedFile == null && System.currentTimeMillis() < waitEnd && activeTransferJobs[transferId]?.isCancelled != true) {
                                kotlinx.coroutines.delay(75L)
                                completedFile = completedRelayDownloads.remove(transferId)
                                    ?: serviceRef?.capabilityDispatcher?.fileHandler?.consumeStagedRelayFile(transferId)?.file
                            }
                            if (completedFile != null && completedFile.exists()) {
                                val actualSha = FileTransferClient.computeSha256(completedFile)
                                if (sha256.isBlank() || actualSha.equals(sha256, ignoreCase = true)) {
                                    completedFile.copyTo(stagedFile, overwrite = true)
                                    try { completedFile.delete() } catch (_: Exception) {}
                                    dlRes = FileTransferClient.TransferResult.Success(transferId = transferId, sha256 = actualSha, file = stagedFile)
                                } else {
                                    try { completedFile.delete() } catch (_: Exception) {}
                                    dlRes = FileTransferClient.TransferResult.Error(transferId, "Relay file SHA-256 verification failed.")
                                }
                            } else {
                                dlRes = FileTransferClient.TransferResult.Error(transferId, "Relay file transfer did not complete.")
                            }
                        }
                    }
                    dlRes = dlRes ?: FileTransferClient.TransferResult.Error(transferId, "Download failed")
                    withContext(Dispatchers.Main) {
                        when (dlRes) {
                            is FileTransferClient.TransferResult.Success -> {
                                val commitResult = safFolderManager.commitVerifiedDownload(stagedFile, fileName)
                                if (commitResult.isSuccess) {
                                    val savedPath = commitResult.getOrNull() ?: fileName
                                    mutateActiveTransfers { list ->
                                        list.map { if (it.transferId == transferId) it.copy(status = "COMPLETED") else it }
                                    }
                                    appendLog("INFO", TAG, "Download complete and committed to SAF: $savedPath")
                                    onComplete(true, savedPath)
                                    repoScope.launch {
                                        kotlinx.coroutines.delay(1500L)
                                        mutateActiveTransfers { list ->
                                            list.filterNot { it.transferId == transferId && it.status == "COMPLETED" }
                                        }
                                    }
                                } else {
                                    val commitErr = commitResult.exceptionOrNull()?.message ?: "Failed writing to SAF destination"
                                    mutateActiveTransfers { list ->
                                        list.map { if (it.transferId == transferId) it.copy(status = "FAILED") else it }
                                    }
                                    appendLog("ERROR", TAG, "SAF commit failed: $commitErr")
                                    onComplete(false, commitErr)
                                }
                            }
                            is FileTransferClient.TransferResult.Error -> {
                                if (dlRes.message.equals("Transfer cancelled", ignoreCase = true)) {
                                    mutateActiveTransfers { list -> list.filterNot { it.transferId == transferId } }
                                    onComplete(false, "Transfer cancelled")
                                } else {
                                    mutateActiveTransfers { list ->
                                        list.map { if (it.transferId == transferId) it.copy(status = "FAILED") else it }
                                    }
                                    appendLog("ERROR", TAG, "Download failed: ${dlRes.message}")
                                    onComplete(false, dlRes.message)
                                }
                            }
                            is FileTransferClient.TransferResult.Duplicate -> {
                                mutateActiveTransfers { list ->
                                    list.map { if (it.transferId == transferId) it.copy(status = "DUPLICATE") else it }
                                }
                                appendLog("WARN", TAG, "Duplicate file: ${dlRes.fileName}")
                                onComplete(true, dlRes.fileName)
                                repoScope.launch {
                                    kotlinx.coroutines.delay(1500L)
                                    mutateActiveTransfers { list ->
                                        list.filterNot { it.transferId == transferId && it.status == "DUPLICATE" }
                                    }
                                }
                            }
                        }
                    }
                } catch (_: kotlinx.coroutines.CancellationException) {
                    mutateActiveTransfers { list -> list.filterNot { it.transferId == transferId } }
                    withContext(Dispatchers.Main) {
                        onComplete(false, "Transfer cancelled")
                    }
                } catch (e: Exception) {
                    mutateActiveTransfers { list ->
                        list.map { if (it.transferId == transferId) it.copy(status = "FAILED") else it }
                    }
                    withContext(Dispatchers.Main) {
                        appendLog("ERROR", TAG, "Download error: ${e.message}")
                        onComplete(false, e.message)
                    }
                } finally {
                    activeTransferJobs.remove(transferId)
                }
            }
            activeTransferJobs[transferId] = dlJob
            activeDownloadJob = dlJob
        }
    }

    @JvmOverloads
    fun resolveActiveTransferPort(targetDeviceId: String? = null): Int {
        val cleanTarget = targetDeviceId?.trim()?.takeIf { it.isNotBlank() }
        if (cleanTarget != null) {
            _connectedPeerSessions.value.values.firstOrNull {
                it.deviceId.equals(cleanTarget, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(cleanTarget, ignoreCase = true))
            }?.let { sess ->
                if (sess.transferPort > 0) return sess.transferPort
                if (sess.deviceType.equals("phone", true) || sess.deviceType.equals("android", true)) {
                    return org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
                }
            }
            _savedDevices.value.firstOrNull {
                it.deviceId.equals(cleanTarget, ignoreCase = true) ||
                    (!it.snowId.isNullOrBlank() && it.snowId.equals(cleanTarget, ignoreCase = true))
            }?.let { saved ->
                if (saved.transferPort > 0) return saved.transferPort
                if (saved.isPhone) return org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
            }
        }
        val selected = activeSelectedDevice()
        if (selected != null) {
            if (selected.transferPort > 0) return selected.transferPort
            if (selected.isPhone) return org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
        }
        val client = activeClient()
        val activeId = client?.activeTargetDeviceId()
        val host = client?.currentTargetHost?.takeIf { it.isNotBlank() } ?: connectedHost
        val savedMatch = _savedDevices.value.firstOrNull { d ->
            (!activeId.isNullOrBlank() && d.deviceId.equals(activeId, ignoreCase = true)) ||
                (host.isNotBlank() && d.host == host && d.port == (client?.currentTargetPort ?: d.port))
        }
        if (savedMatch != null) {
            if (savedMatch.transferPort > 0) return savedMatch.transferPort
            if (savedMatch.isPhone) return org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
        }
        val discMatch = _discoveredPeers.value.firstOrNull { d ->
            (!activeId.isNullOrBlank() && d.deviceId.equals(activeId, ignoreCase = true)) ||
                (host.isNotBlank() && d.ipAddress == host)
        }
        if (discMatch != null && discMatch.transferPort > 0) {
            return discMatch.transferPort
        }
        val auth = _authState.value
        if (auth is AuthState.Authenticated) {
            val dtype = auth.peerDeviceType?.trim()?.lowercase()
            if (dtype == "android" || dtype == "phone") {
                return org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
            }
        }
        if (client?.currentTargetPort == org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT) {
            return org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
        }
        return 8766
    }

    fun startFileUpload(
        uri: android.net.Uri,
        fileName: String,
        fileSize: Long,
        onComplete: (Boolean, String?) -> Unit
    ) {
        val client = serviceRef?.client
        val peerCtx = resolveTargetPeerContext()
        val effectiveTargetId = peerCtx?.deviceId
        val targetHost = peerCtx?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ?: client?.currentTargetHost?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ?: connectedHost.takeIf { !DiscoveryManager.isRelayEndpoint(it) }
            ?: ""
        val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)
        val rc = serviceRef?.relayClient
        val hasDirectPeerHost = peerCtx != null &&
            peerCtx.transportKind != "relay" &&
            !DiscoveryManager.isRelayEndpoint(peerCtx.host) &&
            targetHost.isNotBlank()
        val isRelayMode = peerCtx?.transportKind == "relay" ||
            DiscoveryManager.isRelayEndpoint(peerCtx?.host) ||
            (!hasDirectPeerHost && (client == null || client.connectionState.value != ConnectionState.CONNECTED) && rc?.isSessionAndTunnelVerified() == true) ||
            targetHost.isBlank()

        if ((recomputeEffectiveUiConnectionState() != ConnectionState.CONNECTED && peerCtx == null) ||
            (transferClient == null && !isRelayMode) ||
            (targetHost.isBlank() && !isRelayMode)
        ) {
            onComplete(false, "Peer device or file transfer client not ready.")
            return
        }

        val inFlightCount = _activeTransfers.value.count {
            it.status == "IN_PROGRESS" || it.status == "STARTING"
        }
        if (inFlightCount >= 3) {
            onComplete(false, "Maximum 3 concurrent transfers reached. Cancel or wait for one to finish.")
            return
        }

        val transferPort = resolveActiveTransferPort(effectiveTargetId)
        val uploadTransferId = "upload_${UUID.randomUUID().toString().replace("-", "").take(12)}"
        val routeBadge = if (isRelayMode) {
            "Remote • Uses Data"
        } else {
            resolveTransportBadge(if (transferPort > 0) "$targetHost:$transferPort" else targetHost)
        }

        appendLog("INFO", TAG, "Starting file upload to peer (${targetHost.ifBlank { "relay" }}:$transferPort): $fileName ($fileSize bytes)...")
        mutateActiveTransfers { list ->
            list + ActiveTransferInfo(
                transferId = uploadTransferId,
                fileName = fileName,
                direction = "UPLOAD",
                bytesTransferred = 0L,
                totalBytes = fileSize,
                status = "IN_PROGRESS",
                transportLabel = routeBadge,
                targetDeviceId = effectiveTargetId
            )
        }

        val upJob = repoScope.launch(Dispatchers.IO) {
            try {
                var upRes: FileTransferClient.TransferResult? = null
                if (!isRelayMode && transferClient != null && targetHost.isNotBlank()) {
                    upRes = transferClient.uploadUri(
                        serverHost = targetHost,
                        transferPort = transferPort,
                        uri = uri,
                        fileName = fileName,
                        fileSize = fileSize,
                        onProgress = { progress ->
                            mutateActiveTransfers { list ->
                                list.map { cur ->
                                    if (cur.transferId == uploadTransferId) {
                                        cur.copy(
                                            bytesTransferred = progress.bytesTransferred,
                                            totalBytes = progress.totalBytes,
                                            transportLabel = routeBadge
                                        )
                                    } else cur
                                }
                            }
                        }
                    )
                }
                if (upRes !is FileTransferClient.TransferResult.Success &&
                    upRes !is FileTransferClient.TransferResult.Duplicate &&
                    rc != null &&
                    rc.isSessionAndTunnelVerified()
                ) {
                    val relayPeer = effectiveTargetId ?: rc.targetPeerId
                    if (relayPeer.isNotBlank()) {
                        if (fileSize > org.snow.network.RelayClient.MAX_RELAY_TRANSFER_BYTES) {
                            upRes = FileTransferClient.TransferResult.Error(uploadTransferId, "File exceeds 100 MiB Render Hub relay limit.")
                        } else {
                            mutateActiveTransfers { list ->
                                list.map { if (it.transferId == uploadTransferId) it.copy(transportLabel = "Remote • Uses Data") else it }
                            }
                            val sha = appContext.contentResolver.openInputStream(uri)?.use { FileTransferClient.computeSha256(it) }
                            if (sha == null) {
                                upRes = FileTransferClient.TransferResult.Error(uploadTransferId, "Unable to open source file stream.")
                            } else {
                                val relayRes = rc.sendStreamViaRelay(
                                    targetPeerId = relayPeer,
                                    streamOpener = {
                                        appContext.contentResolver.openInputStream(uri)
                                            ?: throw java.io.IOException("Unable to open file stream for '$fileName'")
                                    },
                                    totalSize = fileSize,
                                    transferId = uploadTransferId,
                                    kind = "file",
                                    fileName = fileName,
                                    sha256 = sha,
                                    progressCb = { sentBytes, totBytes ->
                                        mutateActiveTransfers { list ->
                                            list.map { cur ->
                                                if (cur.transferId == uploadTransferId) {
                                                    cur.copy(
                                                        bytesTransferred = sentBytes,
                                                        totalBytes = if (totBytes > 0L) totBytes else fileSize,
                                                        transportLabel = "Remote • Uses Data"
                                                    )
                                                } else cur
                                            }
                                        }
                                    },
                                    cancelCheck = { activeTransferJobs[uploadTransferId]?.isCancelled == true }
                                )
                                val rSt = (relayRes["status"] as? String)?.lowercase().orEmpty()
                                upRes = if (rSt == "ok" || rSt == "accepted" || rSt == "success") {
                                    FileTransferClient.TransferResult.Success(transferId = uploadTransferId, sha256 = sha, file = File(fileName))
                                } else {
                                    FileTransferClient.TransferResult.Error(uploadTransferId, (relayRes["error"] as? String) ?: "Relay upload failed.")
                                }
                            }
                        }
                    }
                }
                upRes = upRes ?: FileTransferClient.TransferResult.Error(uploadTransferId, "Upload failed")
                withContext(Dispatchers.Main) {
                    when (upRes) {
                        is FileTransferClient.TransferResult.Success -> {
                            mutateActiveTransfers { list ->
                                list.map { if (it.transferId == uploadTransferId) it.copy(status = "COMPLETED") else it }
                            }
                            appendLog("INFO", TAG, "Upload complete: $fileName (SHA-256: ${upRes.sha256.take(8)}...)")
                            onComplete(true, fileName)
                            repoScope.launch {
                                kotlinx.coroutines.delay(1500L)
                                mutateActiveTransfers { list ->
                                    list.filterNot { it.transferId == uploadTransferId && it.status == "COMPLETED" }
                                }
                            }
                        }
                        is FileTransferClient.TransferResult.Duplicate -> {
                            mutateActiveTransfers { list ->
                                list.map { if (it.transferId == uploadTransferId) it.copy(status = "DUPLICATE") else it }
                            }
                            appendLog("WARN", TAG, "File already exists on peer: $fileName")
                            onComplete(true, fileName)
                            repoScope.launch {
                                kotlinx.coroutines.delay(1500L)
                                mutateActiveTransfers { list ->
                                    list.filterNot { it.transferId == uploadTransferId && it.status == "DUPLICATE" }
                                }
                            }
                        }
                        is FileTransferClient.TransferResult.Error -> {
                            if (upRes.message.equals("Transfer cancelled", ignoreCase = true)) {
                                mutateActiveTransfers { list -> list.filterNot { it.transferId == uploadTransferId } }
                                onComplete(false, "Transfer cancelled")
                            } else {
                                mutateActiveTransfers { list ->
                                    list.map { if (it.transferId == uploadTransferId) it.copy(status = "FAILED") else it }
                                }
                                appendLog("ERROR", TAG, "Upload failed: ${upRes.message}")
                                onComplete(false, upRes.message)
                            }
                        }
                    }
                }
            } catch (_: kotlinx.coroutines.CancellationException) {
                mutateActiveTransfers { list -> list.filterNot { it.transferId == uploadTransferId } }
                withContext(Dispatchers.Main) {
                    onComplete(false, "Transfer cancelled")
                }
            } catch (e: Exception) {
                mutateActiveTransfers { list ->
                    list.map { if (it.transferId == uploadTransferId) it.copy(status = "FAILED") else it }
                }
                withContext(Dispatchers.Main) {
                    appendLog("ERROR", TAG, "Upload error: ${e.message}")
                    onComplete(false, e.message)
                }
            } finally {
                activeTransferJobs.remove(uploadTransferId)
            }
        }
        activeTransferJobs[uploadTransferId] = upJob
        activeDownloadJob = upJob
    }

    fun cancelTransfer(transferId: String) {
        val cleanId = transferId.trim()
        if (cleanId.isEmpty()) return
        val match = _activeTransfers.value.firstOrNull {
            it.transferId == cleanId || it.serverTransferId == cleanId
        }
        val uiId = match?.transferId ?: cleanId
        val remoteId = match?.serverTransferId ?: uiId
        appendLog("INFO", TAG, "User cancelled transfer: ${match?.fileName ?: uiId}")
        serviceRef?.transferClient?.cancelTransfer(remoteId)
        _fileTransferClient?.cancelTransfer(remoteId)
        serviceRef?.relayClient?.cancelTransfer(remoteId)
        if (uiId != remoteId) {
            serviceRef?.transferClient?.cancelTransfer(uiId)
            _fileTransferClient?.cancelTransfer(uiId)
            serviceRef?.relayClient?.cancelTransfer(uiId)
        }
        activeTransferJobs.remove(uiId)?.cancel()
        mutateActiveTransfers { list -> list.filterNot { it.transferId == uiId || it.serverTransferId == cleanId } }
    }

    fun dismissTransfer(transferId: String) {
        val cleanId = transferId.trim()
        if (cleanId.isEmpty()) return
        val current = _activeTransfers.value.firstOrNull {
            it.transferId == cleanId || it.serverTransferId == cleanId
        } ?: return
        if (current.status == "IN_PROGRESS" || current.status == "STARTING") {
            cancelTransfer(current.transferId)
        } else {
            mutateActiveTransfers { list -> list.filterNot { it.transferId == current.transferId } }
        }
    }

    fun cancelActiveTransfer() {
        val activeIds = _activeTransfers.value
            .filter { it.status == "IN_PROGRESS" || it.status == "STARTING" }
            .map { it.transferId }
        val primary = _activeTransfer.value
        if (primary == null && activeIds.isEmpty()) return
        appendLog("INFO", TAG, "User cancelled active transfer(s): ${primary?.fileName ?: activeIds.joinToString()}")
        serviceRef?.transferClient?.cancelActiveTransfer()
        _fileTransferClient?.cancelActiveTransfer()
        activeTransferJobs.values.forEach { it.cancel() }
        activeTransferJobs.clear()
        activeDownloadJob?.cancel()
        activeDownloadJob = null
        mutateActiveTransfers { list ->
            list.filterNot { it.status == "IN_PROGRESS" || it.status == "STARTING" || it.transferId == primary?.transferId }
        }
    }

    fun dismissActiveTransfer() {
        val current = _activeTransfer.value ?: return
        if (current.status == "IN_PROGRESS" || current.status == "STARTING") {
            cancelActiveTransfer()
        } else {
            dismissTransfer(current.transferId)
        }
    }

    // --- Logging ---

    fun appendLog(level: String, tag: String, message: String) {
        val entry = UiLogEntry(
            timestamp = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date()),
            level = level,
            tag = tag,
            message = message
        )
        val updated = _logs.value.takeLast(100) + entry
        _logs.value = updated
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }

    // --- Approvals Feed (Phase 24) ---

    fun onApprovalEventReceived() {
        refreshPendingApprovals(force = true)
    }

    fun setAndroidRemoteMcpEnabled(enabled: Boolean) {
        appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(org.snow.mcp.AndroidRemoteMcpController.PREF_KEY_ANDROID_REMOTE_MCP_ENABLED, enabled)
            .apply()
        _androidRemoteMcpEnabled.value = enabled
        serviceRef?.androidRemoteMcpController?.setEnabled(enabled)
    }

    fun revokeAuthorizedOAuthClient(clientId: String): Boolean {
        val ok = serviceRef?.androidRemoteMcpController?.revokeAuthorizedClient(clientId) ?: false
        syncMergedPendingApprovals()
        return ok
    }

    fun syncMergedPendingApprovals(remoteItems: List<PendingApprovalItem>? = null) {
        if (remoteItems != null) {
            lastCorePendingApprovals = remoteItems
        } else if (_uiConnectionState.value != ConnectionState.CONNECTED) {
            lastCorePendingApprovals = emptyList()
        }
        val localItems = serviceRef?.androidRemoteMcpController?.listLocalApprovalItems().orEmpty()
        val combined = (localItems + lastCorePendingApprovals).distinctBy { it.requestId }
        _pendingApprovals.value = combined
        _pendingApprovalsCount.value = combined.size + _pendingMembershipProposals.value.size
    }

    fun refreshPendingApprovals(
        force: Boolean = false,
        callback: ((Result<List<PendingApprovalItem>>) -> Unit)? = null
    ) {
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            syncMergedPendingApprovals(emptyList())
            callback?.invoke(Result.success(_pendingApprovals.value))
            return
        }
        if (!approvalsFetchInFlight.compareAndSet(false, true)) {
            if (force) {
                approvalsPendingQueued.set(true)
            }
            callback?.invoke(Result.success(_pendingApprovals.value))
            return
        }

        val epoch = approvalsEpoch.get()
        val sent = sendToActivePeerOrRelay("approval_list", emptyMap(), peerCtx?.deviceId) { resp ->
            repoScope.launch {
                try {
                    if (resp.isSuccess) {
                        val rawList = resp.payload?.get("requests") as? List<*> ?: emptyList<Any>()
                        val items = rawList.filterIsInstance<Map<String, Any?>>().map { m ->
                            PendingApprovalItem(
                                requestId = m["request_id"] as? String ?: "",
                                principal = m["principal"] as? String ?: "AI_MCP",
                                action = m["action"] as? String ?: "",
                                targetDevice = m["target_device"] as? String ?: "local",
                                riskLevel = m["risk_level"] as? String ?: "MEDIUM",
                                reason = m["reason"] as? String ?: "",
                                timeRemainingSeconds = (m["time_remaining_seconds"] as? Number)?.toDouble() ?: 0.0,
                                sanitizedParams = (m["sanitized_params"] as? Map<*, *>)?.entries?.associate {
                                    it.key.toString() to it.value
                                } ?: emptyMap()
                            )
                        }
                        if (approvalsEpoch.get() == epoch && _uiConnectionState.value == ConnectionState.CONNECTED) {
                            syncMergedPendingApprovals(items)
                        }
                        callback?.invoke(Result.success(_pendingApprovals.value))
                    } else {
                        syncMergedPendingApprovals()
                        val err = resp.error?.message ?: (resp.payload?.get("error") as? String) ?: "Failed fetching approvals"
                        callback?.invoke(Result.failure(RuntimeException(err)))
                    }
                } finally {
                    approvalsFetchInFlight.set(false)
                    if (approvalsPendingQueued.getAndSet(false) &&
                        approvalsEpoch.get() == epoch &&
                        _uiConnectionState.value == ConnectionState.CONNECTED
                    ) {
                        refreshPendingApprovals(force = false)
                    }
                }
            }
        }
        if (!sent) {
            approvalsFetchInFlight.set(false)
            callback?.invoke(Result.success(_pendingApprovals.value))
        }
    }

    fun fetchPendingApprovals(callback: (Result<List<PendingApprovalItem>>) -> Unit) {
        refreshPendingApprovals(force = true, callback = callback)
    }

    fun resolveApproval(requestId: String, decision: String, callback: (Result<String>) -> Unit) {
        val cleanDecision = decision.trim().uppercase()
        val localResult = serviceRef?.androidRemoteMcpController?.tryResolveLocalApproval(requestId, cleanDecision)
        if (localResult != null) {
            if (localResult) {
                syncMergedPendingApprovals()
                callback(Result.success(cleanDecision))
            } else {
                callback(Result.failure(IllegalStateException("Approval request expired or already resolved.")))
            }
            return
        }

        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            callback(Result.failure(IllegalStateException("Not connected to SNOW Desktop Core.")))
            return
        }

        val data = mapOf("request_id" to requestId, "decision" to cleanDecision)
        sendToActivePeerOrRelay("approval_resolve", data, peerCtx?.deviceId) { resp ->
            repoScope.launch {
                if (resp.isSuccess) {
                    val remaining = lastCorePendingApprovals.filter { it.requestId != requestId }
                    syncMergedPendingApprovals(remaining)
                    refreshPendingApprovals(force = true)
                    val msg = resp.payload?.get("message") as? String ?: cleanDecision
                    callback(Result.success(msg))
                } else {
                    val err = resp.error?.message ?: (resp.payload?.get("message") as? String) ?: "Resolution failed"
                    callback(Result.failure(RuntimeException(err)))
                }
            }
        }
    }

    // --- Direct Phone-to-Phone Host Mode (Phase 27) ---

    fun isPeerHostEnabled(): Boolean = serviceRef?.peerHostManager?.isHostModeSettingEnabled() ?: false
    fun isPeerHostActive(): Boolean = serviceRef?.peerHostManager?.isHostModeActive() ?: false
    fun getPeerHostManager(): org.snow.network.AndroidPeerHostManager? = serviceRef?.peerHostManager

    fun getCachedClipboardImageFile(itemId: String): File? {
        val cacheDir = org.snow.capabilities.ClipboardHandler.getClipboardCacheDir(appContext)
        return findCachedClipboardImageFile(cacheDir, itemId)
    }

    private fun prefetchClipboardThumbnails(items: List<ClipboardItemDto>) {
        val client = serviceRef?.client
        val peerCtx = resolveTargetPeerContext()
        val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)
        val fallbackTransferPort = resolveActiveTransferPort(peerCtx?.deviceId)
        val targetHost = peerCtx?.host?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ?: client?.currentTargetHost?.takeIf { it.isNotBlank() && !DiscoveryManager.isRelayEndpoint(it) }
            ?: connectedHost.takeIf { !DiscoveryManager.isRelayEndpoint(it) }
            ?: ""
        if (targetHost.isBlank() || transferClient == null) return

        val cacheDir = org.snow.capabilities.ClipboardHandler.getClipboardCacheDir(appContext)
        items.filter { it.type == "image" && it.itemId.isNotBlank() && it.sizeBytes in 1L..MAX_CLIPBOARD_IMAGE_BYTES }
            .take(4)
            .forEach { item ->
                if (findCachedClipboardImageFile(cacheDir, item.itemId) != null) return@forEach
                if (!inFlightThumbnails.add(item.itemId)) return@forEach

                sendToActivePeerOrRelay(
                    "clipboard_buffer_apply",
                    mapOf("item_id" to item.itemId, "target" to identity.deviceId, "stage_only" to true),
                    peerCtx?.deviceId
                ) { resp ->
                    if (!resp.isSuccess) {
                        inFlightThumbnails.remove(item.itemId)
                        return@sendToActivePeerOrRelay
                    }
                    val data = resp.payload?.get("data") as? Map<*, *> ?: resp.payload
                    val transferId = data?.get("transfer_id") as? String
                    val sha256 = (data?.get("sha256") as? String) ?: ""
                    val transferPort = (data?.get("transfer_port") as? Number)?.toInt() ?: fallbackTransferPort
                    val mimeType = data?.get("mime_type") as? String
                    if (transferId.isNullOrBlank()) {
                        inFlightThumbnails.remove(item.itemId)
                        return@sendToActivePeerOrRelay
                    }
                    repoScope.launch(Dispatchers.IO) {
                        try {
                            val ext = if (mimeType?.contains("jpeg") == true || mimeType?.contains("jpg") == true) "jpg" else "png"
                            val localFile = clipboardImageCacheFile(cacheDir, item.itemId, ext)
                            val dlRes = transferClient.downloadFile(
                                serverHost = targetHost,
                                transferPort = transferPort,
                                transferId = transferId,
                                destinationFile = localFile,
                                expectedSha256 = sha256
                            )
                            if (dlRes is FileTransferClient.TransferResult.Success) {
                                _clipboardThumbnailVersion.value = _clipboardThumbnailVersion.value + 1
                            }
                        } finally {
                            inFlightThumbnails.remove(item.itemId)
                        }
                    }
                }
            }
    }

    @JvmOverloads
    fun generatePeerHostQrJson(includePin: Boolean = false): String? {
        val service = serviceRef ?: return null
        val hubUrl = try { getDefaultHubUrl() } catch (_: Exception) { null }
        return service.peerHostManager.generatePairingQrJson(
            localDeviceId = identity.deviceId,
            snowId = canonicalSnowId,
            networkId = getEffectiveNetworkId(),
            version = 2,
            hubUrl = hubUrl,
            includePin = includePin
        )
    }

    @JvmOverloads
    fun preparePeerHostPairingQr(includePin: Boolean = false, onReady: (qrJson: String?, error: String?) -> Unit) {
        val service = serviceRef
        if (service == null) {
            onReady(null, "Background service starting; retry in a moment.")
            return
        }
        val mgr = service.peerHostManager
        val hubUrl = try { getDefaultHubUrl() } catch (_: Exception) { null }
        repoScope.launch(Dispatchers.IO) {
            mgr.setHostModeSettingEnabled(true)
            service.startPeerHost()
            // Ensure ephemeral pairing token/PIN exists and register /v1/rendezvous/open BEFORE generating QR v2
            if (includePin && mgr.getCurrentEphemeralPinInfo() == null) {
                mgr.generatePairingPin()
            }
            val activeHtok = mgr.getCurrentHandshakeTokenInfo()?.first ?: mgr.generateHandshakeToken(getEffectiveNetworkId())
            val activePin = mgr.getCurrentEphemeralPinInfo()?.first.orEmpty()
            val rdvId = if (!hubUrl.isNullOrBlank()) {
                mgr.registerRendezvousSlotSync(pin = activePin, handshakeToken = activeHtok, timeoutMs = 5_000L)
            } else {
                null
            }
            service.ensureStandbyRelayForPairing()
            val generated = mgr.generatePairingQrJson(
                localDeviceId = identity.deviceId,
                snowId = canonicalSnowId,
                networkId = getEffectiveNetworkId(),
                version = 2,
                hubUrl = hubUrl,
                rdvId = rdvId,
                includePin = includePin
            )
            repoScope.launch(Dispatchers.Main) {
                if (!generated.isNullOrBlank()) {
                    onReady(generated, null)
                } else {
                    val err = mgr.hostState.value.errorMessage
                        ?: "Unable to initialize TLS identity or pairing endpoint for QR code."
                    onReady(null, err)
                }
            }
        }
    }

    fun cancelPeerHostPairing() {
        serviceRef?.peerHostManager?.cancelPairingPin()
    }

    fun startPeerHost() {
        val intent = Intent(appContext, SnowForegroundService::class.java).apply {
            action = SnowForegroundService.ACTION_START_PEER_HOST
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            appContext.startForegroundService(intent)
        } else {
            appContext.startService(intent)
        }
    }

    fun stopPeerHost() {
        val intent = Intent(appContext, SnowForegroundService::class.java).apply {
            action = SnowForegroundService.ACTION_STOP_PEER_HOST
        }
        appContext.startService(intent)
    }

    fun generatePeerHostPin(): String? {
        return serviceRef?.peerHostManager?.generatePairingPin()
    }

    // --- Phase 30 / Stage 4A / v7.1.1 Pass 2: Cross-Network Mesh & Federation ---

    private fun resolveActiveLocalNetworkForBridge(): SnowNetworkSummary? {
        syncNetworksStateFromLocalData()
        val adopted = _adoptedNetworkId.value?.trim()?.uppercase()
        return _networksState.value.firstOrNull { !adopted.isNullOrBlank() && it.networkId == adopted }
            ?: _networksState.value.firstOrNull()
    }

    @JvmOverloads
    fun createFederationBridgeCode(
        tier: String = "files_and_clipboard",
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, org.snow.network.FederationBridgeCode?, String?) -> Unit)? = null
    ) {
        if (org.snow.network.FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            onComplete?.invoke(false, null, "${org.snow.network.FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from creating federation bridges.")
            return
        }
        val activeNet = resolveActiveLocalNetworkForBridge()
        if (activeNet == null) {
            onComplete?.invoke(false, null, "Create or join a SNOW network before creating a Cross-Network Bridge.")
            return
        }
        val res = activeFederationManager().createBridgeCode(
            networkId = activeNet.networkId,
            networkName = activeNet.networkName,
            isLocalHead = activeNet.isLocalHead,
            tier = tier,
            principal = principal
        )
        if (!res.success || res.bridgeCode == null) {
            onComplete?.invoke(false, null, res.errorMessage ?: "Failed creating federation bridge code.")
            return
        }
        val codeObj = res.bridgeCode
        _activeBridgeInvite.value = codeObj
        val hostMgr = serviceRef?.peerHostManager
        serviceRef?.ensureStandbyRelayForPairing()
        if (hostMgr != null) {
            repoScope.launch(Dispatchers.IO) {
                hostMgr.openFederationRendezvousSlotSync(codeObj)
                _activeBridgeInvite.value = codeObj
                withContext(Dispatchers.Main) {
                    onComplete?.invoke(true, codeObj, null)
                }
            }
        } else {
            onComplete?.invoke(true, codeObj, null)
        }
    }

    @JvmOverloads
    fun refreshFederationBridgeCode(
        tier: String = _activeBridgeInvite.value?.tier ?: "files_and_clipboard",
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, org.snow.network.FederationBridgeCode?, String?) -> Unit)? = null
    ) {
        if (org.snow.network.FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            onComplete?.invoke(false, null, "${org.snow.network.FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from refreshing bridge codes.")
            return
        }
        val activeNet = resolveActiveLocalNetworkForBridge()
        if (activeNet == null) {
            onComplete?.invoke(false, null, "No active SNOW network.")
            return
        }
        if (!activeNet.isLocalHead) {
            onComplete?.invoke(false, null, "${org.snow.network.FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can refresh bridge codes.")
            return
        }
        val oldRdv = activeFederationManager().cancelActiveBridgeCode(isLocalHead = true, principal = principal)
        serviceRef?.peerHostManager?.cancelRendezvousSlotAsync(oldRdv, activeNet.networkId)
        _activeBridgeInvite.value = null
        createFederationBridgeCode(tier = tier, principal = principal, onComplete = onComplete)
    }

    @JvmOverloads
    fun cancelFederationBridgeCode(
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        if (org.snow.network.FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            onComplete?.invoke(false, "${org.snow.network.FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from cancelling bridge codes.")
            return
        }
        val activeNet = resolveActiveLocalNetworkForBridge()
        if (activeNet != null && !activeNet.isLocalHead) {
            onComplete?.invoke(false, "${org.snow.network.FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can cancel bridge codes.")
            return
        }
        val oldRdv = activeFederationManager().cancelActiveBridgeCode(isLocalHead = true, principal = principal)
        serviceRef?.peerHostManager?.cancelRendezvousSlotAsync(oldRdv, activeNet?.networkId.orEmpty())
        _activeBridgeInvite.value = null
        onComplete?.invoke(true, "Cancelled active federation bridge code.")
    }

    @JvmOverloads
    fun connectFederationBridge(
        targetNetworkId: String,
        code: String,
        tier: String = "files_and_clipboard",
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, org.snow.network.FederationBridgeGrant?, String?) -> Unit)? = null
    ) {
        if (org.snow.network.FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            onComplete?.invoke(false, null, "${org.snow.network.FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from connecting federation bridges.")
            return
        }
        val activeNet = resolveActiveLocalNetworkForBridge()
        if (activeNet == null) {
            onComplete?.invoke(false, null, "Create or join a SNOW network before bridging with another network.")
            return
        }
        if (!activeNet.isLocalHead) {
            onComplete?.invoke(false, null, "${org.snow.network.FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can connect Cross-Network Bridges.")
            return
        }
        val cleanTargetNet = targetNetworkId.trim().uppercase(Locale.ROOT)
        if (!cleanTargetNet.matches(Regex("^SNW-NET-[A-F0-9]{8}$"))) {
            onComplete?.invoke(false, null, "Enter a valid Target Network ID (SNW-NET-XXXXXXXX).")
            return
        }
        if (cleanTargetNet == activeNet.networkId) {
            onComplete?.invoke(false, null, "Cannot bridge a network to itself.")
            return
        }
        val cleanDigits = code.filter(Char::isDigit)
        if (cleanDigits.length != 9) {
            onComplete?.invoke(false, null, "Bridge code must be 9 digits (XXX-XXX-XXX).")
            return
        }
        val normTier = org.snow.network.FederationBridgePolicy.normalizeTier(tier, defaultTier = "invalid")
        if (normTier == "invalid" || normTier == "not_allowed") {
            onComplete?.invoke(false, null, "Select an allowed bridge tier (Full Control, Files & Clip, Files Only, or Clip Only).")
            return
        }

        val localSnow = runCatching { getPermanentDeviceKeyIdentity().snowId }.getOrNull().orEmpty()
        val localFp = _peerHostState.value.certFingerprint.replace(":", "").replace(" ", "").trim().uppercase(Locale.ROOT)
            .takeIf { it.length == 64 } ?: runCatching {
            org.snow.security.AndroidSelfSignedCertGenerator.loadOrCreate(activePeerHostCertStorage).fingerprint
                .replace(":", "").replace(" ", "").trim().uppercase(Locale.ROOT)
        }.getOrNull().orEmpty()
        val localEngineNet = activeConsentEngine().getNetwork(activeNet.networkId)
        val localRosterDevices = (localEngineNet?.toMap()?.get("members") as? List<*>) ?: activeNet.members.map {
            mapOf("device_id" to it.deviceId, "snow_id" to it.snowId, "device_name" to it.deviceName, "device_type" to it.deviceType)
        }
        val handshakePayload = mapOf<String, Any?>(
            "code" to cleanDigits,
            "federation_code" to cleanDigits,
            "source_network_id" to activeNet.networkId,
            "source_network_name" to activeNet.networkName,
            "target_network_id" to cleanTargetNet,
            "head_device_id" to identity.deviceId,
            "head_snow_id" to localSnow,
            "head_device_name" to identity.deviceName,
            "cert_fingerprint" to localFp,
            "tier" to normTier,
            "roster_devices" to localRosterDevices
        )

        fun recordPeerGrantFromResponse(respData: Map<String, Any?>, fallbackHostId: String, fallbackFp: String) {
            val gId = (respData["grant_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                ?: "fedg-${java.util.UUID.randomUUID().toString().replace("-", "").take(12)}"
            val peerNet = ((respData["network_id"] as? String) ?: cleanTargetNet).trim().uppercase(Locale.ROOT)
            val peerName = (respData["network_name"] as? String)?.trim()?.ifBlank { peerNet } ?: peerNet
            val peerHeadId = ((respData["head_device_id"] as? String) ?: fallbackHostId).trim()
            val peerHeadSnow = (respData["head_snow_id"] as? String)?.trim()?.uppercase(Locale.ROOT).orEmpty()
            val peerFp = ((respData["cert_fingerprint"] as? String) ?: fallbackFp)
                .replace(":", "").replace(" ", "").trim().uppercase(Locale.ROOT)
            val effTier = org.snow.network.FederationBridgePolicy.intersectTiers(
                normTier,
                (respData["tier"] as? String) ?: normTier
            )
            val rawRoster = (respData["roster_devices"] as? List<*>) ?: emptyList<Any>()
            val rDev = linkedSetOf<String>().apply { if (peerHeadId.isNotEmpty()) add(peerHeadId) }
            val rSnow = linkedSetOf<String>().apply { if (peerHeadSnow.isNotEmpty()) add(peerHeadSnow) }
            rawRoster.forEach { item ->
                val m = item as? Map<*, *> ?: return@forEach
                (m["device_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() }?.let { rDev.add(it) }
                (m["snow_id"] as? String)?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }?.let { rSnow.add(it) }
            }
            if (peerHeadId.isNotBlank() && peerFp.length == 64 && activeCertPinStorage.getPinnedFingerprintForDevice(peerHeadId) == null) {
                activeCertPinStorage.pinFingerprintForDevice(peerHeadId, peerFp)
            }
            val grant = org.snow.network.FederationBridgeGrant(
                grantId = gId,
                localNetworkId = activeNet.networkId,
                peerNetworkId = peerNet,
                peerNetworkName = peerName,
                peerHeadDeviceId = peerHeadId,
                peerHeadSnowId = peerHeadSnow,
                peerCertFingerprint = peerFp,
                tier = effTier,
                status = "ACTIVE",
                rosterDeviceIds = rDev,
                rosterSnowIds = rSnow
            )
            activeFederationManager().upsertGrant(grant)
            persistFederationGrantsSnapshot()
            refreshRoutingOnHub()
            onComplete?.invoke(true, grant, null)
        }

        val testHook = customFederationHandshakeExecutorForTest
        if (testHook != null) {
            testHook.invoke(cleanTargetNet, cleanDigits, normTier) { ok, respData, err ->
                if (ok && respData != null) {
                    recordPeerGrantFromResponse(respData, (respData["head_device_id"] as? String).orEmpty(), (respData["cert_fingerprint"] as? String).orEmpty())
                } else {
                    onComplete?.invoke(false, null, err ?: "Federation handshake failed.")
                }
            }
            return
        }

        // Redeem Render Hub federation rendezvous slot -> open E2E TLS tunnel -> send federation_bridge_handshake
        joinRendezvousOnboarding(
            federationCode = cleanDigits,
            allowDevLoopback = allowDevLoopbackForTest
        ) { okRdv, rdvData, errRdv ->
            if (!okRdv || rdvData == null) {
                onComplete?.invoke(false, null, errRdv ?: "Federation bridge code not found, expired, or locked.")
                return@joinRendezvousOnboarding
            }
            val returnedNet = (rdvData["network_id"] as? String)?.trim()?.uppercase(Locale.ROOT).orEmpty()
            if (returnedNet.isNotEmpty() && returnedNet != cleanTargetNet) {
                onComplete?.invoke(false, null, "Federation bridge network mismatch: code belongs to $returnedNet, not $cleanTargetNet.")
                return@joinRendezvousOnboarding
            }
            val rws = (rdvData["relay_ws_url"] as? String)?.trim().orEmpty()
            val hDevId = (rdvData["host_device_id"] as? String)?.trim().orEmpty()
            val hFp = (rdvData["host_cert_fingerprint"] as? String)?.replace(":", "")?.trim().orEmpty()
            val bTok = (rdvData["bootstrap_token"] as? String)?.trim().orEmpty()
            if (rws.isBlank() || hDevId.isBlank() || bTok.isBlank()) {
                onComplete?.invoke(false, null, "Incomplete rendezvous response for target Network Head.")
                return@joinRendezvousOnboarding
            }
            val usePub = rws.startsWith("wss://") && !rws.contains("127.0.0.1") && !rws.contains("localhost")
            val tunClient = org.snow.network.RelayClient(
                relayUrl = rws,
                deviceId = identity.deviceId,
                groupId = cleanTargetNet,
                ticket = "",
                targetPeerId = hDevId,
                certPinStorage = activeCertPinStorage,
                expectedPeerFingerprint = hFp.takeIf { it.length == 64 },
                isClientMode = (identity.deviceId < hDevId),
                scope = repoScope,
                bootstrapToken = bTok,
                networkId = cleanTargetNet,
                usePublicCaForOuterRelay = usePub
            ).apply {
                keyManagers = runCatching {
                    org.snow.security.AndroidSelfSignedCertGenerator.loadOrCreate(activePeerHostCertStorage).keyManagers
                }.getOrNull()
            }
            tunClient.onTunnelFailed = { tunErr ->
                tunClient.disconnect()
                repoScope.launch(Dispatchers.Main) {
                    onComplete?.invoke(false, null, tunErr)
                }
            }
            tunClient.onTunnelEstablished = {
                tunClient.sendRequest(hDevId, "federation_bridge_handshake", handshakePayload) { resp ->
                    tunClient.disconnect()
                    repoScope.launch(Dispatchers.Main) {
                        if (resp.isSuccess) {
                            val body = (resp.payload?.get("data") as? Map<*, *>)?.entries?.associate { it.key.toString() to it.value }
                                ?: resp.payload ?: emptyMap()
                            recordPeerGrantFromResponse(body, hDevId, hFp)
                        } else {
                            onComplete?.invoke(false, null, resp.error?.message ?: "Federation handshake rejected by peer Head.")
                        }
                    }
                }
            }
            tunClient.connect()
        }
    }

    @JvmOverloads
    fun updateFederationBridgeTier(
        grantId: String,
        tier: String,
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        if (org.snow.network.FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            onComplete?.invoke(false, "${org.snow.network.FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from updating bridge tiers.")
            return
        }
        val activeNet = resolveActiveLocalNetworkForBridge()
        val isHead = activeNet?.isLocalHead == true
        val res = activeFederationManager().updateGrantTier(grantId, tier, isLocalHead = isHead, principal = principal)
        if (!res.success || res.grant == null) {
            onComplete?.invoke(false, res.errorMessage ?: "Failed updating federation tier.")
            return
        }
        persistFederationGrantsSnapshot()
        if (res.grant.peerHeadDeviceId.isNotBlank()) {
            sendToActivePeerOrRelay(
                "federation_tier_update",
                mapOf("grant_id" to grantId, "tier" to res.grant.tier, "source_network_id" to res.grant.localNetworkId),
                res.grant.peerHeadDeviceId
            ) { _ -> }
        }
        refreshRoutingOnHub()
        onComplete?.invoke(true, "Updated bridge tier to ${res.grant.tier}.")
    }

    @JvmOverloads
    fun revokeFederationBridge(
        grantId: String,
        reason: String = "Revoked by Network Head",
        principal: String = "OWNER_MANUAL",
        onComplete: ((Boolean, String?) -> Unit)? = null
    ) {
        if (org.snow.network.FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            onComplete?.invoke(false, "${org.snow.network.FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from revoking federation bridges.")
            return
        }
        val activeNet = resolveActiveLocalNetworkForBridge()
        val isHead = activeNet?.isLocalHead == true
        val res = activeFederationManager().revokeGrant(grantId, isLocalHead = isHead, reason = reason, principal = principal)
        if (!res.success || res.grant == null) {
            onComplete?.invoke(false, res.errorMessage ?: "Failed revoking federation bridge.")
            return
        }
        persistFederationGrantsSnapshot()
        if (res.grant.peerHeadDeviceId.isNotBlank()) {
            sendToActivePeerOrRelay(
                "federation_revoke",
                mapOf("grant_id" to grantId, "reason" to reason, "source_network_id" to res.grant.localNetworkId),
                res.grant.peerHeadDeviceId
            ) { _ -> }
        }
        refreshRoutingOnHub()
        onComplete?.invoke(true, "Revoked bridge with ${res.grant.peerNetworkName}.")
    }

    fun onInboundFederationGrantEvent(action: String, data: Map<String, Any?>) {
        persistFederationGrantsSnapshot()
        refreshRoutingOnHub()
        appendLog("INFO", TAG, "Federation state updated via $action")
    }

    fun createFederationInvite(
        allowedCapabilities: List<String>? = null,
        allowedDeviceIds: List<String>? = null,
        ttlSeconds: Int = 600,
        grantTtlSeconds: Int = 86400,
        onComplete: (Boolean, Map<String, Any?>?, String?) -> Unit
    ) {
        val peerCtx = resolveTargetPeerContext()
        val availability = evaluateShareCodeEligibility(_uiConnectionState.value, _authState.value)
        val hasRelayPeer = peerCtx != null && serviceRef?.relayClient?.isSessionAndTunnelVerified() == true
        if (!availability.allowed && !hasRelayPeer) {
            onComplete(false, null, availability.reason ?: "Desktop not connected.")
            return
        }

        val data = mutableMapOf<String, Any>(
            "ttl_seconds" to ttlSeconds,
            "grant_ttl_seconds" to grantTtlSeconds
        )
        allowedCapabilities?.let { data["allowed_capabilities"] = it }
        allowedDeviceIds?.let { data["allowed_device_ids"] = it }

        sendToActivePeerOrRelay("federation_create_invite", data, peerCtx?.deviceId) { resp ->
            repoScope.launch {
                if (resp.isSuccess) {
                    onComplete(true, resp.payload, null)
                } else {
                    val err = resp.error?.message ?: "Failed to create federation invite."
                    onComplete(false, null, err)
                }
            }
        }
    }

    fun acceptFederationInvite(
        inviteCode: String,
        peerNetworkId: String? = null,
        peerNetworkName: String? = null,
        onComplete: (Boolean, Map<String, Any?>?, String?) -> Unit
    ) {
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            onComplete(false, null, "Desktop not connected.")
            return
        }

        val data = mutableMapOf<String, Any>("code" to inviteCode)
        peerNetworkId?.let { data["peer_network_id"] = it }
        peerNetworkName?.let { data["peer_network_name"] = it }

        sendToActivePeerOrRelay("federation_accept_invite", data, peerCtx?.deviceId) { resp ->
            repoScope.launch {
                if (resp.isSuccess) {
                    onComplete(true, resp.payload, null)
                } else {
                    val err = resp.error?.message ?: "Failed to accept federation invite."
                    onComplete(false, null, err)
                }
            }
        }
    }

    fun listFederationGrants(
        activeOnly: Boolean = false,
        onComplete: (Boolean, List<Map<String, Any?>>?, String?) -> Unit
    ) {
        val localGrants = activeFederationManager().listGrants(activeOnly = activeOnly).map { it.toMap() }
        _federationGrants.value = activeFederationManager().listGrants(activeOnly = false).map { it.toMap() }
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            onComplete(true, localGrants, null)
            return
        }

        sendToActivePeerOrRelay("federation_list_grants", mapOf("active_only" to activeOnly), peerCtx?.deviceId) { resp ->
            repoScope.launch {
                if (resp.isSuccess) {
                    @Suppress("UNCHECKED_CAST")
                    val remoteGrants = resp.payload?.get("grants") as? List<Map<String, Any?>> ?: emptyList()
                    val merged = (localGrants + remoteGrants).distinctBy { it["grant_id"]?.toString().orEmpty() }
                    onComplete(true, merged, null)
                } else {
                    onComplete(true, localGrants, null)
                }
            }
        }
    }

    fun revokeFederationGrant(
        grantId: String,
        reason: String = "Revoked by Android owner",
        onComplete: (Boolean, String?) -> Unit
    ) {
        val localMatch = activeFederationManager().listGrants(activeOnly = false).any { it.grantId == grantId }
        if (localMatch) {
            revokeFederationBridge(grantId, reason = reason, principal = "OWNER_MANUAL", onComplete = onComplete)
            return
        }
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value != ConnectionState.CONNECTED && peerCtx == null) {
            onComplete(false, "Desktop not connected.")
            return
        }

        sendToActivePeerOrRelay("federation_revoke", mapOf("grant_id" to grantId, "reason" to reason), peerCtx?.deviceId) { resp ->
            repoScope.launch {
                if (resp.isSuccess) {
                    onComplete(true, null)
                } else {
                    val err = resp.error?.message ?: "Failed to revoke federation grant."
                    onComplete(false, err)
                }
            }
        }
    }

    @JvmOverloads
    fun federationKillSwitch(
        reason: String = "Emergency Global Kill Switch Activated from Android",
        principal: String = "OWNER_MANUAL",
        onComplete: (Boolean, String?) -> Unit
    ) {
        if (org.snow.network.FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            onComplete(false, "${org.snow.network.FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from triggering federation kill switch.")
            return
        }
        val activeNet = resolveActiveLocalNetworkForBridge()
        if (activeNet != null && !activeNet.isLocalHead) {
            onComplete(false, "${org.snow.network.FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can trigger the federation kill switch.")
            return
        }
        val activePeerHeads = activeFederationManager().listGrants(activeOnly = true)
            .mapNotNull { it.peerHeadDeviceId.takeIf { id -> id.isNotBlank() } }
            .distinct()
        val oldRdv = _activeBridgeInvite.value?.rendezvousId
        val (ok, err) = activeFederationManager().killSwitch(isLocalHead = true, reason = reason, principal = principal)
        if (!ok) {
            onComplete(false, err ?: "Failed executing federation kill switch.")
            return
        }
        serviceRef?.peerHostManager?.cancelRendezvousSlotAsync(oldRdv, activeNet?.networkId.orEmpty())
        _activeBridgeInvite.value = null
        persistFederationGrantsSnapshot()
        activePeerHeads.forEach { headId ->
            sendToActivePeerOrRelay(
                "federation_kill_switch",
                mapOf("reason" to reason, "source_network_id" to (activeNet?.networkId.orEmpty())),
                headId
            ) { _ -> }
        }
        refreshRoutingOnHub()
        val peerCtx = resolveTargetPeerContext()
        if (_uiConnectionState.value == ConnectionState.CONNECTED || peerCtx != null) {
            sendToActivePeerOrRelay("federation_kill_switch", mapOf("reason" to reason), peerCtx?.deviceId) { _ -> }
        }
        onComplete(true, null)
    }

    // --- Direct App Update Engine ---

    internal fun extractHostFromEndpoint(endpoint: String?): String? {
        if (endpoint.isNullOrBlank()) return null
        val trimmed = endpoint.trim()

        try {
            val uri = if (trimmed.startsWith("relay:", ignoreCase = true)) {
                java.net.URI("wss://${trimmed.substring("relay:".length).trimStart('/')}")
            } else if (!trimmed.contains("://")) {
                java.net.URI("dummy://$trimmed")
            } else {
                java.net.URI(trimmed)
            }

            val rawHost = uri.host
            if (!rawHost.isNullOrBlank()) {
                val host = if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
                    rawHost.substring(1, rawHost.length - 1)
                } else {
                    rawHost
                }
                val lower = host.lowercase()
                if (lower != "wss" && lower != "relay" && lower != "ws" && lower != "http" && lower != "https") {
                    return host
                }
            }
        } catch (_: Exception) {
            // Fall through to manual parsing
        }

        // Safe fallback string parser
        var clean = trimmed
        if (clean.startsWith("relay:", ignoreCase = true)) {
            clean = clean.substring("relay:".length)
        }
        if (clean.contains("://")) {
            clean = clean.substringAfter("://")
        }
        clean = clean.trimStart('/').substringBefore("/")
        if (clean.startsWith("[")) {
            val closing = clean.indexOf("]")
            if (closing != -1) {
                return clean.substring(1, closing)
            }
        }
        val candidate = if (clean.contains(":")) clean.substringBefore(":") else clean
        val candidateTrimmed = candidate.trim()
        if (candidateTrimmed.isNotEmpty()) {
            val lower = candidateTrimmed.lowercase()
            if (lower != "wss" && lower != "relay" && lower != "ws" && lower != "http" && lower != "https") {
                return candidateTrimmed
            }
        }
        return null
    }

    fun resolveActiveConnectedHost(): String? {
        val clientHost = serviceRef?.client?.currentTargetHost?.takeIf { it.isNotBlank() }
        val parsedClientHost = extractHostFromEndpoint(clientHost)
        if (parsedClientHost != null) return parsedClientHost

        val ep = _connectedEndpoint.value?.takeIf { it.isNotBlank() }
        val parsedEp = extractHostFromEndpoint(ep)
        if (parsedEp != null) return parsedEp

        val ch = connectedHost.takeIf { it.isNotBlank() }
        val parsedCh = extractHostFromEndpoint(ch)
        if (parsedCh != null) return parsedCh

        if (_connectionState.value == ConnectionState.CONNECTED) {
            return "127.0.0.1"
        }

        val prefs = appContext.getSharedPreferences(PREFS_SETTINGS, Context.MODE_PRIVATE)
        val lastHost = prefs.getString("last_connected_host", null)?.takeIf { it.isNotBlank() }
        val parsedLastHost = extractHostFromEndpoint(lastHost)
        if (parsedLastHost != null) return parsedLastHost

        val savedDev = _savedDevices.value.firstOrNull()
        if (savedDev != null) {
            val devHost = savedDev.recentEndpoints.firstOrNull()?.host ?: savedDev.host
            val parsedDevHost = extractHostFromEndpoint(devHost)
            if (parsedDevHost != null) return parsedDevHost
        }

        return "127.0.0.1"
    }

    fun checkAppUpdate(onResult: (FileTransferClient.AppUpdateInfo?) -> Unit) {
        val host = resolveActiveConnectedHost()
        val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)
            ?: createConfiguredTransferClient()
        if (host.isNullOrBlank()) {
            appendLog("WARN", TAG, "Cannot check app update: no active desktop endpoint resolved")
            onResult(null)
            return
        }

        repoScope.launch {
            try {
                val res = transferClient.getAppUpdateInfo(host, 8766)
                if (res.isSuccess) {
                    val rawInfo = res.getOrNull()
                    val strictlyNewer = isUpdateStrictlyNewer(
                        rawInfo,
                        org.snow.BuildConfig.VERSION_CODE,
                        org.snow.BuildConfig.VERSION_NAME
                    )
                    val checkedInfo = rawInfo?.copy(available = strictlyNewer)
                    appendLog("INFO", TAG, "App update check result: available=$strictlyNewer, remoteCode=${rawInfo?.versionCode}, localCode=${org.snow.BuildConfig.VERSION_CODE}")
                    onResult(checkedInfo)
                } else {
                    appendLog("WARN", TAG, "App update check failed on $host:8766: ${res.exceptionOrNull()?.message}")
                    onResult(null)
                }
            } catch (e: Exception) {
                appendLog("ERROR", TAG, "App update check error: ${e.message}")
                onResult(null)
            }
        }
    }

    fun downloadAndInstallUpdate(
        updateInfo: FileTransferClient.AppUpdateInfo,
        onProgress: (Int) -> Unit,
        onComplete: (Boolean, String?) -> Unit
    ) {
        val host = resolveActiveConnectedHost()
        val transferClient = resolveOrCreateTransferClient(requireConnectedAuth = false)
            ?: createConfiguredTransferClient()
        if (host.isNullOrBlank()) {
            onComplete(false, "No active desktop endpoint resolved.")
            return
        }

        repoScope.launch {
            try {
                val updatesDir = File(appContext.cacheDir, "updates")
                updatesDir.mkdirs()
                val targetApk = File(updatesDir, "snow-update-${updateInfo.versionCode}.apk")

                appendLog("INFO", TAG, "Starting direct signed APK download (${updateInfo.sizeBytes} bytes)...")
                val downloadRes = transferClient.downloadAppApk(
                    serverHost = host,
                    transferPort = 8766,
                    destFile = targetApk,
                    expectedSha256 = updateInfo.sha256,
                    onProgress = onProgress
                )

                if (!downloadRes.isSuccess) {
                    val err = downloadRes.exceptionOrNull()?.message ?: "Download failed"
                    appendLog("ERROR", TAG, "APK download failed: $err")
                    onComplete(false, err)
                    return@launch
                }

                val apkFile = downloadRes.getOrNull()
                if (apkFile == null || !apkFile.exists()) {
                    onComplete(false, "Downloaded APK file not found.")
                    return@launch
                }

                // Verify package signature & package name
                if (!verifyApkSignature(apkFile)) {
                    apkFile.delete()
                    val err = "Security violation: Downloaded APK signature does not match installed application."
                    appendLog("ERROR", TAG, err)
                    onComplete(false, err)
                    return@launch
                }

                appendLog("INFO", TAG, "APK verified successfully; launching package installer.")
                launchApkInstaller(apkFile)
                onComplete(true, null)
            } catch (e: Exception) {
                appendLog("ERROR", TAG, "Error during update download/install: ${e.message}")
                onComplete(false, e.message)
            }
        }
    }

    fun verifyApkSignature(apkFile: File): Boolean {
        try {
            val pm = appContext.packageManager
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                @Suppress("DEPRECATION")
                android.content.pm.PackageManager.GET_SIGNATURES
            }

            val pkgInfo = pm.getPackageArchiveInfo(apkFile.absolutePath, flags) ?: return false

            if (pkgInfo.packageName != appContext.packageName) {
                appendLog("ERROR", TAG, "APK package name mismatch: ${pkgInfo.packageName} != ${appContext.packageName}")
                return false
            }

            val installedPkgInfo = pm.getPackageInfo(appContext.packageName, flags)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val apkSigner = pkgInfo.signingInfo ?: return false
                val installedSigner = installedPkgInfo.signingInfo ?: return false
                val apkSigs = apkSigner.apkContentsSigners
                val installedSigs = installedSigner.apkContentsSigners
                if (apkSigs.isEmpty() || installedSigs.isEmpty()) return false
                return apkSigs[0] == installedSigs[0]
            } else {
                @Suppress("DEPRECATION")
                val apkSigs = pkgInfo.signatures ?: return false
                @Suppress("DEPRECATION")
                val installedSigs = installedPkgInfo.signatures ?: return false
                if (apkSigs.isEmpty() || installedSigs.isEmpty()) return false
                return apkSigs[0] == installedSigs[0]
            }
        } catch (e: Exception) {
            appendLog("ERROR", TAG, "Failed verifying APK signature: ${e.message}")
            return false
        }
    }

    fun launchApkInstaller(apkFile: File) {
        try {
            if (safFolderManager.getDestinationUri() != null) {
                try {
                    val tempCopy = File(apkFile.parentFile ?: appContext.cacheDir, "saf_copy_${apkFile.name}")
                    apkFile.copyTo(tempCopy, overwrite = true)
                    safFolderManager.commitVerifiedDownload(tempCopy, apkFile.name)
                    appendLog("INFO", TAG, "Copied verified update APK '${apkFile.name}' to your configured SNOW SAF folder.")
                } catch (e: Exception) {
                    appendLog("WARN", TAG, "Optional SAF copy of update APK skipped: ${e.message}")
                }
            }
            val uri = androidx.core.content.FileProvider.getUriForFile(
                appContext,
                "org.snow.fileprovider",
                apkFile
            )
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            appContext.startActivity(intent)
        } catch (e: SecurityException) {
            appendLog("WARN", TAG, "Android blocked direct in-app APK installer launch: ${e.message}")
            repoScope.launch {
                Toast.makeText(
                    appContext,
                    "Verified update saved as '${apkFile.name}'. Open it in your Files app to install.",
                    Toast.LENGTH_LONG
                ).show()
            }
        } catch (e: android.content.ActivityNotFoundException) {
            appendLog("WARN", TAG, "No package installer activity available for APK: ${e.message}")
            repoScope.launch {
                Toast.makeText(
                    appContext,
                    "Verified update saved as '${apkFile.name}'. Open it in your Files app to install.",
                    Toast.LENGTH_LONG
                ).show()
            }
        }
    }
}

// --- Data Models ---

data class PendingApprovalItem(
    val requestId: String,
    val principal: String,
    val action: String,
    val targetDevice: String,
    val riskLevel: String,
    val reason: String,
    val timeRemainingSeconds: Double,
    val sanitizedParams: Map<String, Any?> = emptyMap()
)

data class DeviceEndpoint(
    val host: String,
    val port: Int,
    val lastSuccessTimestamp: Long = System.currentTimeMillis()
)

data class PendingMembershipProposal(
    val proposalId: String,
    val networkId: String,
    val candidateDeviceId: String,
    val candidateName: String,
    val candidateSnowId: String = "",
    val sponsorDeviceId: String = "",
    val sponsorName: String = "",
    val approvalPolicy: String = "all_members",
    val createdAt: String = "",
    val proposalType: String = ""
)

data class SnowNetworkMemberSummary(
    val deviceId: String,
    val snowId: String = "",
    val deviceName: String = deviceId,
    val deviceType: String = "android",
    val isHead: Boolean = false,
    val role: String = if (isHead) "head" else "member"
)

data class SnowNetworkSummary(
    val networkId: String,
    val approvalPolicy: String = "all_members",
    val memberDeviceIds: List<String> = emptyList(),
    val networkName: String = "SNOW Network",
    val headDeviceId: String = "",
    val headSnowId: String = "",
    val headDeviceName: String = "",
    val isLocalHead: Boolean = false,
    val members: List<SnowNetworkMemberSummary> = emptyList(),
    val joinPolicy: String = "head_only"
)

data class NetworkJoinInvite(
    val networkId: String,
    val networkName: String,
    val pin: String,
    val handshakeToken: String,
    val qrJson: String,
    val rendezvousId: String? = null,
    val expiresAtMs: Long,
    val ttlSeconds: Long = 120L
)

data class PendingNetworkDecision(
    val txId: String,
    val peerDeviceId: String,
    val peerDeviceName: String,
    val localNetworkId: String,
    val remoteNetworkId: String,
    val networkAction: String = "DECISION_REQUIRED",
    val localApproved: Boolean = false
)

data class SavedDevice(
    val deviceId: String,
    val deviceName: String,
    val host: String,
    val port: Int,
    val lastSeen: String? = null,
    val trustTier: String = "PEER",
    val certFingerprint: String? = null,
    val recentEndpoints: List<DeviceEndpoint> = emptyList(),
    val connectionMode: String = "auto",
    val snowId: String? = null,
    val deviceType: String = "pc",
    val permissionProfile: String = "not_allowed",
    val transferPort: Int = 8766,
    val relationship: String = "member",
    val networkId: String? = null
) {
    val isPhone: Boolean get() = deviceType.equals("phone", ignoreCase = true) || deviceType.equals("android", ignoreCase = true)
    val isPc: Boolean get() = !isPhone
}

enum class TargetDeviceType {
    NONE,
    WINDOWS_PC,
    ANDROID_PEER
}

data class ConnectedPeerSession(
    val deviceId: String,
    val deviceName: String,
    val deviceType: String,
    val snowId: String? = null,
    val host: String = "",
    val port: Int = 0,
    val transferPort: Int = 8766,
    val networkId: String? = null,
    val transportKind: String = "outbound",
    val isInbound: Boolean = false
)

sealed class SnowIdStep1Result {
    data class AlreadyConnected(val snowId: String, val message: String) : SnowIdStep1Result()
    data class NeedsPin(
        val snowId: String,
        val displayName: String? = null,
        val source: String = "hub_rendezvous",
        val networkMembers: List<Map<String, Any?>> = emptyList()
    ) : SnowIdStep1Result()
    data class Error(val message: String) : SnowIdStep1Result()
}

data class ActiveTransferInfo(
    val transferId: String,
    val fileName: String,
    val direction: String,
    val bytesTransferred: Long,
    val totalBytes: Long,
    val status: String,
    val transportLabel: String = "Wi-Fi • Zero Data",
    val targetDeviceId: String? = null,
    val serverTransferId: String? = null
)

fun formatTransferBytes(bytes: Long): String {
    val safe = if (bytes < 0L) 0L else bytes
    return when {
        safe < 1024L -> "$safe B"
        safe < 1024L * 1024L -> String.format(java.util.Locale.US, "%.1f KB", safe / 1024.0)
        safe < 1024L * 1024L * 1024L -> String.format(java.util.Locale.US, "%.1f MB", safe / (1024.0 * 1024.0))
        else -> String.format(java.util.Locale.US, "%.2f GB", safe / (1024.0 * 1024.0 * 1024.0))
    }
}

fun resolveTransportBadge(endpoint: String?): String {
    val ep = endpoint?.trim().orEmpty()
    return when {
        ep.startsWith("127.0.0.1") || ep.startsWith("localhost") -> "USB • Zero Data"
        ep.contains("relay", ignoreCase = true) ||
            ep.contains("tunnel", ignoreCase = true) ||
            ep.contains("hub", ignoreCase = true) ||
            ep.contains(":8770") -> "Remote • Uses Data"
        else -> "Wi-Fi • Zero Data"
    }
}

data class PhoneTelemetry(
    val batteryPercent: Int,
    val isCharging: Boolean,
    val temperatureCelsius: Float?,
    val isAvailable: Boolean,
    val lastUpdated: Long,
    val ramTotalBytes: Long? = null,
    val ramAvailableBytes: Long? = null,
    val storageTotalBytes: Long? = null,
    val storageAvailableBytes: Long? = null
) {
    companion object {
        val UNAVAILABLE = PhoneTelemetry(0, false, null, false, 0L)
    }
}

data class PcTelemetry(
    val isConnected: Boolean,
    val batteryPercent: Int?,
    val isCharging: Boolean?,
    val hostname: String?,
    val os: String?,
    val cpuPercent: Double? = null,
    val memoryPercent: Double? = null,
    val isAvailable: Boolean,
    val lastUpdated: Long
) {
    companion object {
        val UNAVAILABLE = PcTelemetry(false, null, null, null, null, null, null, false, 0L)
    }
}

data class TerminalOutputLine(
    val text: String,
    val isStderr: Boolean = false,
    val isSystem: Boolean = false
)

data class TerminalExecutionState(
    val isRunning: Boolean = false,
    val activeCommand: String? = null,
    val exitCode: Int? = null,
    val outputLines: List<TerminalOutputLine> = emptyList(),
    val pendingTicket: String? = null,
    val pendingCommand: String? = null
)

sealed class TerminalResult {
    data class Success(val stdout: String, val stderr: String, val exitCode: Int) : TerminalResult()
    data class Failed(val error: String, val exitCode: Int?) : TerminalResult()
    data class Error(val message: String) : TerminalResult()
    data class ConfirmationRequired(val command: String, val ticket: String?) : TerminalResult()
}

data class PcFileItem(
    val name: String,
    val path: String,
    val isDirectory: Boolean,
    val size: Long,
    val modified: String?,
    val isHidden: Boolean
)

data class UiLogEntry(
    val timestamp: String,
    val level: String,
    val tag: String,
    val message: String
)
