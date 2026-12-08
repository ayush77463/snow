package org.snow.transfer

import android.content.Context
import android.net.Uri
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okio.BufferedSink
import org.json.JSONObject
import org.snow.security.CertPinStorage
import org.snow.security.EncryptedCertPinStorage
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.SafeLog
import org.snow.security.SnowTrustManager
import org.snow.security.TlsConfig
import org.snow.security.TokenStorage
import java.io.EOFException
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Client for reliable, authenticated, bidirectional streaming file transfers between
 * Android and the SNOW Desktop Core.
 *
 * Implements Sub-Milestones 3.1–3.4:
 * - 3.1: Authenticated HTTPS streaming using shared TLS certificates & bearer tokens.
 * - 3.2: 64 KiB streaming SHA-256 calculation and end-to-end integrity verification.
 * - 3.3: Temporary .part file handling and crash recovery.
 * - 3.4: Resumable chunked upload (Content-Range), resumable download (HTTP Range),
 *        and duplicate detection.
 */
open class FileTransferClient(
    private val context: Context,
    private val deviceId: String,
    private val certPinStorage: CertPinStorage? = null,
    private val tokenStorage: TokenStorage? = null,
    private val useTls: Boolean = true,
    customClient: OkHttpClient? = null,
    private val targetDeviceIdProvider: (() -> String?)? = null,
    private val maxRetryAttempts: Int = 3,
    private val retryBaseDelayMs: Long = 200L
) {
    @Volatile
    var transportOrchestrator: org.snow.network.TransportOrchestrator? = null
    @Volatile
    var usbMappingVerifiedProvider: (() -> Boolean)? = null
    @Volatile
    var fallbackTargetProvider: (suspend (failedHost: String, failedRoute: org.snow.network.TransportRoute) -> Pair<String, Int>?)? = null
    @Volatile
    var targetHostTokenLookup: ((serverHost: String) -> String?)? = null
    @Volatile
    var targetHostDeviceLookup: ((serverHost: String) -> String?)? = null
    @Volatile
    var targetDeviceTokenLookup: ((deviceId: String) -> String?)? = null
    @Volatile
    var fallbackTargetForDeviceProvider: (suspend (failedHost: String, failedRoute: org.snow.network.TransportRoute, targetDeviceId: String?) -> Pair<String, Int>?)? = null
    @Volatile
    var onTransferSessionStarted: ((transferId: String, fileName: String, direction: String, serverHost: String) -> Unit)? = null
    @Volatile
    var maxRelayTransferBytes: Long = DEFAULT_MAX_RELAY_TRANSFER_BYTES
    private val hasCustomClient: Boolean = customClient != null
    private val perDeviceClients = ConcurrentHashMap<String, OkHttpClient>()
    private val perDeviceScreenClients = ConcurrentHashMap<String, OkHttpClient>()

    companion object {
        const val TAG = "FileTransferClient"
        const val CHUNK_SIZE = 256 * 1024 // 256 KiB high-throughput local streaming chunks
        const val DEFAULT_MAX_RELAY_TRANSFER_BYTES = 100L * 1024L * 1024L // 100 MiB relay cap
        const val MAX_SCREEN_FRAME_BYTES = 1_572_864 // 1.5 MiB local 1080p frame cap
        private val OCTET_STREAM = "application/octet-stream".toMediaType()
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        /**
         * Compute SHA-256 digest over an InputStream in bounded 64 KiB chunks.
         */
        fun computeSha256(inputStream: InputStream): String {
            val digest = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(CHUNK_SIZE)
            var bytesRead: Int
            while (inputStream.read(buffer).also { bytesRead = it } != -1) {
                digest.update(buffer, 0, bytesRead)
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        }

        /**
         * Compute SHA-256 digest over a File in bounded 64 KiB chunks.
         */
        fun computeSha256(file: File): String {
            return FileInputStream(file).use { computeSha256(it) }
        }

        /**
         * Skip an exact Long byte offset without Int truncation, handling zero-progress skip()
         * calls and throwing EOFException on premature stream end.
         */
        @Throws(IOException::class)
        internal fun skipExactBytes(input: InputStream, bytesToSkip: Long) {
            if (bytesToSkip <= 0L) return
            if (input is FileInputStream) {
                try {
                    val ch = input.channel
                    if (ch.size() < bytesToSkip) {
                        throw EOFException("Premature EOF while seeking offset $bytesToSkip (file size=${ch.size()})")
                    }
                    ch.position(bytesToSkip)
                    return
                } catch (e: EOFException) {
                    throw e
                } catch (_: UnsupportedOperationException) {
                    // Fall through to generic InputStream skip loop
                } catch (_: Exception) {
                    // Fall through cleanly if custom FileInputStream subclass lacks usable channel
                }
            }
            var remaining = bytesToSkip
            val discardBuf = ByteArray(8192)
            while (remaining > 0L) {
                val skipped = input.skip(remaining)
                if (skipped > 0L) {
                    remaining -= skipped
                    continue
                }
                val toRead = minOf(remaining, discardBuf.size.toLong()).toInt()
                val read = input.read(discardBuf, 0, toRead)
                if (read < 0) {
                    throw EOFException("Premature EOF skipping offset ($remaining bytes remaining out of $bytesToSkip)")
                }
                remaining -= read.toLong()
            }
        }
    }

    data class TransferProgress(
        val transferId: String,
        val bytesTransferred: Long,
        val totalBytes: Long,
        val percent: Int,
        val transportRoute: String = "",
        val routeBadge: String = ""
    )

    data class DuplicateCheckResult(
        val alreadyExists: Boolean,
        val isConflict: Boolean,
        val existingSha256: String?
    )

    sealed class TransferResult {
        data class Success(
            val transferId: String,
            val sha256: String,
            val file: File,
            val transportRoute: String = "",
            val routeBadge: String = ""
        ) : TransferResult()
        data class Duplicate(val fileName: String, val sha256: String) : TransferResult()
        data class Error(val transferId: String?, val message: String, val code: Int? = null) : TransferResult()
    }

    sealed interface WallpaperResult {
        data class Updated(val bytes: ByteArray, val etag: String?) : WallpaperResult {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is Updated) return false
                return bytes.contentEquals(other.bytes) && etag == other.etag
            }
            override fun hashCode(): Int {
                return 31 * bytes.contentHashCode() + (etag?.hashCode() ?: 0)
            }
        }
        data object NotModified : WallpaperResult
        data object Unavailable : WallpaperResult
    }

    data class AppUpdateInfo(
        val versionCode: Int,
        val versionName: String,
        val sizeBytes: Long,
        val sha256: String,
        val available: Boolean
    )

    private val httpClient: OkHttpClient = customClient ?: buildHttpClient()
    private val screenHttpClient: OkHttpClient = customClient ?: buildScreenHttpClient()
    private val activeCall = AtomicReference<Call?>(null)
    private val activeCallsById = ConcurrentHashMap<String, Call>()
    private val activeTransferIds = ConcurrentHashMap.newKeySet<String>()
    private val cancelledIds = ConcurrentHashMap.newKeySet<String>()

    /**
     * Cancel any active in-flight HTTP file upload or download immediately.
     */
    fun cancelActiveTransfer() {
        activeCall.getAndSet(null)?.cancel()
        val idsSnapshot = (activeTransferIds.toList() + activeCallsById.keys.toList()).distinct()
        idsSnapshot.forEach { id -> cancelledIds.add(id) }
        activeCallsById.values.forEach { it.cancel() }
        activeCallsById.clear()
        activeTransferIds.clear()
    }

    /**
     * Cancel a specific transfer by ID without disturbing concurrent unrelated transfers.
     */
    fun cancelTransfer(transferId: String?) {
        val cleanId = transferId?.trim().orEmpty()
        if (cleanId.isEmpty()) {
            cancelActiveTransfer()
            return
        }
        cancelledIds.add(cleanId)
        activeTransferIds.remove(cleanId)
        activeCallsById.remove(cleanId)?.cancel()
    }

    private fun isCancelledFor(transferId: String?): Boolean {
        if (Thread.currentThread().isInterrupted) return true
        val cleanId = transferId?.trim().orEmpty()
        return cleanId.isNotEmpty() && cancelledIds.contains(cleanId)
    }

    private fun isRetryableHttpCode(code: Int): Boolean {
        return code == 408 || code == 429 || code in 500..599
    }

    internal fun resolveSocketRouteAndBadge(
        host: String,
        serverRouteHint: String? = null,
        serverBadgeHint: String? = null
    ): Pair<org.snow.network.TransportRoute, String> {
        val usbVerified = usbMappingVerifiedProvider?.invoke() ?: false
        val isRelay = host.contains("relay", ignoreCase = true) ||
            host.contains("tunnel", ignoreCase = true) ||
            serverRouteHint.equals("remote_relay", ignoreCase = true)
        val (classifiedRoute, _) = org.snow.network.TransportClassifier.classifyTransferSocketRoute(
            host = host,
            peerIp = host,
            usbMappingVerified = usbVerified || org.snow.network.TransportClassifier.isLoopbackHost(host) && usbMappingVerifiedProvider == null,
            transportHint = serverRouteHint,
            isRelay = isRelay
        )
        val wireRoute = org.snow.network.TransportRoute.fromWireName(serverRouteHint)
        val finalRoute = wireRoute ?: classifiedRoute
        // Prefer canonical UTF-8 TransportRoute.badge over HTTP ISO-8859-1 headers where '•' may become '?'
        val cleanHeaderBadge = serverBadgeHint?.trim()?.takeIf { it.isNotBlank() && '?' !in it }
        val finalBadge = wireRoute?.badge ?: cleanHeaderBadge ?: finalRoute.badge
        return finalRoute to finalBadge
    }

    private fun checkRelayQuotaPreflight(
        route: org.snow.network.TransportRoute,
        fileSize: Long
    ): String? {
        if (route == org.snow.network.TransportRoute.REMOTE_RELAY && fileSize > maxRelayTransferBytes) {
            val mib = maxOf(1L, maxRelayTransferBytes / (1024L * 1024L))
            return "File size ($fileSize bytes) exceeds the ${mib} MiB Remote Relay limit. Connect via USB, Hotspot, or Wi-Fi LAN for Zero-Data multi-GB transfers."
        }
        return null
    }

    private suspend fun queryUploadResumeOffset(
        serverHost: String,
        transferPort: Int,
        transferId: String,
        targetDeviceId: String? = null
    ): Long? {
        val url = "${getBaseUrl(serverHost, transferPort)}/api/v1/transfers/upload/$transferId/status"
        val token = getAuthToken(serverHost, targetDeviceId) ?: ""
        val req = Request.Builder()
            .url(url)
            .addHeader("Authorization", "Bearer $token")
            .addHeader("X-Snow-Device-Id", deviceId)
            .get()
            .build()
        return try {
            clientForHost(serverHost, targetDeviceId).newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return null
                val json = JSONObject(resp.body?.string() ?: "{}")
                json.optLong("current_offset", 0L).coerceAtLeast(0L)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun buildHttpClient(): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .connectTimeout(30, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .writeTimeout(60, TimeUnit.SECONDS)

        if (useTls) {
            val storage = certPinStorage ?: EncryptedCertPinStorage(context)
            val trustManager = SnowTrustManager(
                pinStorage = storage,
                targetDeviceIdProvider = targetDeviceIdProvider
            )
            val sslContext = TlsConfig.createSslContext(trustManager)
            builder.sslSocketFactory(sslContext.socketFactory, trustManager)
            builder.hostnameVerifier(TlsConfig.createHostnameVerifier(storage, targetDeviceIdProvider))
        }

        return builder.build()
    }

    private fun buildScreenHttpClient(): OkHttpClient {
        return httpClient.newBuilder()
            .connectTimeout(1_500L, TimeUnit.MILLISECONDS)
            .readTimeout(2_500L, TimeUnit.MILLISECONDS)
            .writeTimeout(2_500L, TimeUnit.MILLISECONDS)
            .build()
    }

    internal fun screenHttpTimeoutsMs(): Triple<Int, Int, Int> = Triple(
        screenHttpClient.connectTimeoutMillis,
        screenHttpClient.readTimeoutMillis,
        screenHttpClient.writeTimeoutMillis
    )

    private fun resolveEffectiveTargetDeviceId(
        serverHost: String? = null,
        explicitTargetDeviceId: String? = null
    ): String? {
        val explicit = explicitTargetDeviceId?.trim()?.takeIf { it.isNotEmpty() }
        if (explicit != null) return explicit
        val cleanHost = serverHost?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanHost != null) {
            targetHostDeviceLookup?.invoke(cleanHost)?.trim()?.takeIf { it.isNotEmpty() }?.let { return it }
        }
        return targetDeviceIdProvider?.invoke()?.trim()?.takeIf { it.isNotEmpty() }
    }

    private fun screenClientForHost(serverHost: String?, targetDeviceId: String? = null): OkHttpClient {
        if (hasCustomClient || !useTls) return screenHttpClient
        val explicit = targetDeviceId?.trim()?.takeIf { it.isNotEmpty() }
        val cleanHost = serverHost?.trim()?.takeIf { it.isNotEmpty() }
        val hostMatched = cleanHost?.let { targetHostDeviceLookup?.invoke(it)?.trim()?.takeIf { id -> id.isNotEmpty() } }
        val resolvedDevId = explicit ?: hostMatched ?: return screenHttpClient
        val currentDefaultId = targetDeviceIdProvider?.invoke()?.trim()
        if (explicit == null && resolvedDevId.equals(currentDefaultId, ignoreCase = true)) {
            return screenHttpClient
        }
        return perDeviceScreenClients.computeIfAbsent(resolvedDevId.lowercase()) {
            val storage = certPinStorage ?: EncryptedCertPinStorage(context)
            val idProvider: () -> String? = { resolvedDevId }
            val trustManager = SnowTrustManager(pinStorage = storage, targetDeviceIdProvider = idProvider)
            val sslContext = TlsConfig.createSslContext(trustManager)
            screenHttpClient.newBuilder()
                .sslSocketFactory(sslContext.socketFactory, trustManager)
                .hostnameVerifier(TlsConfig.createHostnameVerifier(storage, idProvider))
                .build()
        }
    }

    @JvmOverloads
    fun clientForHost(serverHost: String? = null, targetDeviceId: String? = null): OkHttpClient {
        if (hasCustomClient || !useTls) return httpClient
        val explicit = targetDeviceId?.trim()?.takeIf { it.isNotEmpty() }
        val cleanHost = serverHost?.trim()?.takeIf { it.isNotEmpty() }
        val hostMatched = cleanHost?.let { targetHostDeviceLookup?.invoke(it)?.trim()?.takeIf { id -> id.isNotEmpty() } }
        val resolvedDevId = explicit ?: hostMatched ?: return httpClient
        val currentDefaultId = targetDeviceIdProvider?.invoke()?.trim()
        if (explicit == null && resolvedDevId.equals(currentDefaultId, ignoreCase = true)) {
            return httpClient
        }
        return perDeviceClients.computeIfAbsent(resolvedDevId.lowercase()) {
            val storage = certPinStorage ?: EncryptedCertPinStorage(context)
            val idProvider: () -> String? = { resolvedDevId }
            val trustManager = SnowTrustManager(pinStorage = storage, targetDeviceIdProvider = idProvider)
            val sslContext = TlsConfig.createSslContext(trustManager)
            httpClient.newBuilder()
                .sslSocketFactory(sslContext.socketFactory, trustManager)
                .hostnameVerifier(TlsConfig.createHostnameVerifier(storage, idProvider))
                .build()
        }
    }

    @JvmOverloads
    fun getAuthToken(serverHost: String? = null, targetDeviceId: String? = null): String? {
        val storage = tokenStorage
        val explicitId = targetDeviceId?.trim()?.takeIf { it.isNotEmpty() }
        if (explicitId != null) {
            storage?.getTokenForDevice(explicitId)?.takeIf { it.isNotBlank() }?.let { return it }
            targetDeviceTokenLookup?.invoke(explicitId)?.takeIf { it.isNotBlank() }?.let { return it }
            if (storage != null && storage.listStoredDeviceIds().isEmpty() && targetDeviceTokenLookup == null) {
                return storage.getToken()
            }
            return null
        }

        val cleanHost = serverHost?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanHost != null) {
            val hostDevId = targetHostDeviceLookup?.invoke(cleanHost)?.trim()?.takeIf { it.isNotEmpty() }
            if (hostDevId != null) {
                storage?.getTokenForDevice(hostDevId)?.takeIf { it.isNotBlank() }?.let { return it }
                targetDeviceTokenLookup?.invoke(hostDevId)?.takeIf { it.isNotBlank() }?.let { return it }
                targetHostTokenLookup?.invoke(cleanHost)?.takeIf { it.isNotBlank() }?.let { return it }
                if (storage != null && storage.listStoredDeviceIds().isEmpty() && targetDeviceTokenLookup == null) {
                    return storage.getToken()
                }
                return null
            }
            targetHostTokenLookup?.invoke(cleanHost)?.takeIf { it.isNotBlank() }?.let { return it }
        }

        if (storage == null) return null
        val targetId = targetDeviceIdProvider?.invoke()?.trim()?.takeIf { it.isNotEmpty() }
        if (targetId != null) {
            storage.getTokenForDevice(targetId)?.takeIf { it.isNotBlank() }?.let { return it }
            targetDeviceTokenLookup?.invoke(targetId)?.takeIf { it.isNotBlank() }?.let { return it }
            if (storage.listStoredDeviceIds().isEmpty()) {
                return storage.getToken()
            }
            return null
        }
        return storage.getToken()
    }

    private fun getBaseUrl(serverHost: String, transferPort: Int): String {
        val scheme = if (useTls) "https" else "http"
        return "$scheme://${serverHost.trim()}:$transferPort"
    }

    /**
     * Check if a file with the given name and SHA-256 hash already exists on the desktop core.
     */
    suspend fun checkDuplicate(
        serverHost: String,
        transferPort: Int,
        fileName: String,
        sha256: String,
        targetDeviceId: String? = null
    ): DuplicateCheckResult = withContext(Dispatchers.IO) {
        val baseUrl = getBaseUrl(serverHost, transferPort)
        val url = "$baseUrl/api/v1/transfers/check-duplicate"

        val jsonBody = JSONObject().apply {
            put("file_name", fileName)
            put("sha256", sha256)
        }.toString()

        val token = getAuthToken(serverHost, targetDeviceId) ?: ""
        val request = Request.Builder()
            .url(url)
            .addHeader("Authorization", "Bearer $token")
            .addHeader("X-Snow-Device-Id", deviceId)
            .post(jsonBody.toRequestBody(JSON_MEDIA_TYPE))
            .build()

        try {
            clientForHost(serverHost, targetDeviceId).newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    SafeLog.w(TAG, "Duplicate check failed with HTTP ${response.code}")
                    return@withContext DuplicateCheckResult(false, false, null)
                }
                val bodyStr = response.body?.string() ?: "{}"
                val json = JSONObject(bodyStr)
                DuplicateCheckResult(
                    alreadyExists = json.optBoolean("already_exists", false),
                    isConflict = json.optBoolean("is_conflict", false),
                    existingSha256 = json.optString("existing_sha256", "").takeIf { it.isNotBlank() }
                )
            }
        } catch (e: Exception) {
            SafeLog.e(TAG, "Exception during duplicate check: ${e.message}", e)
            DuplicateCheckResult(false, false, null)
        }
    }

    /**
     * Initialize a transfer session on the desktop server.
     */
    suspend fun initTransfer(
        serverHost: String,
        transferPort: Int,
        fileName: String,
        fileSize: Long,
        sha256: String,
        direction: String = "UPLOAD",
        targetDeviceId: String? = null
    ): Pair<String, Long>? = withContext(Dispatchers.IO) {
        val baseUrl = getBaseUrl(serverHost, transferPort)
        val url = "$baseUrl/api/v1/transfers/init"

        val jsonBody = JSONObject().apply {
            put("file_name", fileName)
            put("file_size", fileSize)
            put("sha256", sha256)
            put("direction", direction)
        }.toString()

        val token = getAuthToken(serverHost, targetDeviceId) ?: ""
        val request = Request.Builder()
            .url(url)
            .addHeader("Authorization", "Bearer $token")
            .addHeader("X-Snow-Device-Id", deviceId)
            .post(jsonBody.toRequestBody(JSON_MEDIA_TYPE))
            .build()

        try {
            clientForHost(serverHost, targetDeviceId).newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    SafeLog.w(TAG, "Transfer initialization failed: HTTP ${response.code}")
                    return@withContext null
                }
                val bodyStr = response.body?.string() ?: "{}"
                val json = JSONObject(bodyStr)
                val transferId = json.getString("transfer_id")
                val resumeOffset = json.optLong("resume_offset", 0L)
                Pair(transferId, resumeOffset)
            }
        } catch (e: Exception) {
            SafeLog.e(TAG, "Exception during transfer init: ${e.message}", e)
            null
        }
    }

    /**
     * Upload a local File to the desktop server with 64 KiB chunk streaming,
     * resume support, and progress reporting.
     */
    open suspend fun uploadFile(
        serverHost: String,
        transferPort: Int,
        file: File,
        onProgress: ((TransferProgress) -> Unit)? = null
    ): TransferResult = uploadFileInternal(
        serverHost = serverHost,
        transferPort = transferPort,
        file = file,
        targetDeviceId = null,
        onProgress = onProgress
    )

    open suspend fun uploadFile(
        serverHost: String,
        transferPort: Int,
        file: File,
        targetDeviceId: String?,
        onProgress: ((TransferProgress) -> Unit)? = null
    ): TransferResult {
        if (targetDeviceId.isNullOrBlank()) {
            return uploadFile(serverHost, transferPort, file, onProgress)
        }
        return uploadFileInternal(
            serverHost = serverHost,
            transferPort = transferPort,
            file = file,
            targetDeviceId = targetDeviceId,
            onProgress = onProgress
        )
    }

    private suspend fun uploadFileInternal(
        serverHost: String,
        transferPort: Int,
        file: File,
        targetDeviceId: String? = null,
        onProgress: ((TransferProgress) -> Unit)? = null
    ): TransferResult = withContext(Dispatchers.IO) {
        val fileName = file.name
        val fileSize = file.length()
        val sha256 = computeSha256(file)

        // 0. Check relay quota upfront before hashing/uploading over metered relay
        var activeHost = serverHost
        var activePort = transferPort
        val (initialRoute, initialBadge) = resolveSocketRouteAndBadge(activeHost)
        checkRelayQuotaPreflight(initialRoute, fileSize)?.let { quotaMsg ->
            return@withContext TransferResult.Error(null, quotaMsg, 413)
        }

        // 1. Check duplicate
        val dupResult = checkDuplicate(activeHost, activePort, fileName, sha256, targetDeviceId = targetDeviceId)
        if (dupResult.alreadyExists) {
            SafeLog.i(TAG, "File '$fileName' already exists on desktop core with matching SHA-256.")
            return@withContext TransferResult.Duplicate(fileName, sha256)
        }

        // 2. Initialize transfer session
        val init = initTransfer(activeHost, activePort, fileName, fileSize, sha256, "UPLOAD", targetDeviceId = targetDeviceId)
            ?: return@withContext TransferResult.Error(null, "Failed to initialize upload session.")
        val transferId = init.first
        var resumeOffset = init.second

        activeTransferIds.add(transferId)
        cancelledIds.remove(transferId)
        onTransferSessionStarted?.invoke(transferId, fileName, "UPLOAD", activeHost)

        var activeRoute = initialRoute
        var activeBadge = initialBadge
        val peerKey = resolveEffectiveTargetDeviceId(activeHost, targetDeviceId) ?: activeHost
        transportOrchestrator?.pinTransfer(transferId, peerKey, activeRoute, activeHost, activePort)

        var lastError: TransferResult.Error? = null

        try {
            for (attempt in 0..maxRetryAttempts) {
                if (isCancelledFor(transferId)) {
                    return@withContext TransferResult.Error(transferId, "Transfer cancelled")
                }
                if (attempt > 0) {
                    val backoffMs = minOf(retryBaseDelayMs * (1L shl (attempt - 1)), 4000L)
                    delay(backoffMs)
                    if (isCancelledFor(transferId)) {
                        return@withContext TransferResult.Error(transferId, "Transfer cancelled")
                    }
                    val fb = fallbackTargetForDeviceProvider?.invoke(activeHost, activeRoute, targetDeviceId)
                        ?: fallbackTargetProvider?.invoke(activeHost, activeRoute)
                    fb?.let { (fbHost, fbPort) ->
                        if (fbHost.isNotBlank() && (fbHost != activeHost || fbPort != activePort)) {
                            activeHost = fbHost
                            activePort = fbPort
                            val updatedRoute = resolveSocketRouteAndBadge(activeHost)
                            activeRoute = updatedRoute.first
                            activeBadge = updatedRoute.second
                            transportOrchestrator?.pinTransfer(transferId, peerKey, activeRoute, activeHost, activePort)
                        }
                    }
                    checkRelayQuotaPreflight(activeRoute, fileSize)?.let { quotaMsg ->
                        return@withContext TransferResult.Error(transferId, quotaMsg, 413)
                    }
                    queryUploadResumeOffset(activeHost, activePort, transferId, targetDeviceId = targetDeviceId)?.let { serverOffset ->
                        resumeOffset = serverOffset.coerceIn(0L, fileSize)
                    }
                }

                val baseUrl = getBaseUrl(activeHost, activePort)
                val uploadUrl = "$baseUrl/api/v1/transfers/upload/$transferId"
                val attemptOffset = resumeOffset.coerceIn(0L, fileSize)
                val requestBody = object : RequestBody() {
                    override fun contentType() = OCTET_STREAM
                    override fun contentLength() = fileSize - attemptOffset

                    override fun writeTo(sink: BufferedSink) {
                        FileInputStream(file).use { input ->
                            if (attemptOffset > 0L) {
                                skipExactBytes(input, attemptOffset)
                            }
                            val buffer = ByteArray(CHUNK_SIZE)
                            var bytesRead: Int
                            var totalWritten = attemptOffset
                            var lastProgressEmitMs = 0L

                            while (input.read(buffer).also { bytesRead = it } != -1) {
                                if (isCancelledFor(transferId)) {
                                    throw IOException("Transfer cancelled")
                                }
                                sink.write(buffer, 0, bytesRead)
                                totalWritten += bytesRead
                                val nowMs = android.os.SystemClock.elapsedRealtime()
                                val isFinal = fileSize in 1L..totalWritten
                                if (onProgress != null && (lastProgressEmitMs == 0L || isFinal || (nowMs - lastProgressEmitMs) >= 150L)) {
                                    lastProgressEmitMs = nowMs
                                    val percent = if (fileSize > 0L) ((totalWritten * 100L) / fileSize).toInt().coerceIn(0, 100) else 100
                                    onProgress.invoke(
                                        TransferProgress(
                                            transferId = transferId,
                                            bytesTransferred = totalWritten,
                                            totalBytes = fileSize,
                                            percent = percent,
                                            transportRoute = activeRoute.wireName,
                                            routeBadge = activeBadge
                                        )
                                    )
                                }
                            }
                        }
                    }
                }

                val token = getAuthToken(activeHost, targetDeviceId) ?: ""
                val reqBuilder = Request.Builder()
                    .url(uploadUrl)
                    .addHeader("Authorization", "Bearer $token")
                    .addHeader("X-Snow-Device-Id", deviceId)
                    .addHeader("X-Snow-Filename", fileName)
                    .addHeader("X-Snow-Filesize", fileSize.toString())
                    .addHeader("X-Snow-SHA256", sha256)
                    .addHeader("X-Snow-Transport-Hint", activeRoute.wireName)

                if (attemptOffset > 0L && fileSize > attemptOffset) {
                    reqBuilder.addHeader("Content-Range", "bytes $attemptOffset-${fileSize - 1}/$fileSize")
                }

                val request = reqBuilder.post(requestBody).build()
                val call = clientForHost(activeHost, targetDeviceId).newCall(request)
                activeCall.set(call)
                activeCallsById[transferId] = call

                try {
                    val resOrNull = call.execute().use { response ->
                        if (response.isSuccessful) {
                            val bodyStr = response.body?.string() ?: "{}"
                            val json = JSONObject(bodyStr)
                            val verifiedHash = json.optString("sha256", sha256)
                            val respRoute = json.optString("transport", "").takeIf { it.isNotBlank() }
                            val respBadge = json.optString("transport_badge", "").takeIf { it.isNotBlank() }
                            val finalRoute = resolveSocketRouteAndBadge(activeHost, respRoute, respBadge)
                            SafeLog.i(TAG, "Upload completed successfully via ${finalRoute.second}. Verified SHA-256: $verifiedHash")
                            TransferResult.Success(
                                transferId = transferId,
                                sha256 = verifiedHash,
                                file = file,
                                transportRoute = finalRoute.first.wireName,
                                routeBadge = finalRoute.second
                            )
                        } else if (response.code == 416 && attempt < maxRetryAttempts) {
                            lastError = TransferResult.Error(transferId, "Range mismatch (HTTP 416).", 416)
                            null
                        } else if (isRetryableHttpCode(response.code) && attempt < maxRetryAttempts) {
                            lastError = TransferResult.Error(transferId, "Upload failed with HTTP ${response.code}", response.code)
                            null
                        } else if (response.code == 422) {
                            TransferResult.Error(transferId, "Integrity verification failed (HTTP 422).", 422)
                        } else {
                            TransferResult.Error(transferId, "Upload failed with HTTP ${response.code}", response.code)
                        }
                    }
                    if (resOrNull != null) {
                        return@withContext resOrNull
                    }
                } catch (e: CancellationException) {
                    call.cancel()
                    throw e
                } catch (e: Exception) {
                    if (isCancelledFor(transferId) || call.isCanceled()) {
                        return@withContext TransferResult.Error(transferId, "Transfer cancelled")
                    }
                    lastError = TransferResult.Error(transferId, e.message ?: "Upload network exception")
                    if (attempt >= maxRetryAttempts) {
                        return@withContext lastError!!
                    }
                    SafeLog.w(TAG, "Upload attempt ${attempt + 1} failed (${e.message}); resuming via Range...")
                } finally {
                    activeCall.compareAndSet(call, null)
                    activeCallsById.remove(transferId, call)
                }
            }
            lastError ?: TransferResult.Error(transferId, "Upload failed after retries.")
        } finally {
            activeTransferIds.remove(transferId)
            transportOrchestrator?.unpinTransfer(transferId)
        }
    }

    /**
     * Upload an arbitrary content stream from Android Storage Access Framework (SAF) Uri.
     */
    suspend fun uploadUri(
        serverHost: String,
        transferPort: Int,
        uri: Uri,
        fileName: String,
        fileSize: Long,
        targetDeviceId: String? = null,
        onProgress: ((TransferProgress) -> Unit)? = null
    ): TransferResult = uploadUriStream(
        serverHost = serverHost,
        transferPort = transferPort,
        fileName = fileName,
        fileSize = fileSize,
        streamOpener = { context.contentResolver.openInputStream(uri) },
        targetDeviceId = targetDeviceId,
        onProgress = onProgress
    )

    internal suspend fun uploadUriStream(
        serverHost: String,
        transferPort: Int,
        fileName: String,
        fileSize: Long,
        streamOpener: () -> InputStream?,
        targetDeviceId: String? = null,
        onProgress: ((TransferProgress) -> Unit)? = null
    ): TransferResult = withContext(Dispatchers.IO) {
        var activeHost = serverHost
        var activePort = transferPort
        val (initialRoute, initialBadge) = resolveSocketRouteAndBadge(activeHost)
        checkRelayQuotaPreflight(initialRoute, fileSize)?.let { quotaMsg ->
            return@withContext TransferResult.Error(null, quotaMsg, 413)
        }
        val sha256 = streamOpener()?.use { computeSha256(it) }
            ?: return@withContext TransferResult.Error(null, "Unable to read URI stream for digest.")

        // Duplicate check
        val dupResult = checkDuplicate(activeHost, activePort, fileName, sha256, targetDeviceId = targetDeviceId)
        if (dupResult.alreadyExists) {
            return@withContext TransferResult.Duplicate(fileName, sha256)
        }

        // Init transfer
        val init = initTransfer(activeHost, activePort, fileName, fileSize, sha256, "UPLOAD", targetDeviceId = targetDeviceId)
            ?: return@withContext TransferResult.Error(null, "Failed to initialize upload session.")
        val transferId = init.first
        var resumeOffset = init.second

        activeTransferIds.add(transferId)
        cancelledIds.remove(transferId)
        onTransferSessionStarted?.invoke(transferId, fileName, "UPLOAD", activeHost)

        var activeRoute = initialRoute
        var activeBadge = initialBadge
        val peerKey = resolveEffectiveTargetDeviceId(activeHost, targetDeviceId) ?: activeHost
        transportOrchestrator?.pinTransfer(transferId, peerKey, activeRoute, activeHost, activePort)
        var lastError: TransferResult.Error? = null

        try {
            for (attempt in 0..maxRetryAttempts) {
            if (isCancelledFor(transferId)) {
                return@withContext TransferResult.Error(transferId, "Transfer cancelled")
            }
            if (attempt > 0) {
                val backoffMs = minOf(retryBaseDelayMs * (1L shl (attempt - 1)), 4000L)
                delay(backoffMs)
                if (isCancelledFor(transferId)) {
                    return@withContext TransferResult.Error(transferId, "Transfer cancelled")
                }
                val fb = fallbackTargetForDeviceProvider?.invoke(activeHost, activeRoute, targetDeviceId)
                    ?: fallbackTargetProvider?.invoke(activeHost, activeRoute)
                fb?.let { (fbHost, fbPort) ->
                    if (fbHost.isNotBlank() && (fbHost != activeHost || fbPort != activePort)) {
                        activeHost = fbHost
                        activePort = fbPort
                        val updatedRoute = resolveSocketRouteAndBadge(activeHost)
                        activeRoute = updatedRoute.first
                        activeBadge = updatedRoute.second
                        transportOrchestrator?.pinTransfer(transferId, peerKey, activeRoute, activeHost, activePort)
                    }
                }
                checkRelayQuotaPreflight(activeRoute, fileSize)?.let { quotaMsg ->
                    return@withContext TransferResult.Error(transferId, quotaMsg, 413)
                }
                queryUploadResumeOffset(activeHost, activePort, transferId, targetDeviceId = targetDeviceId)?.let { serverOffset ->
                    resumeOffset = serverOffset.coerceIn(0L, fileSize)
                }
            }

            val baseUrl = getBaseUrl(activeHost, activePort)
            val uploadUrl = "$baseUrl/api/v1/transfers/upload/$transferId"
            val attemptOffset = resumeOffset.coerceIn(0L, fileSize)
            val requestBody = object : RequestBody() {
                override fun contentType() = OCTET_STREAM
                override fun contentLength() = fileSize - attemptOffset

                override fun writeTo(sink: BufferedSink) {
                    val rawStream = streamOpener()
                        ?: throw IOException("Unable to open SAF URI stream for $fileName")
                    rawStream.use { input ->
                        if (attemptOffset > 0L) {
                            skipExactBytes(input, attemptOffset)
                        }
                        val buffer = ByteArray(CHUNK_SIZE)
                        var bytesRead: Int
                        var totalWritten = attemptOffset
                        var lastProgressEmitMs = 0L

                        while (input.read(buffer).also { bytesRead = it } != -1) {
                            if (isCancelledFor(transferId)) {
                                throw IOException("Transfer cancelled")
                            }
                            sink.write(buffer, 0, bytesRead)
                            totalWritten += bytesRead
                            val nowMs = android.os.SystemClock.elapsedRealtime()
                            val isFinal = fileSize in 1L..totalWritten
                            if (onProgress != null && (lastProgressEmitMs == 0L || isFinal || (nowMs - lastProgressEmitMs) >= 150L)) {
                                lastProgressEmitMs = nowMs
                                val percent = if (fileSize > 0L) ((totalWritten * 100L) / fileSize).toInt().coerceIn(0, 100) else 100
                                onProgress.invoke(
                                    TransferProgress(
                                        transferId = transferId,
                                        bytesTransferred = totalWritten,
                                        totalBytes = fileSize,
                                        percent = percent,
                                        transportRoute = activeRoute.wireName,
                                        routeBadge = activeBadge
                                    )
                                )
                            }
                        }
                    }
                }
            }

            val token = getAuthToken(activeHost, targetDeviceId) ?: ""
            val reqBuilder = Request.Builder()
                .url(uploadUrl)
                .addHeader("Authorization", "Bearer $token")
                .addHeader("X-Snow-Device-Id", deviceId)
                .addHeader("X-Snow-Filename", fileName)
                .addHeader("X-Snow-Filesize", fileSize.toString())
                .addHeader("X-Snow-SHA256", sha256)
                .addHeader("X-Snow-Transport-Hint", activeRoute.wireName)

            if (attemptOffset > 0L && fileSize > attemptOffset) {
                reqBuilder.addHeader("Content-Range", "bytes $attemptOffset-${fileSize - 1}/$fileSize")
            }

            val request = reqBuilder.post(requestBody).build()
            val call = clientForHost(activeHost, targetDeviceId).newCall(request)
            activeCall.set(call)
            activeCallsById[transferId] = call

            try {
                val resOrNull = call.execute().use { response ->
                    if (response.isSuccessful) {
                        val bodyStr = response.body?.string() ?: "{}"
                        val json = JSONObject(bodyStr)
                        val verifiedHash = json.optString("sha256", sha256)
                        val respRoute = json.optString("transport", "").takeIf { it.isNotBlank() }
                        val respBadge = json.optString("transport_badge", "").takeIf { it.isNotBlank() }
                        val finalRoute = resolveSocketRouteAndBadge(activeHost, respRoute, respBadge)
                        TransferResult.Success(
                            transferId = transferId,
                            sha256 = verifiedHash,
                            file = File(fileName),
                            transportRoute = finalRoute.first.wireName,
                            routeBadge = finalRoute.second
                        )
                    } else if (response.code == 416 && attempt < maxRetryAttempts) {
                        lastError = TransferResult.Error(transferId, "Range mismatch (HTTP 416).", 416)
                        null
                    } else if (isRetryableHttpCode(response.code) && attempt < maxRetryAttempts) {
                        lastError = TransferResult.Error(transferId, "Upload failed with HTTP ${response.code}", response.code)
                        null
                    } else if (response.code == 422) {
                        TransferResult.Error(transferId, "Integrity verification failed (HTTP 422).", 422)
                    } else {
                        TransferResult.Error(transferId, "Upload failed with HTTP ${response.code}", response.code)
                    }
                }
                if (resOrNull != null) {
                    return@withContext resOrNull
                }
            } catch (e: CancellationException) {
                call.cancel()
                throw e
            } catch (e: Exception) {
                if (isCancelledFor(transferId) || call.isCanceled()) {
                    SafeLog.i(TAG, "Upload URI cancelled by user: $fileName")
                    return@withContext TransferResult.Error(transferId, "Transfer cancelled")
                }
                lastError = TransferResult.Error(transferId, e.message ?: "Upload network exception")
                if (attempt >= maxRetryAttempts) {
                    SafeLog.e(TAG, "Upload URI failed after retries: ${e.message}", e)
                    return@withContext lastError!!
                }
                SafeLog.w(TAG, "Upload URI attempt ${attempt + 1} failed (${e.message}); retrying...")
            } finally {
                activeCall.compareAndSet(call, null)
                activeCallsById.remove(transferId, call)
            }
        }
        lastError ?: TransferResult.Error(transferId, "Upload failed after retries.")
        } finally {
            activeTransferIds.remove(transferId)
            transportOrchestrator?.unpinTransfer(transferId)
        }
    }

    /**
     * Download a file from desktop server with support for HTTP Range resume, bounded retries
     * on transient disconnects, HTTP 416 recovery, and SHA-256 verification before atomic commit.
     */
    suspend fun downloadFile(
        serverHost: String,
        transferPort: Int,
        transferId: String,
        destinationFile: File,
        expectedSha256: String,
        resume: Boolean = true,
        targetDeviceId: String? = null,
        onProgress: ((TransferProgress) -> Unit)? = null
    ): TransferResult = withContext(Dispatchers.IO) {
        val partFile = File(destinationFile.parentFile, "${destinationFile.name}.part")
        destinationFile.parentFile?.mkdirs()

        activeTransferIds.add(transferId)
        cancelledIds.remove(transferId)
        onTransferSessionStarted?.invoke(transferId, destinationFile.name, "DOWNLOAD", serverHost)

        var activeHost = serverHost
        var activePort = transferPort
        var resolvedRoutePair = resolveSocketRouteAndBadge(activeHost)
        var activeRoute = resolvedRoutePair.first
        var activeBadge = resolvedRoutePair.second
        val peerKey = resolveEffectiveTargetDeviceId(activeHost, targetDeviceId) ?: activeHost
        transportOrchestrator?.pinTransfer(transferId, peerKey, activeRoute, activeHost, activePort)

        var lastError: TransferResult.Error? = null
        var handled416Once = false

        try {
            for (attempt in 0..maxRetryAttempts) {
                if (isCancelledFor(transferId)) {
                    partFile.delete()
                    return@withContext TransferResult.Error(transferId, "Transfer cancelled")
                }
                if (attempt > 0) {
                    val backoffMs = minOf(retryBaseDelayMs * (1L shl (attempt - 1)), 4000L)
                    delay(backoffMs)
                    if (isCancelledFor(transferId)) {
                        partFile.delete()
                        return@withContext TransferResult.Error(transferId, "Transfer cancelled")
                    }
                    val fb = fallbackTargetForDeviceProvider?.invoke(activeHost, activeRoute, targetDeviceId)
                        ?: fallbackTargetProvider?.invoke(activeHost, activeRoute)
                    fb?.let { (fbHost, fbPort) ->
                        if (fbHost.isNotBlank() && (fbHost != activeHost || fbPort != activePort)) {
                            activeHost = fbHost
                            activePort = fbPort
                            resolvedRoutePair = resolveSocketRouteAndBadge(activeHost)
                            activeRoute = resolvedRoutePair.first
                            activeBadge = resolvedRoutePair.second
                            transportOrchestrator?.pinTransfer(transferId, peerKey, activeRoute, activeHost, activePort)
                        }
                    }
                }

                val baseUrl = getBaseUrl(activeHost, activePort)
                val downloadUrl = "$baseUrl/api/v1/transfers/download/$transferId"
                val resumeOffset = if (resume && partFile.exists()) partFile.length() else 0L
                val token = getAuthToken(activeHost, targetDeviceId) ?: ""
                val reqBuilder = Request.Builder()
                    .url(downloadUrl)
                    .addHeader("Authorization", "Bearer $token")
                    .addHeader("X-Snow-Device-Id", deviceId)
                    .addHeader("X-Snow-Transport-Hint", activeRoute.wireName)

                if (resumeOffset > 0L) {
                    reqBuilder.addHeader("Range", "bytes=$resumeOffset-")
                }

            val request = reqBuilder.get().build()
            val call = clientForHost(activeHost, targetDeviceId).newCall(request)
            activeCall.set(call)
            activeCallsById[transferId] = call

            try {
                var needsRetry = false
                var readyToCommit = false
                var immediateError: TransferResult.Error? = null

                call.execute().use { response ->
                    if (response.code == 416) {
                        val totalFromHeader = response.header("Content-Range")
                            ?.let { Regex("""bytes\s+\*/(\d+)""").find(it)?.groupValues?.getOrNull(1)?.toLongOrNull() }
                        if (totalFromHeader != null && resumeOffset == totalFromHeader && partFile.exists()) {
                            readyToCommit = true
                            return@use
                        }
                        if (!handled416Once) {
                            handled416Once = true
                            partFile.delete()
                            needsRetry = attempt < maxRetryAttempts
                            lastError = TransferResult.Error(transferId, "Range offset rejected (HTTP 416)", 416)
                            return@use
                        }
                        immediateError = TransferResult.Error(transferId, "Download failed with HTTP 416", 416)
                        return@use
                    }

                    if (response.code != 200 && response.code != 206) {
                        if (isRetryableHttpCode(response.code) && attempt < maxRetryAttempts) {
                            lastError = TransferResult.Error(transferId, "Download failed with HTTP ${response.code}", response.code)
                            needsRetry = true
                        } else {
                            immediateError = TransferResult.Error(
                                transferId,
                                "Download failed with HTTP ${response.code}",
                                response.code
                            )
                        }
                        return@use
                    }

                    val respRoute = response.header("X-Snow-Transport-Route")?.takeIf { it.isNotBlank() }
                    val respBadge = response.header("X-Snow-Transport-Badge")?.takeIf { it.isNotBlank() }
                    val headerResolved = resolveSocketRouteAndBadge(activeHost, respRoute, respBadge)
                    activeRoute = headerResolved.first
                    activeBadge = headerResolved.second

                    val append = response.code == 206 && resumeOffset > 0L
                    val body = response.body
                    if (body == null) {
                        if (attempt < maxRetryAttempts) {
                            lastError = TransferResult.Error(transferId, "Empty response body")
                            needsRetry = true
                        } else {
                            immediateError = TransferResult.Error(transferId, "Empty response body")
                        }
                        return@use
                    }

                    val contentLength = body.contentLength()
                    val totalExpected = if (contentLength >= 0L) {
                        if (append) resumeOffset + contentLength else contentLength
                    } else {
                        -1L
                    }

                    var downloaded = if (append) resumeOffset else 0L
                    body.byteStream().use { input ->
                        FileOutputStream(partFile, append).use { output ->
                            val buffer = ByteArray(CHUNK_SIZE)
                            var bytesRead: Int
                            var lastProgressEmitMs = 0L
                            while (input.read(buffer).also { bytesRead = it } != -1) {
                                if (isCancelledFor(transferId)) {
                                    throw IOException("Transfer cancelled")
                                }
                                output.write(buffer, 0, bytesRead)
                                downloaded += bytesRead
                                val nowMs = android.os.SystemClock.elapsedRealtime()
                                val isFinal = totalExpected > 0L && downloaded >= totalExpected
                                if (onProgress != null && (lastProgressEmitMs == 0L || isFinal || (nowMs - lastProgressEmitMs) >= 150L)) {
                                    lastProgressEmitMs = nowMs
                                    val percent = if (totalExpected > 0L) ((downloaded * 100L) / totalExpected).toInt().coerceIn(0, 100) else 100
                                    onProgress.invoke(
                                        TransferProgress(
                                            transferId = transferId,
                                            bytesTransferred = downloaded,
                                            totalBytes = totalExpected,
                                            percent = percent,
                                            transportRoute = activeRoute.wireName,
                                            routeBadge = activeBadge
                                        )
                                    )
                                }
                            }
                            output.flush()
                        }
                    }

                    if (totalExpected > 0L && downloaded < totalExpected) {
                        throw IOException("Truncated download stream ($downloaded/$totalExpected bytes received)")
                    }
                    readyToCommit = true
                }

                if (immediateError != null) {
                    return@withContext immediateError!!
                }
                if (needsRetry) {
                    continue
                }
                if (readyToCommit) {
                    val actualSha256 = computeSha256(partFile)
                    if (!actualSha256.equals(expectedSha256.trim(), ignoreCase = true)) {
                        partFile.delete()
                        return@withContext TransferResult.Error(
                            transferId,
                            "Downloaded file integrity mismatch: expected $expectedSha256, got $actualSha256",
                            422
                        )
                    }

                    if (destinationFile.exists()) {
                        destinationFile.delete()
                    }
                    if (!partFile.renameTo(destinationFile)) {
                        partFile.copyTo(destinationFile, overwrite = true)
                        partFile.delete()
                    }

                    SafeLog.i(TAG, "Download completed via $activeBadge: ${destinationFile.name}")
                    return@withContext TransferResult.Success(
                        transferId = transferId,
                        sha256 = actualSha256,
                        file = destinationFile,
                        transportRoute = activeRoute.wireName,
                        routeBadge = activeBadge
                    )
                }
            } catch (e: CancellationException) {
                call.cancel()
                partFile.delete()
                throw e
            } catch (e: Exception) {
                if (isCancelledFor(transferId) || call.isCanceled()) {
                    partFile.delete()
                    SafeLog.i(TAG, "Download cancelled by user: ${destinationFile.name}")
                    return@withContext TransferResult.Error(transferId, "Transfer cancelled")
                }
                lastError = TransferResult.Error(transferId, e.message ?: "Download exception")
                if (attempt >= maxRetryAttempts) {
                    SafeLog.e(TAG, "Download exception after retries: ${e.message}", e)
                    return@withContext lastError!!
                }
                SafeLog.w(TAG, "Download attempt ${attempt + 1} interrupted (${e.message}); resuming via HTTP Range...")
            } finally {
                activeCall.compareAndSet(call, null)
                activeCallsById.remove(transferId, call)
            }
        }
        lastError ?: TransferResult.Error(transferId, "Download failed after retries.")
        } finally {
            activeTransferIds.remove(transferId)
            transportOrchestrator?.unpinTransfer(transferId)
        }
    }

    data class ScreenSenderInfo(
        val senderDeviceId: String,
        val senderName: String,
        val senderPlatform: String,
        val sessionId: String,
        val fps: Float,
        val frameWidth: Int,
        val frameHeight: Int,
        val frameSeq: Long,
        val routeBadge: String,
        val hasFrame: Boolean
    )

    data class ScreenFrameResult(
        val bytes: ByteArray,
        val sessionId: String,
        val senderId: String,
        val senderName: String,
        val frameSeq: Long,
        val timestamp: String
    )

    /**
     * Post a single bounded JPEG screen frame to the desktop HTTP transfer server.
     */
    suspend fun postScreenFrame(
        serverHost: String,
        transferPort: Int,
        frameBytes: ByteArray,
        sessionId: String,
        width: Int,
        height: Int,
        fps: Float,
        senderId: String? = null,
        senderName: String? = null,
        senderPlatform: String = "android",
        frameSeq: Long = 0L,
        targetDeviceIds: List<String> = emptyList()
    ): Boolean = withContext(Dispatchers.IO) {
        val baseUrl = getBaseUrl(serverHost, transferPort)
        val url = "$baseUrl/api/v1/screen/frame"
        val token = getAuthToken(serverHost) ?: ""
        val mediaType = "image/jpeg".toMediaType()
        val reqBody = frameBytes.toRequestBody(mediaType)
        val reqBuilder = Request.Builder()
            .url(url)
            .addHeader("Authorization", "Bearer $token")
            .addHeader("X-Snow-Device-Id", deviceId)
            .addHeader("X-Snow-Sender-Id", senderId ?: deviceId)
            .addHeader("X-Snow-Sender-Platform", senderPlatform)
            .addHeader("X-Snow-Session-Id", sessionId)
            .addHeader("X-Snow-Frame-Width", width.toString())
            .addHeader("X-Snow-Frame-Height", height.toString())
            .addHeader("X-Snow-FPS", fps.toString())
        if (!senderName.isNullOrBlank()) {
            reqBuilder.addHeader("X-Snow-Sender-Name", senderName)
        }
        if (frameSeq > 0L) {
            reqBuilder.addHeader("X-Snow-Frame-Seq", frameSeq.toString())
        }
        if (targetDeviceIds.isNotEmpty()) {
            reqBuilder.addHeader("X-Snow-Target-Device-Ids", targetDeviceIds.joinToString(","))
        }
        val request = reqBuilder.post(reqBody).build()

        try {
            screenClientForHost(serverHost).newCall(request).execute().use { response ->
                response.isSuccessful
            }
        } catch (e: Exception) {
            SafeLog.w(TAG, "Screen frame POST error: ${e.message}")
            false
        }
    }

    /**
     * List active screen senders authorized for this Full Control device.
     */
    suspend fun getScreenSenders(
        serverHost: String,
        transferPort: Int = 8766
    ): List<ScreenSenderInfo> = withContext(Dispatchers.IO) {
        val baseUrl = getBaseUrl(serverHost, transferPort)
        val url = "$baseUrl/api/v1/screen/senders"
        val token = getAuthToken(serverHost) ?: ""
        val req = Request.Builder()
            .url(url)
            .get()
            .addHeader("Authorization", "Bearer $token")
            .addHeader("X-Snow-Device-Id", deviceId)
            .build()
        try {
            screenClientForHost(serverHost).newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@withContext emptyList()
                val raw = resp.body?.string() ?: return@withContext emptyList()
                val obj = JSONObject(raw)
                val arr = obj.optJSONArray("senders") ?: return@withContext emptyList()
                val list = mutableListOf<ScreenSenderInfo>()
                for (i in 0 until arr.length()) {
                    val item = arr.optJSONObject(i) ?: continue
                    list.add(
                        ScreenSenderInfo(
                            senderDeviceId = item.optString("sender_device_id", item.optString("device_id", "")),
                            senderName = item.optString("sender_name", "Peer Device"),
                            senderPlatform = item.optString("sender_platform", "unknown"),
                            sessionId = item.optString("session_id", ""),
                            fps = item.optDouble("fps", 2.0).toFloat(),
                            frameWidth = item.optInt("frame_width", 0),
                            frameHeight = item.optInt("frame_height", 0),
                            frameSeq = item.optLong("frame_seq", 0L),
                            routeBadge = item.optString("route_badge", ""),
                            hasFrame = item.optBoolean("has_frame", false)
                        )
                    )
                }
                list
            }
        } catch (e: Exception) {
            SafeLog.w(TAG, "getScreenSenders error: ${e.message}")
            emptyList()
        }
    }

    /**
     * Fetch the latest live screen frame for an authorized sender over HTTPS.
     */
    suspend fun getScreenFrame(
        serverHost: String,
        transferPort: Int = 8766,
        senderId: String? = null
    ): ScreenFrameResult? = withContext(Dispatchers.IO) {
        val baseUrl = getBaseUrl(serverHost, transferPort)
        val suffix = if (!senderId.isNullOrBlank()) "?sender_id=${java.net.URLEncoder.encode(senderId, "UTF-8")}" else ""
        val url = "$baseUrl/api/v1/screen/frame$suffix"
        val token = getAuthToken(serverHost) ?: ""
        val req = Request.Builder()
            .url(url)
            .get()
            .addHeader("Authorization", "Bearer $token")
            .addHeader("X-Snow-Device-Id", deviceId)
            .build()
        try {
            screenClientForHost(serverHost).newCall(req).execute().use { resp ->
                if (resp.code != 200) return@withContext null
                val bytes = resp.body?.bytes() ?: return@withContext null
                if (bytes.isEmpty() || bytes.size > MAX_SCREEN_FRAME_BYTES) return@withContext null
                ScreenFrameResult(
                    bytes = bytes,
                    sessionId = resp.header("X-Snow-Session-Id") ?: "",
                    senderId = resp.header("X-Snow-Sender-Id") ?: (senderId ?: ""),
                    senderName = resp.header("X-Snow-Sender-Name") ?: "Peer Screen",
                    frameSeq = resp.header("X-Snow-Frame-Seq")?.toLongOrNull() ?: 0L,
                    timestamp = resp.header("X-Snow-Timestamp") ?: ""
                )
            }
        } catch (e: Exception) {
            SafeLog.w(TAG, "getScreenFrame error: ${e.message}")
            null
        }
    }

    /**
     * Notify host viewer subscription state so zero viewers stops capture automatically.
     */
    suspend fun postScreenSubscribe(
        serverHost: String,
        transferPort: Int = 8766,
        subscribe: Boolean
    ): Boolean = withContext(Dispatchers.IO) {
        val baseUrl = getBaseUrl(serverHost, transferPort)
        val url = "$baseUrl/api/v1/screen/subscribe"
        val token = getAuthToken(serverHost) ?: ""
        val body = JSONObject().put("action", if (subscribe) "subscribe" else "unsubscribe").toString()
            .toRequestBody(JSON_MEDIA_TYPE)
        val req = Request.Builder()
            .url(url)
            .post(body)
            .addHeader("Authorization", "Bearer $token")
            .addHeader("X-Snow-Device-Id", deviceId)
            .build()
        try {
            screenClientForHost(serverHost).newCall(req).execute().use { it.isSuccessful }
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Signal the desktop HTTP transfer server that screen streaming has stopped.
     */
    suspend fun postScreenStreamStop(
        serverHost: String,
        transferPort: Int
    ): Boolean = withContext(Dispatchers.IO) {
        val baseUrl = getBaseUrl(serverHost, transferPort)
        val url = "$baseUrl/api/v1/screen/stop"
        val token = getAuthToken(serverHost) ?: ""
        val emptyBody = "".toRequestBody(JSON_MEDIA_TYPE)
        val request = Request.Builder()
            .url(url)
            .addHeader("Authorization", "Bearer $token")
            .addHeader("X-Snow-Device-Id", deviceId)
            .post(emptyBody)
            .build()

        try {
            screenClientForHost(serverHost).newCall(request).execute().use { response ->
                response.isSuccessful
            }
        } catch (e: Exception) {
            SafeLog.w(TAG, "Screen stop POST error: ${e.message}")
            false
        }
    }

    /**
     * Retrieve scaled desktop wallpaper preview from the HTTPS transfer server.
     * Supports ETag / If-None-Match for efficient 304 caching.
     */
    suspend fun getDesktopWallpaper(
        serverHost: String,
        transferPort: Int = 8766,
        ifNoneMatch: String? = null
    ): WallpaperResult = withContext(Dispatchers.IO) {
        val baseUrl = getBaseUrl(serverHost, transferPort)
        val url = "$baseUrl/api/v1/desktop/wallpaper"
        val reqBuilder = Request.Builder()
            .url(url)
            .get()
            .addHeader("X-Snow-Device-Id", deviceId)

        val token = getAuthToken(serverHost)
        if (!token.isNullOrBlank()) {
            reqBuilder.addHeader("Authorization", "Bearer $token")
        }
        if (!ifNoneMatch.isNullOrBlank()) {
            reqBuilder.addHeader("If-None-Match", ifNoneMatch)
        }

        try {
            clientForHost(serverHost).newCall(reqBuilder.build()).execute().use { response ->
                val etag = response.header("ETag")
                if (response.code == 304) {
                    return@withContext WallpaperResult.NotModified
                }
                if (!response.isSuccessful) {
                    return@withContext WallpaperResult.Unavailable
                }
                val bodyBytes = response.body?.bytes()
                if (bodyBytes != null && bodyBytes.isNotEmpty()) {
                    WallpaperResult.Updated(bodyBytes, etag)
                } else {
                    WallpaperResult.Unavailable
                }
            }
        } catch (e: Exception) {
            SafeLog.w(TAG, "Wallpaper GET error: ${e.message}")
            WallpaperResult.Unavailable
        }
    }

    /**
     * Query paired desktop for signed APK update metadata.
     */
    suspend fun getAppUpdateInfo(serverHost: String, transferPort: Int = 8766): Result<AppUpdateInfo> = withContext(Dispatchers.IO) {
        val baseUrl = getBaseUrl(serverHost, transferPort)
        val url = "$baseUrl/api/v1/app/update-info"
        val reqBuilder = Request.Builder()
            .url(url)
            .get()
            .addHeader("X-Snow-Device-Id", deviceId)

        val token = getAuthToken(serverHost)
        if (!token.isNullOrBlank()) {
            reqBuilder.addHeader("Authorization", "Bearer $token")
        }

        try {
            clientForHost(serverHost).newCall(reqBuilder.build()).execute().use { response ->
                if (!response.isSuccessful) {
                    return@withContext Result.failure(Exception("Update info request failed with HTTP ${response.code}"))
                }
                val bodyStr = response.body?.string() ?: return@withContext Result.failure(Exception("Empty update info response"))
                val json = JSONObject(bodyStr)
                val info = AppUpdateInfo(
                    versionCode = json.optInt("version_code", 0),
                    versionName = json.optString("version_name", ""),
                    sizeBytes = json.optLong("size_bytes", 0L),
                    sha256 = json.optString("sha256", ""),
                    available = json.optBoolean("available", false)
                )
                Result.success(info)
            }
        } catch (e: Exception) {
            SafeLog.e(TAG, "getAppUpdateInfo error: ${e.message}")
            Result.failure(e)
        }
    }

    /**
     * Download signed APK directly from paired desktop into destFile with streaming SHA-256 verification.
     */
    suspend fun downloadAppApk(
        serverHost: String,
        transferPort: Int = 8766,
        destFile: File,
        expectedSha256: String,
        onProgress: ((Int) -> Unit)? = null
    ): Result<File> = withContext(Dispatchers.IO) {
        val baseUrl = getBaseUrl(serverHost, transferPort)
        val url = "$baseUrl/api/v1/app/apk"
        val reqBuilder = Request.Builder()
            .url(url)
            .get()
            .addHeader("X-Snow-Device-Id", deviceId)

        val token = getAuthToken(serverHost)
        if (!token.isNullOrBlank()) {
            reqBuilder.addHeader("Authorization", "Bearer $token")
        }

        destFile.parentFile?.mkdirs()
        val tempFile = File(destFile.parentFile, "${destFile.name}.part")
        if (tempFile.exists()) tempFile.delete()

        try {
            clientForHost(serverHost).newCall(reqBuilder.build()).execute().use { response ->
                if (!response.isSuccessful) {
                    return@withContext Result.failure(Exception("APK download failed with HTTP ${response.code}"))
                }
                val body = response.body ?: return@withContext Result.failure(Exception("Empty APK response body"))
                val contentLength = body.contentLength()
                var bytesRead = 0L

                body.byteStream().use { input ->
                    FileOutputStream(tempFile).use { output ->
                        val buffer = ByteArray(CHUNK_SIZE)
                        var read: Int
                        var lastProgressEmitMs = 0L
                        while (input.read(buffer).also { read = it } != -1) {
                            output.write(buffer, 0, read)
                            bytesRead += read
                            if (contentLength > 0 && onProgress != null) {
                                val nowMs = android.os.SystemClock.elapsedRealtime()
                                val isFinal = bytesRead >= contentLength
                                if (lastProgressEmitMs == 0L || isFinal || (nowMs - lastProgressEmitMs) >= 150L) {
                                    lastProgressEmitMs = nowMs
                                    val pct = ((bytesRead * 100) / contentLength).toInt().coerceIn(0, 100)
                                    onProgress(pct)
                                }
                            }
                        }
                        output.flush()
                    }
                }
            }

            val actualSha256 = computeSha256(tempFile)
            if (expectedSha256.isNotBlank() && !actualSha256.equals(expectedSha256, ignoreCase = true)) {
                tempFile.delete()
                return@withContext Result.failure(SecurityException("SHA-256 mismatch for APK: expected $expectedSha256, got $actualSha256"))
            }

            if (destFile.exists()) destFile.delete()
            if (!tempFile.renameTo(destFile)) {
                tempFile.copyTo(destFile, overwrite = true)
                tempFile.delete()
            }
            Result.success(destFile)
        } catch (e: Exception) {
            SafeLog.e(TAG, "downloadAppApk error: ${e.message}")
            if (tempFile.exists()) tempFile.delete()
            Result.failure(e)
        }
    }
}
