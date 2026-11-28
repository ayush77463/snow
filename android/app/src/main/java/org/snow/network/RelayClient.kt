package org.snow.network

import java.util.Base64
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import org.snow.protocol.ErrorCode
import org.snow.protocol.JsonSerialization
import org.snow.protocol.MessageType
import org.snow.protocol.SnowError
import org.snow.protocol.SnowMessage
import org.snow.security.CertPinStorage
import org.snow.security.SafeLog
import org.snow.security.SnowTrustManager
import org.snow.security.TlsConfig
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext

/**
 * Determine deterministic TLS role for end-to-end encrypted relay tunnels.
 * The node with lexicographically greater device_id acts as server.
 */
fun isTlsServerRole(localId: String, remoteId: String): Boolean = localId > remoteId

/**
 * Android client managing connection to an untrusted SNOW Remote Relay
 * and maintaining an End-to-End TLS 1.3 tunnel to the Desktop Core.
 */
class RelayClient @JvmOverloads constructor(
    val relayUrl: String,
    val deviceId: String,
    val groupId: String,
    val ticket: String,
    val targetPeerId: String,
    var certPinStorage: CertPinStorage? = null,
    val expectedPeerFingerprint: String? = null,
    val isClientMode: Boolean = (deviceId < targetPeerId),
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    val bootstrapToken: String = "",
    val hubToken: String = "",
    val networkId: String = "",
    val usePublicCaForOuterRelay: Boolean = false,
    val snowId: String = "",
    val heartbeatIntervalMs: Long = 20_000L
) {
    companion object {
        private const val TAG = "RelayClient"
        private val TUNNEL_INIT_SIGNAL = "SNOW_TUNNEL_INIT".toByteArray(Charsets.UTF_8)
        private val MEDIA_FRAME_MAGIC = "SNOW_MEDIA_JPG\u0000".toByteArray(Charsets.UTF_8)
        const val MAX_RELAY_MEDIA_FRAME_BYTES = 524288

        /**
         * Build Render Hub / legacy relay `hello` authentication payload.
         * Prefers Ed25519 hubToken or rendezvous bootstrapToken over legacy static HMAC tickets.
         */
        @JvmStatic
        @JvmOverloads
        fun buildHelloPayload(
            deviceId: String,
            groupId: String,
            ticket: String = "",
            bootstrapToken: String = "",
            hubToken: String = "",
            networkId: String = "",
            snowId: String = ""
        ): JSONObject {
            return JSONObject().apply {
                put("type", "hello")
                val cleanNetId = networkId.trim().uppercase()
                val cleanGroupId = groupId.trim()
                val cleanSnowId = snowId.trim().uppercase()
                when {
                    hubToken.isNotBlank() -> {
                        put("hub_token", hubToken.trim())
                        if (cleanNetId.isNotEmpty()) {
                            put("network_id", cleanNetId)
                        } else if (cleanGroupId.isNotEmpty() && !cleanGroupId.equals("default_group", ignoreCase = true)) {
                            put("network_id", cleanGroupId)
                        }
                        if (cleanSnowId.isNotEmpty()) put("snow_id", cleanSnowId)
                        put("device_id", deviceId)
                    }
                    bootstrapToken.isNotBlank() -> {
                        put("bootstrap_token", bootstrapToken.trim())
                        if (cleanNetId.isNotEmpty()) {
                            put("network_id", cleanNetId)
                        }
                        if (cleanSnowId.isNotEmpty()) put("snow_id", cleanSnowId)
                        put("device_id", deviceId)
                    }
                    else -> {
                        put("ticket", ticket)
                    }
                }
            }
        }
    }

    private var webSocket: WebSocket? = null
    private var tunnel: E2eRelayTunnel? = null

    private val _reachabilityState = MutableStateFlow(ReachabilityState.UNREACHABLE_OFFLINE)
    val reachabilityState: StateFlow<ReachabilityState> = _reachabilityState.asStateFlow()

    private val _tunnelEstablished = MutableStateFlow(false)
    val tunnelEstablished: StateFlow<Boolean> = _tunnelEstablished.asStateFlow()

    @Volatile
    var lastErrorMessage: String? = null
        private set

    var requestDispatcher: (suspend (action: String, data: Map<String, Any?>?) -> Pair<Map<String, Any?>?, SnowError?>)? = null
    var pairingRequestDispatcher: (suspend (action: String, data: Map<String, Any?>?, sourcePeerId: String) -> Pair<Map<String, Any?>?, SnowError?>)? = null
    var standbyPairingAllowedProvider: (() -> Boolean)? = null
    var mediaFrameHandler: ((sourceId: String, meta: Map<String, Any?>, jpegBytes: ByteArray) -> Unit)? = null
    var onTunnelEstablished: (() -> Unit)? = null
    var onTunnelFailed: ((String) -> Unit)? = null
    var webSocketFactory: ((Request, WebSocketListener) -> WebSocket)? = null
    private val pendingRequests = ConcurrentHashMap<String, (SnowMessage) -> Unit>()

    private data class StandbyPeerTunnel(
        val peerId: String,
        val tunnel: E2eRelayTunnel,
        val unpinnedPairingOnly: Boolean,
        val isServerRole: Boolean
    )

    private val standbyTunnels = ConcurrentHashMap<String, StandbyPeerTunnel>()

    fun isSessionAndTunnelVerified(): Boolean =
        _reachabilityState.value == ReachabilityState.ONLINE_RELAYED && _tunnelEstablished.value

    @Volatile
    private var shouldReconnect = false
    private var reconnectAttempts = 0
    private var reconnectJob: Job? = null
    private var heartbeatJob: Job? = null

    val isServer: Boolean = !isClientMode

    internal fun resolveExpectedPeerFingerprint(): String? {
        val explicit = expectedPeerFingerprint?.replace(":", "")?.replace(" ", "")?.trim()?.takeIf { it.isNotBlank() }
        if (explicit != null) return explicit
        val storage = certPinStorage ?: return null
        val perDevice = storage.getPinnedFingerprintForDevice(targetPeerId)
            ?.replace(":", "")?.replace(" ", "")?.trim()?.takeIf { it.isNotBlank() }
        if (perDevice != null) return perDevice
        return if (storage.listPinnedDeviceIds().isEmpty()) {
            storage.getPinnedFingerprint()?.replace(":", "")?.replace(" ", "")?.trim()?.takeIf { it.isNotBlank() }
        } else {
            null
        }
    }

    private val okHttpClient: OkHttpClient by lazy {
        val builder = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .pingInterval(30, TimeUnit.SECONDS)

        if (relayUrl.startsWith("wss://") && !usePublicCaForOuterRelay) {
            val storage = certPinStorage
            if (storage != null) {
                val trustManager = SnowTrustManager(storage)
                val sslContext = TlsConfig.createSslContext(trustManager)
                builder.sslSocketFactory(sslContext.socketFactory, trustManager)
                builder.hostnameVerifier(TlsConfig.createHostnameVerifier(storage))
            }
        }
        builder.build()
    }

    var keyManagers: Array<javax.net.ssl.KeyManager>? = null

    private fun verifyPinnedPeerChain(
        chain: Array<out java.security.cert.X509Certificate>?,
        expectedFp: String
    ) {
        if (chain.isNullOrEmpty()) {
            throw java.security.cert.CertificateException("Peer certificate chain is empty.")
        }
        val presented = TlsConfig.computeSha256Fingerprint(chain[0])
        if (!TlsConfig.fingerprintsMatch(expectedFp, presented)) {
            throw java.security.cert.CertificateException(
                "Relay peer certificate fingerprint mismatch! Expected: $expectedFp, Got: $presented"
            )
        }
    }

    fun createTunnelSslContext(isServerRole: Boolean = isServer): SSLContext {
        val expectedFp = resolveExpectedPeerFingerprint()
        val storage = certPinStorage
        val trustManager: javax.net.ssl.X509TrustManager = when {
            expectedFp != null -> object : javax.net.ssl.X509TrustManager {
                override fun checkClientTrusted(
                    chain: Array<out java.security.cert.X509Certificate>?,
                    authType: String?
                ) {
                    verifyPinnedPeerChain(chain, expectedFp)
                }

                override fun checkServerTrusted(
                    chain: Array<out java.security.cert.X509Certificate>?,
                    authType: String?
                ) {
                    verifyPinnedPeerChain(chain, expectedFp)
                }

                override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
            }
            storage != null -> SnowTrustManager(
                pinStorage = storage,
                targetDeviceIdProvider = { targetPeerId }
            )
            else -> object : javax.net.ssl.X509TrustManager {
                override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
            }
        }
        val sslContext = SSLContext.getInstance("TLS")
        val km = keyManagers
        sslContext.init(km, arrayOf(trustManager), java.security.SecureRandom())
        return sslContext
    }

    private fun cancelHeartbeat() {
        heartbeatJob?.cancel()
        heartbeatJob = null
    }

    private fun startHeartbeat(ws: WebSocket) {
        cancelHeartbeat()
        val interval = heartbeatIntervalMs.coerceAtLeast(500L)
        heartbeatJob = scope.launch {
            while (isActive && webSocket === ws) {
                delay(interval)
                if (!isActive || webSocket !== ws) break
                val sent = try {
                    ws.send(
                        JSONObject().apply {
                            put("type", "ping")
                            put("time", System.currentTimeMillis())
                        }.toString()
                    )
                } catch (_: Exception) {
                    false
                }
                if (!sent) break
            }
        }
    }

    private fun createStandbyTunnelSslContext(
        pinnedFp: String?,
        allowUnpinnedPairing: Boolean
    ): SSLContext {
        val trustManager: javax.net.ssl.X509TrustManager = when {
            pinnedFp != null -> object : javax.net.ssl.X509TrustManager {
                override fun checkClientTrusted(
                    chain: Array<out java.security.cert.X509Certificate>?,
                    authType: String?
                ) {
                    verifyPinnedPeerChain(chain, pinnedFp)
                }

                override fun checkServerTrusted(
                    chain: Array<out java.security.cert.X509Certificate>?,
                    authType: String?
                ) {
                    verifyPinnedPeerChain(chain, pinnedFp)
                }

                override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
            }
            allowUnpinnedPairing -> object : javax.net.ssl.X509TrustManager {
                override fun checkClientTrusted(
                    chain: Array<out java.security.cert.X509Certificate>?,
                    authType: String?
                ) {}

                override fun checkServerTrusted(
                    chain: Array<out java.security.cert.X509Certificate>?,
                    authType: String?
                ) {}

                override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
            }
            else -> throw SecurityException("Peer is not pinned and standby pairing is inactive.")
        }
        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(keyManagers, arrayOf(trustManager), java.security.SecureRandom())
        return sslContext
    }

    fun connect() {
        if (_reachabilityState.value == ReachabilityState.ONLINE_RELAYED &&
            (_tunnelEstablished.value || targetPeerId.isBlank())
        ) {
            return
        }

        shouldReconnect = true
        reconnectJob?.cancel()
        cancelHeartbeat()
        _tunnelEstablished.value = false
        lastErrorMessage = null

        try {
            webSocket?.close(1000, "Reconnecting")
        } catch (_: Exception) {}
        webSocket = null
        tunnel = null
        standbyTunnels.clear()

        _reachabilityState.value = ReachabilityState.CONNECTED_SESSION

        try {
            tunnel = if (targetPeerId.isNotBlank()) {
                val innerSslContext = createTunnelSslContext(isServer)
                val expectedFp = resolveExpectedPeerFingerprint()
                E2eRelayTunnel(
                    sslContext = innerSslContext,
                    isServer = isServer,
                    expectedPeerFingerprint = expectedFp
                )
            } else {
                null
            }

            val req = Request.Builder()
                .url(relayUrl)
                .build()

            val listener = RelayWebSocketListener()
            webSocket = webSocketFactory?.invoke(req, listener) ?: okHttpClient.newWebSocket(req, listener)
        } catch (e: Exception) {
            val msg = e.message?.takeIf { it.isNotBlank() } ?: "Failed to initiate relay connection"
            lastErrorMessage = msg
            SafeLog.e(TAG, "Failed to initiate relay connection: $msg", e)
            _tunnelEstablished.value = false
            _reachabilityState.value = ReachabilityState.UNREACHABLE_OFFLINE
            onTunnelFailed?.invoke(msg)
            scheduleReconnect()
        }
    }

    fun disconnect() {
        shouldReconnect = false
        reconnectJob?.cancel()
        cancelHeartbeat()
        _tunnelEstablished.value = false
        _reachabilityState.value = ReachabilityState.UNREACHABLE_OFFLINE
        try {
            webSocket?.close(1000, "Normal disconnect")
        } catch (_: Exception) {}
        webSocket = null
        tunnel = null
        standbyTunnels.clear()
    }

    @Synchronized
    private fun scheduleReconnect() {
        if (!shouldReconnect) return
        if (reconnectJob?.isActive == true) return
        val backoffSchedule = BackoffPolicy.STAGE6C_BATTERY_SCHEDULE_MS
        val backoffMs = backoffSchedule[minOf(reconnectAttempts, backoffSchedule.lastIndex)]
        reconnectAttempts++
        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            SafeLog.i(TAG, "Scheduling relay reconnect in ${backoffMs}ms (attempt $reconnectAttempts)...")
            delay(backoffMs)
            if (shouldReconnect) {
                connect()
            }
        }
    }

    fun sendRequest(
        action: String,
        data: Map<String, Any?>,
        onResponse: (SnowMessage) -> Unit
    ): Boolean {
        val req = SnowMessage.createRequest(action = action, data = data)
        pendingRequests[req.id] = onResponse
        val ok = sendRelayMessage(req)
        if (!ok) {
            pendingRequests.remove(req.id)
        }
        return ok
    }

    @JvmOverloads
    fun sendRelayMessage(
        message: SnowMessage,
        targetOverride: String = targetPeerId,
        tunnelOverride: E2eRelayTunnel? = null
    ): Boolean {
        val tun = tunnelOverride ?: tunnel ?: return false
        val ws = webSocket ?: return false
        val cleanTarget = targetOverride.trim()
        if (cleanTarget.isEmpty() || !tun.handshakeDone) return false

        return try {
            val plaintext = JsonSerialization.toJson(message).toByteArray(Charsets.UTF_8)
            val ciphertext = tun.encryptApplicationData(plaintext)
            val payloadB64 = Base64.getEncoder().encodeToString(ciphertext)

            val frame = JSONObject().apply {
                put("type", "relay_frame")
                put("target", cleanTarget)
                put("payload_b64", payloadB64)
            }
            ws.send(frame.toString())
        } catch (e: Exception) {
            SafeLog.e(TAG, "Error sending encrypted message via relay: ${e.message}", e)
            false
        }
    }

    fun sendScreenFrame(meta: Map<String, Any?>, jpegBytes: ByteArray): Boolean {
        if (jpegBytes.isEmpty() || jpegBytes.size > MAX_RELAY_MEDIA_FRAME_BYTES) return false
        val tun = tunnel ?: return false
        val ws = webSocket ?: return false
        if (!tun.handshakeDone) return false
        return try {
            val metaJson = JSONObject(meta).toString().toByteArray(Charsets.UTF_8)
            val plaintext = ByteArray(MEDIA_FRAME_MAGIC.size + metaJson.size + 1 + jpegBytes.size)
            System.arraycopy(MEDIA_FRAME_MAGIC, 0, plaintext, 0, MEDIA_FRAME_MAGIC.size)
            System.arraycopy(metaJson, 0, plaintext, MEDIA_FRAME_MAGIC.size, metaJson.size)
            plaintext[MEDIA_FRAME_MAGIC.size + metaJson.size] = 0
            System.arraycopy(jpegBytes, 0, plaintext, MEDIA_FRAME_MAGIC.size + metaJson.size + 1, jpegBytes.size)

            val ciphertext = tun.encryptApplicationData(plaintext)
            val payloadB64 = Base64.getEncoder().encodeToString(ciphertext)
            val frame = JSONObject().apply {
                put("type", "relay_frame")
                put("target", targetPeerId)
                put("payload_b64", payloadB64)
            }
            ws.send(frame.toString())
        } catch (e: Exception) {
            SafeLog.w(TAG, "Error sending E2E screen frame: ${e.message}")
            false
        }
    }

    private inner class RelayWebSocketListener : WebSocketListener() {
        override fun onOpen(webSocket: WebSocket, response: Response) {
            SafeLog.i(TAG, "Relay WebSocket open. Sending hello authentication...")
            val hello = buildHelloPayload(
                deviceId = deviceId,
                groupId = groupId,
                ticket = ticket,
                bootstrapToken = bootstrapToken,
                hubToken = hubToken,
                networkId = networkId,
                snowId = snowId
            )
            webSocket.send(hello.toString())
        }

        override fun onMessage(webSocket: WebSocket, text: String) {
            try {
                val data = JSONObject(text)
                when (data.optString("type")) {
                    "hello_ack" -> {
                        val success = data.optBoolean("success", false)
                        if (success) {
                            reconnectAttempts = 0
                            SafeLog.i(TAG, "Relay authenticated successfully as [$deviceId]")
                            _reachabilityState.value = ReachabilityState.ONLINE_RELAYED
                            startHeartbeat(webSocket)

                            val tun = tunnel
                            if (tun != null && targetPeerId.isNotBlank()) {
                                if (isClientMode) {
                                    val (_, outBytes) = tun.driveHandshake()
                                    if (outBytes.isNotEmpty()) {
                                        sendRelayFrame(webSocket, targetPeerId, outBytes)
                                    }
                                } else {
                                    // Server mode: proactively prompt client with init signal
                                    sendRelayFrame(webSocket, targetPeerId, TUNNEL_INIT_SIGNAL)
                                }
                            }
                        } else {
                            cancelHeartbeat()
                            val err = data.optString("error").ifBlank { "Relay hello authentication failed" }
                            lastErrorMessage = err
                            SafeLog.w(TAG, "Relay hello authentication failed: $err")
                            _tunnelEstablished.value = false
                            _reachabilityState.value = ReachabilityState.UNREACHABLE_OFFLINE
                            onTunnelFailed?.invoke(err)
                            disconnect()
                        }
                    }
                    "pong" -> Unit
                    "relay_frame" -> {
                        val source = data.optString("source")
                        val payloadB64 = data.optString("payload_b64")
                        if (payloadB64.isNotBlank()) {
                            val rawBytes = Base64.getMimeDecoder().decode(payloadB64)
                            handleIncomingRelayBytes(webSocket, source, rawBytes)
                        }
                    }
                    "relay_error" -> {
                        val errCode = data.optString("error_code")
                        val msg = data.optString("message").ifBlank { errCode.ifBlank { "Relay error" } }
                        lastErrorMessage = msg
                        SafeLog.w(TAG, "Relay reported error: $msg ($errCode)")
                        if (!_tunnelEstablished.value || errCode in setOf("AUTH_FAILED", "PEER_OFFLINE", "PEER_NOT_FOUND", "TARGET_OFFLINE", "FORBIDDEN", "UNAUTHORIZED")) {
                            _tunnelEstablished.value = false
                            onTunnelFailed?.invoke(msg)
                        }
                    }
                }
            } catch (e: Exception) {
                SafeLog.e(TAG, "Failed processing relay message: ${e.message}", e)
            }
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            val msg = t.message?.takeIf { it.isNotBlank() } ?: "Relay WebSocket failure"
            lastErrorMessage = msg
            SafeLog.w(TAG, "Relay WebSocket failure: $msg")
            cancelHeartbeat()
            standbyTunnels.clear()
            _tunnelEstablished.value = false
            _reachabilityState.value = ReachabilityState.UNREACHABLE_OFFLINE
            onTunnelFailed?.invoke(msg)
            scheduleReconnect()
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
            SafeLog.i(TAG, "Relay WebSocket closed: code=$code, reason=$reason")
            cancelHeartbeat()
            standbyTunnels.clear()
            _tunnelEstablished.value = false
            _reachabilityState.value = ReachabilityState.UNREACHABLE_OFFLINE
            if (code != 1000) {
                val msg = reason.ifBlank { "Relay WebSocket closed unexpectedly (code=$code)" }
                lastErrorMessage = msg
                onTunnelFailed?.invoke(msg)
                scheduleReconnect()
            }
        }
    }

    private fun handleDecryptedMediaBytes(source: String, decrypted: ByteArray) {
        var sepIdx = -1
        for (i in MEDIA_FRAME_MAGIC.size until decrypted.size) {
            if (decrypted[i] == 0.toByte()) {
                sepIdx = i
                break
            }
        }
        if (sepIdx > MEDIA_FRAME_MAGIC.size && sepIdx + 1 < decrypted.size) {
            val headerStr = String(decrypted, MEDIA_FRAME_MAGIC.size, sepIdx - MEDIA_FRAME_MAGIC.size, Charsets.UTF_8)
            val jpegBytes = decrypted.copyOfRange(sepIdx + 1, decrypted.size)
            if (jpegBytes.size <= MAX_RELAY_MEDIA_FRAME_BYTES) {
                val metaObj = JSONObject(headerStr)
                val metaMap = mutableMapOf<String, Any?>()
                val keys = metaObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    metaMap[k] = metaObj.opt(k)
                }
                mediaFrameHandler?.invoke(source, metaMap, jpegBytes)
            }
        }
    }

    private fun handleStandbyRelayBytes(ws: WebSocket, source: String, rawBytes: ByteArray) {
        val cleanSource = source.trim()
        if (cleanSource.isEmpty()) return

        val pinnedFp = certPinStorage?.getPinnedFingerprintForDevice(cleanSource)
            ?.replace(":", "")
            ?.replace(" ", "")
            ?.trim()
            ?.uppercase()
            ?.takeIf { it.length == 64 }
        val allowStandby = standbyPairingAllowedProvider?.invoke() == true
        if (pinnedFp == null && !allowStandby) {
            SafeLog.w(TAG, "Ignoring relay bytes from unpinned peer [$cleanSource] while standby pairing inactive.")
            return
        }

        if (rawBytes.contentEquals(TUNNEL_INIT_SIGNAL)) {
            val entry = try {
                StandbyPeerTunnel(
                    peerId = cleanSource,
                    tunnel = E2eRelayTunnel(
                        sslContext = createStandbyTunnelSslContext(pinnedFp, allowUnpinnedPairing = allowStandby),
                        isServer = false,
                        expectedPeerFingerprint = pinnedFp
                    ),
                    unpinnedPairingOnly = (pinnedFp == null),
                    isServerRole = false
                )
            } catch (e: Exception) {
                SafeLog.w(TAG, "Failed opening standby client tunnel to [$cleanSource]: ${e.message}")
                return
            }
            standbyTunnels[cleanSource] = entry
            val (_, outBytes) = entry.tunnel.driveHandshake()
            if (outBytes.isNotEmpty()) {
                sendRelayFrame(ws, cleanSource, outBytes)
            }
            return
        }

        val entry = standbyTunnels.getOrPut(cleanSource) {
            try {
                StandbyPeerTunnel(
                    peerId = cleanSource,
                    tunnel = E2eRelayTunnel(
                        sslContext = createStandbyTunnelSslContext(pinnedFp, allowUnpinnedPairing = allowStandby),
                        isServer = true,
                        expectedPeerFingerprint = pinnedFp
                    ),
                    unpinnedPairingOnly = (pinnedFp == null),
                    isServerRole = true
                )
            } catch (e: Exception) {
                SafeLog.w(TAG, "Failed opening standby server tunnel from [$cleanSource]: ${e.message}")
                return
            }
        }

        try {
            entry.tunnel.feedNetworkData(rawBytes)
            if (!entry.tunnel.handshakeDone) {
                val (_, outBytes) = entry.tunnel.driveHandshake()
                if (outBytes.isNotEmpty()) {
                    sendRelayFrame(ws, cleanSource, outBytes)
                }
            }
            if (entry.tunnel.handshakeDone) {
                val decrypted = entry.tunnel.decryptApplicationData()
                if (decrypted.isNotEmpty()) {
                    if (decrypted.size > MEDIA_FRAME_MAGIC.size &&
                        decrypted.copyOfRange(0, MEDIA_FRAME_MAGIC.size).contentEquals(MEDIA_FRAME_MAGIC)
                    ) {
                        if (entry.unpinnedPairingOnly) {
                            SafeLog.w(TAG, "Blocked media frame on unpinned pairing-only tunnel from [$cleanSource].")
                            return
                        }
                        handleDecryptedMediaBytes(cleanSource, decrypted)
                        return
                    }
                    val rawJson = String(decrypted, Charsets.UTF_8)
                    val message = JsonSerialization.fromJson(rawJson)
                    handleDecryptedMessage(
                        source = cleanSource,
                        message = message,
                        replyTunnel = entry.tunnel,
                        unpinnedPairingOnly = entry.unpinnedPairingOnly
                    )
                }
            }
        } catch (e: Exception) {
            SafeLog.w(TAG, "Standby E2E tunnel error for [$cleanSource]: ${e.message}")
            standbyTunnels.remove(cleanSource)
        }
    }

    private fun handleIncomingRelayBytes(ws: WebSocket, source: String, rawBytes: ByteArray) {
        val primaryTun = tunnel
        if (primaryTun == null || targetPeerId.isBlank() || !source.equals(targetPeerId, ignoreCase = true)) {
            handleStandbyRelayBytes(ws, source, rawBytes)
            return
        }

        // Check for out-of-band tunnel init signal
        if (rawBytes.contentEquals(TUNNEL_INIT_SIGNAL)) {
            if (isClientMode) {
                val tun = if (primaryTun.handshakeDone) {
                    primaryTun
                } else {
                    E2eRelayTunnel(
                        createTunnelSslContext(isServerRole = false),
                        isServer = false,
                        expectedPeerFingerprint = resolveExpectedPeerFingerprint()
                    ).also { tunnel = it }
                }
                if (!tun.handshakeDone) {
                    val (_, outBytes) = tun.driveHandshake()
                    if (outBytes.isNotEmpty()) {
                        sendRelayFrame(ws, source, outBytes)
                    }
                }
                if (tun.handshakeDone && !_tunnelEstablished.value) {
                    _tunnelEstablished.value = true
                    onTunnelEstablished?.invoke()
                }
            }
            return
        }

        val tun = primaryTun
        try {
            val wasDone = tun.handshakeDone
            tun.feedNetworkData(rawBytes)

            if (!tun.handshakeDone) {
                val (done, outBytes) = tun.driveHandshake()
                if (outBytes.isNotEmpty()) {
                    sendRelayFrame(ws, source, outBytes)
                }
                if (done) {
                    _tunnelEstablished.value = true
                    SafeLog.i(TAG, "E2E TLS 1.3 inner tunnel established with peer [$source]")
                    onTunnelEstablished?.invoke()
                }
            } else if (!wasDone) {
                _tunnelEstablished.value = true
                onTunnelEstablished?.invoke()
            }

            if (tun.handshakeDone) {
                val decrypted = tun.decryptApplicationData()
                if (decrypted.isNotEmpty()) {
                    if (decrypted.size > MEDIA_FRAME_MAGIC.size &&
                        decrypted.copyOfRange(0, MEDIA_FRAME_MAGIC.size).contentEquals(MEDIA_FRAME_MAGIC)
                    ) {
                        handleDecryptedMediaBytes(source, decrypted)
                        return
                    }
                    val rawJson = String(decrypted, Charsets.UTF_8)
                    val message = JsonSerialization.fromJson(rawJson)
                    handleDecryptedMessage(source, message)
                }
            }
        } catch (e: Exception) {
            SafeLog.e(TAG, "Failed handling incoming relay bytes: ${e.message}", e)
            onTunnelFailed?.invoke(e.message ?: "E2E relay tunnel error")
            if (e is SecurityException || e is javax.net.ssl.SSLException) {
                disconnect()
            }
        }
    }

    private fun handleDecryptedMessage(
        source: String,
        message: SnowMessage,
        replyTunnel: E2eRelayTunnel? = null,
        unpinnedPairingOnly: Boolean = false
    ) {
        val payloadMap = message.payload
        val action = payloadMap?.get("action") as? String
        if (unpinnedPairingOnly) {
            if (message.type != MessageType.REQUEST || action != "pair_request") {
                if (message.id.isNotBlank()) {
                    val errReply = SnowMessage.createError(
                        code = ErrorCode.UNAUTHORIZED,
                        message = "Authentication required: complete pairing first.",
                        correlationId = message.id
                    )
                    sendRelayMessage(errReply, targetOverride = source, tunnelOverride = replyTunnel)
                }
                return
            }
        }

        if (message.type == MessageType.RESPONSE || message.type == MessageType.ERROR) {
            val corrId = message.correlationId
            val cb = if (!corrId.isNullOrBlank()) pendingRequests.remove(corrId) else null
            if (cb != null) {
                cb.invoke(message)
                return
            }
        }

        @Suppress("UNCHECKED_CAST")
        val data = payloadMap?.get("data") as? Map<String, Any?>
        val pairingDisp = pairingRequestDispatcher
        if (action == "pair_request" && pairingDisp != null) {
            scope.launch {
                val (respPayload, error) = try {
                    pairingDisp.invoke(action, data, source)
                } catch (e: Exception) {
                    Pair(null, SnowError(ErrorCode.INTERNAL_ERROR, "Error handling pairing request: ${e.message}"))
                }
                val replyMessage = if (error != null) {
                    SnowMessage.createError(
                        code = error.code,
                        message = error.message,
                        correlationId = message.id
                    )
                } else {
                    val respData = mutableMapOf<String, Any?>("action" to action)
                    if (respPayload != null) {
                        respData["data"] = respPayload
                    }
                    SnowMessage.createResponse(
                        correlationId = message.id,
                        payload = respData
                    )
                }
                sendRelayMessage(replyMessage, targetOverride = source, tunnelOverride = replyTunnel)
            }
            return
        }

        val dispatcher = requestDispatcher
        if (action != null && dispatcher != null) {
            scope.launch {
                val (respPayload, error) = try {
                    dispatcher.invoke(action, data)
                } catch (e: Exception) {
                    Pair(null, SnowError(ErrorCode.INTERNAL_ERROR, "Error handling action '$action': ${e.message}"))
                }

                val replyMessage = if (error != null) {
                    SnowMessage.createError(
                        code = error.code,
                        message = error.message,
                        correlationId = message.id
                    )
                } else {
                    val respData = mutableMapOf<String, Any?>("action" to action)
                    if (respPayload != null) {
                        respData["data"] = respPayload
                    }
                    SnowMessage.createResponse(
                        correlationId = message.id,
                        payload = respData
                    )
                }
                sendRelayMessage(replyMessage, targetOverride = source, tunnelOverride = replyTunnel)
            }
        }
    }

    private fun sendRelayFrame(ws: WebSocket, target: String, rawBytes: ByteArray) {
        val payloadB64 = Base64.getEncoder().encodeToString(rawBytes)
        val frame = JSONObject().apply {
            put("type", "relay_frame")
            put("target", target)
            put("payload_b64", payloadB64)
        }
        ws.send(frame.toString())
    }
}
