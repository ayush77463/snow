package org.snow.network

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.java_websocket.WebSocket
import org.java_websocket.handshake.ClientHandshake
import org.java_websocket.server.DefaultSSLWebSocketServerFactory
import org.java_websocket.server.WebSocketServer
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.protocol.ErrorCode
import org.snow.protocol.JsonSerialization
import org.snow.protocol.MessageType
import org.snow.protocol.SnowError
import org.snow.protocol.SnowMessage
import org.snow.security.SafeLog
import org.snow.security.TokenStorage
import java.net.InetSocketAddress
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext

enum class PinVerificationStatus {
    SUCCESS,
    INVALID_PIN,
    EXPIRED,
    LOCKED
}

data class PinVerificationResult(
    val status: PinVerificationStatus,
    val remainingAttempts: Int = 0,
    val lockoutSeconds: Long = 0L,
    val message: String = ""
)

data class NetworkNegotiationOutcome(
    val peerDeviceId: String,
    val peerDeviceName: String,
    val relationship: String,
    val networkAction: String,
    val networkConflict: Boolean,
    val effectiveHostNetworkId: String?,
    val peerNetworkId: String?,
    val mergeTxId: String? = null,
    val survivingNetworkId: String? = null,
    val networkName: String? = null,
    val headDeviceId: String? = null,
    val headSnowId: String? = null,
    val headDeviceName: String? = null,
    val peerNetworkName: String? = null,
    val peerHeadDeviceId: String? = null,
    val peerHeadSnowId: String? = null,
    val peerHeadDeviceName: String? = null,
    val roster: List<Map<String, Any?>> = emptyList(),
    val linkedNetworks: List<Map<String, Any?>> = emptyList()
)

data class NetworkMergeCommandResult(
    val success: Boolean,
    val committed: Boolean = false,
    val networkAction: String? = null,
    val networkId: String? = null,
    val relationship: String? = null,
    val errorCode: String? = null,
    val errorMessage: String? = null
)

data class PeerAuthEvent(
    val peerDeviceId: String,
    val peerDeviceName: String = peerDeviceId,
    val peerDeviceType: String = "android",
    val peerSnowId: String? = null,
    val peerHost: String? = null,
    val transferPort: Int = AndroidPeerHostManager.DEFAULT_MEDIA_PORT,
    val peerPort: Int = AndroidPeerHostManager.DEFAULT_HOST_PORT,
    val networkId: String? = null,
    val authToken: String? = null,
    val isNewPairing: Boolean = false,
    val peerCertFingerprint: String? = null
)

/**
 * Lightweight RFC 6455 WebSocket peer host server for Android-to-Android and Python-to-Android peer mesh.
 *
 * Security & Lifecycle Invariants:
 * 1. Runs exclusively in the foreground under user control and active Foreground Service.
 * 2. Never acts as a permanent background listener.
 * 3. Requires valid token-based peer authentication before executing capability requests.
 * 4. Dispatches all operations through [AndroidCapabilityDispatcher], strictly enforcing
 *    Android 17 OS execution contracts (BACKGROUND_SAFE vs FOREGROUND_USER_INTERACTION_REQUIRED).
 * 5. Bounded memory and frame sizes (max 64KB per frame).
 * 6. Supports TLS 1.2+ via [DefaultSSLWebSocketServerFactory].
 */
class AndroidPeerHostServer @JvmOverloads constructor(
    val requestedPort: Int = 8767,
    private val tokenStorage: TokenStorage,
    private val dispatcher: AndroidCapabilityDispatcher,
    private val localDeviceId: String,
    private val manifestProvider: () -> Map<String, Any?> = { emptyMap() },
    private val peerTokenValidator: ((String) -> Boolean)? = null,
    private val pinVerifier: ((String) -> Boolean)? = null,
    private val parentScope: CoroutineScope? = null,
    private val sslContext: SSLContext? = null,
    private val handshakeTokenVerifier: ((String, String?) -> Boolean)? = null,
    private val hostSnowId: String? = null,
    private val hostNetworkId: String? = null,
    private val defaultMediaPort: Int = AndroidPeerHostManager.DEFAULT_MEDIA_PORT,
    private val hostNetworkIdProvider: (() -> String?)? = null,
    private val pinDetailedVerifier: ((String) -> PinVerificationResult)? = null,
    private val onNetworkNegotiated: ((NetworkNegotiationOutcome) -> Unit)? = null,
    private val mergeDecisionHandler: ((txId: String, decision: String, actingDeviceId: String) -> NetworkMergeCommandResult)? = null,
    private val perDeviceProfileProvider: ((String) -> String?)? = null,
    private val secondaryTokenStorage: TokenStorage? = null,
    private val hostNetworkMetaProvider: (() -> Map<String, Any?>)? = null,
    private val networkControlHandler: ((action: String, callerDeviceId: String, data: Map<String, Any?>) -> Pair<Map<String, Any?>?, SnowError?>)? = null
) {
    companion object {
        private const val TAG = "AndroidPeerHostServer"
        const val MAX_FRAME_SIZE = 65536
    }

    private data class PeerSession(
        var isAuthenticated: Boolean = false,
        var peerDeviceId: String? = null,
        var sessionId: String? = null,
        var peerDeviceName: String? = null,
        var peerDeviceType: String? = null,
        var peerSnowId: String? = null,
        var peerHost: String? = null,
        var transferPort: Int = AndroidPeerHostManager.DEFAULT_MEDIA_PORT,
        var peerPort: Int = AndroidPeerHostManager.DEFAULT_HOST_PORT,
        var networkId: String? = null
    )

    @Volatile
    var onPeerAuthenticated: ((PeerAuthEvent) -> Unit)? = null

    @Volatile
    var onPeerDisconnected: ((peerDeviceId: String) -> Unit)? = null

    @Volatile
    var peerDownloadStager: ((peerDeviceId: String, data: Map<String, Any?>) -> Pair<Map<String, Any?>?, SnowError?>)? = null

    @Volatile
    var clipboardStageHandler: ((peerDeviceId: String, data: Map<String, Any?>) -> Pair<Map<String, Any?>?, SnowError?>)? = null

    @Volatile
    var clipboardBufferListProvider: ((limit: Int) -> List<Map<String, Any?>>)? = null

    @Volatile
    var onInboundClipboardUpdate: ((callerDeviceId: String, action: String, data: Map<String, Any?>) -> Unit)? = null

    private val isRunning = AtomicBoolean(false)
    private var wsServer: WebSocketServer? = null
    private val serverScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val pendingOutgoingRequests = ConcurrentHashMap<String, (org.snow.protocol.SnowMessage) -> Unit>()
    @Volatile
    private var dynamicHostNetworkId: String? = hostNetworkId?.trim()?.uppercase()?.takeIf {
        AndroidPeerHostManager.isValidCanonicalNetworkId(it)
    }
    private data class InMemoryMergeProposal(
        val txId: String,
        val sourceNetworkId: String,
        val targetNetworkId: String,
        val survivingNetworkId: String,
        val sourceOwnerDeviceId: String,
        val targetOwnerDeviceId: String,
        var sourceApproved: Boolean = false,
        var targetApproved: Boolean = false,
        var status: String = "PENDING"
    )
    private val fallbackMergeProposals = ConcurrentHashMap<String, InMemoryMergeProposal>()
    private val mergeRandom = SecureRandom()

    private fun currentHostNetworkId(): String? {
        val provided = hostNetworkIdProvider?.invoke()?.trim()?.uppercase()
        if (AndroidPeerHostManager.isValidCanonicalNetworkId(provided)) return provided
        return dynamicHostNetworkId?.takeIf { AndroidPeerHostManager.isValidCanonicalNetworkId(it) }
    }

    private fun nextMergeTxId(): String {
        val bytes = ByteArray(6)
        mergeRandom.nextBytes(bytes)
        return "mrg-" + bytes.joinToString("") { "%02x".format(it) }
    }

    var boundPort: Int = requestedPort
        private set

    /**
     * Start listening for incoming peer connections on the requested port using RFC 6455 WebSocket protocol.
     */
    @Synchronized
    fun start(): Boolean {
        if (isRunning.get()) {
            SafeLog.i(TAG, "AndroidPeerHostServer is already running on port $boundPort")
            return true
        }

        if (sslContext == null) {
            SafeLog.e(TAG, "Cannot start AndroidPeerHostServer without SSLContext: mandatory TLS is enforced.")
            return false
        }

        return try {
            val startLatch = CountDownLatch(1)
            val address = InetSocketAddress(requestedPort)
            val server = object : WebSocketServer(address) {
                override fun onStart() {
                    startLatch.countDown()
                    SafeLog.i(TAG, "WebSocket peer host listening on port $boundPort")
                }

                override fun onOpen(conn: WebSocket, handshake: ClientHandshake) {
                    conn.setAttachment(PeerSession())
                    SafeLog.i(TAG, "Inbound peer WebSocket connection opened: ${conn.remoteSocketAddress}")
                }

                override fun onClose(conn: WebSocket, code: Int, reason: String, remote: Boolean) {
                    val sess = conn.getAttachment<PeerSession>()
                    val wasAuth = sess?.isAuthenticated == true
                    val closedPeerId = sess?.peerDeviceId?.trim()?.takeIf { it.isNotEmpty() }
                    sess?.isAuthenticated = false
                    SafeLog.i(TAG, "Peer WebSocket closed: code=$code reason=$reason remote=$remote peer=${closedPeerId ?: "--"}")
                    if (wasAuth && closedPeerId != null) {
                        val stillConnected = wsServer?.connections?.any { other ->
                            other !== conn &&
                                other.isOpen &&
                                (other.getAttachment<PeerSession>()?.let { o ->
                                    o.isAuthenticated && o.peerDeviceId.equals(closedPeerId, ignoreCase = true)
                                } == true)
                        } == true
                        if (!stillConnected) {
                            try {
                                onPeerDisconnected?.invoke(closedPeerId)
                            } catch (e: Exception) {
                                SafeLog.w(TAG, "onPeerDisconnected callback error: ${e.message}")
                            }
                        }
                    }
                }

                override fun onMessage(conn: WebSocket, message: String) {
                    handleIncomingMessage(conn, message)
                }

                override fun onError(conn: WebSocket?, ex: Exception?) {
                    SafeLog.w(TAG, "WebSocket peer host error: ${ex?.message}")
                }
            }

            server.isReuseAddr = true
            server.maxPendingConnections = 10
            if (sslContext != null) {
                server.setWebSocketFactory(DefaultSSLWebSocketServerFactory(sslContext))
            }

            server.start()

            // Wait until onStart() has fired and server socket is bound
            val started = startLatch.await(2000, TimeUnit.MILLISECONDS)
            if (!started) {
                SafeLog.w(TAG, "AndroidPeerHostServer startLatch timed out waiting for onStart on port $requestedPort")
            }

            boundPort = if (server.port > 0) server.port else requestedPort
            wsServer = server
            isRunning.set(true)
            SafeLog.i(TAG, "AndroidPeerHostServer started on port $boundPort")
            true
        } catch (e: Exception) {
            SafeLog.e(TAG, "Failed to start AndroidPeerHostServer on port $requestedPort: ${e.message}", e)
            stop()
            false
        }
    }

    /**
     * Stop the WebSocket server and disconnect all active peer sessions cleanly.
     */
    @Synchronized
    fun stop() {
        if (!isRunning.getAndSet(false)) {
            return
        }
        SafeLog.i(TAG, "Stopping AndroidPeerHostServer on port $boundPort...")
        try {
            wsServer?.stop()
        } catch (e: Exception) {
            SafeLog.w(TAG, "Error stopping WebSocketServer: ${e.message}")
        }
        wsServer = null
        SafeLog.i(TAG, "AndroidPeerHostServer stopped cleanly.")
    }

    fun isListening(): Boolean = isRunning.get() && wsServer != null

    fun getActiveConnectionCount(): Int = wsServer?.connections?.size ?: 0

    fun listAuthenticatedPeerDeviceIds(): List<String> {
        val conns = wsServer?.connections ?: return emptyList()
        return conns.mapNotNull { conn ->
            if (!conn.isOpen) return@mapNotNull null
            val sess = conn.getAttachment<PeerSession>() ?: return@mapNotNull null
            if (sess.isAuthenticated) sess.peerDeviceId?.takeIf { it.isNotBlank() } else null
        }.distinct()
    }

    fun listAuthenticatedPeerInfos(): List<PeerAuthEvent> {
        val conns = wsServer?.connections ?: return emptyList()
        val seen = linkedSetOf<String>()
        return conns.mapNotNull { conn ->
            if (!conn.isOpen) return@mapNotNull null
            val sess = conn.getAttachment<PeerSession>() ?: return@mapNotNull null
            val id = sess.peerDeviceId?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            if (!sess.isAuthenticated || !seen.add(id.lowercase())) return@mapNotNull null
            PeerAuthEvent(
                peerDeviceId = id,
                peerDeviceName = sess.peerDeviceName ?: id,
                peerDeviceType = sess.peerDeviceType ?: "android",
                peerSnowId = sess.peerSnowId,
                peerHost = sess.peerHost,
                transferPort = sess.transferPort,
                peerPort = sess.peerPort,
                networkId = sess.networkId,
                authToken = null,
                isNewPairing = false
            )
        }
    }

    suspend fun sendRequestToPeer(
        targetDeviceId: String,
        action: String,
        data: Map<String, Any?> = emptyMap(),
        timeoutMs: Long = 20_000L
    ): Pair<Map<String, Any?>?, String?> {
        val cleanTarget = targetDeviceId.trim()
        val conn = wsServer?.connections?.firstOrNull { ws ->
            if (!ws.isOpen) return@firstOrNull false
            val sess = ws.getAttachment<PeerSession>() ?: return@firstOrNull false
            sess.isAuthenticated && sess.peerDeviceId.equals(cleanTarget, ignoreCase = true)
        } ?: return null to "DEVICE_OFFLINE: Peer '$cleanTarget' is not connected to Android Peer Host."

        val msg = SnowMessage.createRequest(action = action, data = data)
        val deferred = kotlinx.coroutines.CompletableDeferred<SnowMessage>()
        pendingOutgoingRequests[msg.id] = { reply ->
            deferred.complete(reply)
        }
        try {
            conn.send(JsonSerialization.toJson(msg))
        } catch (e: Exception) {
            pendingOutgoingRequests.remove(msg.id)
            return null to "PEER_SEND_FAILED: ${e.message ?: "Socket send failed"}"
        }
        val reply = kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { deferred.await() }
        if (reply == null) {
            pendingOutgoingRequests.remove(msg.id)
            return null to "TIMEOUT: Peer '$cleanTarget' timed out handling '$action'."
        }
        return if (reply.isSuccess) {
            (reply.payload ?: emptyMap()) to null
        } else {
            val errTxt = reply.error?.let { "${it.code}: ${it.message}" }
                ?: (reply.payload?.get("error")?.toString() ?: "Peer rejected '$action'")
            null to errTxt
        }
    }

    private data class PairExecutionResult(
        val responsePayload: Map<String, Any?>? = null,
        val error: SnowError? = null,
        val peerId: String? = null,
        val peerName: String? = null,
        val peerType: String = "android",
        val peerSnowId: String? = null,
        val peerCertFingerprint: String? = null,
        val sessionId: String? = null,
        val transferPort: Int = AndroidPeerHostManager.DEFAULT_MEDIA_PORT,
        val peerPort: Int = AndroidPeerHostManager.DEFAULT_HOST_PORT,
        val resolvedNetworkId: String? = null
    )

    private fun normalizePeerFingerprint(raw: Any?): String? {
        val clean = (raw as? String)?.replace(":", "")?.replace(" ", "")?.trim()?.uppercase() ?: return null
        return if (clean.length == 64 && clean.all { it in '0'..'9' || it in 'A'..'F' }) clean else null
    }

    private fun sanitizeNonCredentialRoster(raw: Any?): List<Map<String, Any?>> {
        val list = raw as? List<*> ?: return emptyList()
        val allowedKeys = setOf("device_id", "snow_id", "device_name", "device_type", "platform", "is_online", "is_head", "network_id")
        return list.mapNotNull { entry ->
            val m = entry as? Map<*, *> ?: return@mapNotNull null
            val devId = (m["device_id"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            linkedMapOf<String, Any?>("device_id" to devId).apply {
                for ((kRaw, v) in m) {
                    val k = kRaw?.toString() ?: continue
                    if (k in allowedKeys && k != "device_id" && v != null) {
                        put(k, v)
                    }
                }
            }
        }
    }

    private fun buildSelfRosterMember(netId: String, headDevId: String): Map<String, Any?> {
        val modelName = (android.os.Build.MODEL ?: "Android Peer").takeIf { it.isNotBlank() } ?: localDeviceId
        return linkedMapOf<String, Any?>(
            "device_id" to localDeviceId,
            "snow_id" to (hostSnowId ?: ""),
            "device_name" to modelName,
            "device_type" to "android",
            "is_online" to true,
            "is_head" to headDevId.equals(localDeviceId, ignoreCase = true),
            "network_id" to netId
        )
    }

    /**
     * Execute a `pair_request` map directly (used for both WebSocket peers and standby Render Hub relay).
     * Never honors client-supplied `host_owner_approved` or `trust_tier`.
     */
    fun handlePairRequestMap(
        data: Map<String, Any?>,
        remoteHost: String? = null
    ): Pair<Map<String, Any?>?, SnowError?> {
        val outcome = executePairRequest(data, remoteHost)
        return outcome.responsePayload to outcome.error
    }

    private fun executePairRequest(
        data: Map<String, Any?>,
        remoteHost: String?,
        onBeforeNotifyPeerAuthenticated: ((PairExecutionResult) -> Unit)? = null
    ): PairExecutionResult {
        val rawHandshakeToken = data["handshake_token"] as? String
        val presentedNetworkId = (data["network_id"] as? String)?.trim()?.uppercase()
        val pin = (data["pin"] as? String) ?: (data["pairing_pin"] as? String)
        val peerId = (data["device_id"] as? String)?.trim()
        val peerName = (data["device_name"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: peerId ?: "Android Peer"
        val earlyPairingMode = (data["pairing_mode"] as? String)?.trim()?.lowercase().orEmpty()
        val earlyTargetNet = (data["target_network_id"] as? String)?.trim()?.uppercase().orEmpty()

        if ((earlyPairingMode == "pair_device" || earlyPairingMode == "pair_only") &&
            earlyTargetNet.startsWith("SNW-NET-")
        ) {
            return PairExecutionResult(
                error = SnowError(
                    code = ErrorCode.INVALID_PAYLOAD,
                    message = "INVALID_PAIRING_MODE: Network IDs (SNW-NET-*) require Join Network mode."
                )
            )
        }

        if (peerId.isNullOrBlank()) {
            return PairExecutionResult(
                error = SnowError(
                    code = ErrorCode.INVALID_PAYLOAD,
                    message = "Missing valid device_id in pairing request."
                )
            )
        }

        var detailedPinResult: PinVerificationResult? = null
        // Mutual exclusion matching Desktop Core: when handshake_token is supplied, verify ONLY it.
        val isAuthorized = if (rawHandshakeToken != null) {
            handshakeTokenVerifier?.invoke(rawHandshakeToken, presentedNetworkId) == true
        } else if (pinDetailedVerifier != null) {
            if (pin != null) {
                detailedPinResult = pinDetailedVerifier.invoke(pin)
                detailedPinResult.status == PinVerificationStatus.SUCCESS
            } else {
                false
            }
        } else {
            pin != null && pinVerifier != null && pinVerifier.invoke(pin)
        }

        if (!isAuthorized) {
            val (errCode, errMsg) = when {
                rawHandshakeToken != null -> ErrorCode.UNAUTHORIZED to "Invalid, expired, or already used QR handshake token."
                detailedPinResult != null -> when (detailedPinResult.status) {
                    PinVerificationStatus.EXPIRED -> ErrorCode.PIN_EXPIRED to detailedPinResult.message.ifBlank {
                        "Pairing PIN expired. Generate a fresh QR code or PIN on host."
                    }
                    PinVerificationStatus.LOCKED -> ErrorCode.PAIRING_LOCKED to detailedPinResult.message.ifBlank {
                        "Pairing temporarily locked due to repeated invalid PIN attempts."
                    }
                    PinVerificationStatus.INVALID_PIN -> ErrorCode.INVALID_PIN to detailedPinResult.message.ifBlank {
                        "Invalid pairing PIN (${detailedPinResult.remainingAttempts} attempts remaining)."
                    }
                    PinVerificationStatus.SUCCESS -> ErrorCode.UNAUTHORIZED to "Pairing rejected."
                }
                else -> ErrorCode.UNAUTHORIZED to "Invalid or expired pairing PIN."
            }
            SafeLog.w(TAG, "Peer pairing rejected for device_id=$peerId code=$errCode")
            return PairExecutionResult(error = SnowError(errCode, errMsg), peerId = peerId)
        }

        val newToken = UUID.randomUUID().toString().replace("-", "") + UUID.randomUUID().toString().replace("-", "")
        tokenStorage.saveTokenForDevice(peerId, newToken)
        secondaryTokenStorage?.saveTokenForDevice(peerId, newToken)
        val newSessionId = UUID.randomUUID().toString()
        val peerType = (data["device_type"] as? String)?.trim()?.lowercase()?.takeIf { it.isNotBlank() } ?: "android"
        val peerSnowId = (data["snow_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        val peerCertFp = normalizePeerFingerprint(data["cert_fingerprint"])
        val cleanRemoteHost = remoteHost?.trim()?.takeIf { it.isNotBlank() }
        val reqTransferPort = (data["transfer_port"] as? Number)?.toInt()
            ?: (data["media_port"] as? Number)?.toInt()
            ?: if (peerType == "windows" || peerType == "pc" || peerType == "desktop") 8766 else AndroidPeerHostManager.DEFAULT_MEDIA_PORT
        val reqPeerPort = (data["host_port"] as? Number)?.toInt()
            ?: (data["peer_port"] as? Number)?.toInt()
            ?: if (peerType == "windows" || peerType == "pc" || peerType == "desktop") 8765 else AndroidPeerHostManager.DEFAULT_HOST_PORT

        val hostNetId = currentHostNetworkId()
        val rawClientNet = (data["client_network_id"] as? String)?.trim()?.uppercase()
        val clientNetId = rawClientNet?.takeIf { AndroidPeerHostManager.isValidCanonicalNetworkId(it) }
        val decision = (data["network_decision"] as? String)?.trim()?.lowercase()
        val pairingMode = (data["pairing_mode"] as? String)?.trim()?.lowercase().orEmpty()
        val reqTxId = (data["merge_tx_id"] as? String)?.trim()?.takeIf { it.isNotBlank() }
        // Never honor client-supplied host_owner_approved or trust_tier in incoming pair_request.
        val assignedTier = "peer"

        val localHostName = (android.os.Build.MODEL ?: "Android Peer").takeIf { it.isNotBlank() } ?: localDeviceId
        val hostMeta = hostNetworkMetaProvider?.invoke().orEmpty()
        val hostApprovalPolicy = (hostMeta["approval_policy"] as? String)?.trim()?.lowercase() ?: "all_members"
        val hostNetName = (hostMeta["network_name"] as? String)?.trim()?.takeIf { it.isNotBlank() }
        val existingHeadDev = (hostMeta["head_device_id"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: localDeviceId
        val existingHeadSnow = (hostMeta["head_snow_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() } ?: hostSnowId
        val existingHeadName = (hostMeta["head_device_name"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: localHostName

        if (pairingMode == "join_network" && hostNetId != null &&
            (hostApprovalPolicy == "head_only" || hostApprovalPolicy == "owner_only") &&
            !existingHeadDev.equals(localDeviceId, ignoreCase = true)
        ) {
            return PairExecutionResult(
                error = SnowError(
                    code = ErrorCode.UNAUTHORIZED,
                    message = "HEAD_APPROVAL_REQUIRED: Ask Network Head ($existingHeadName) to approve or share a Join PIN/QR."
                ),
                peerId = peerId
            )
        }

        val clientNetName = (data["client_network_name"] as? String)?.trim()?.takeIf { it.isNotBlank() }
        val clientHeadDev = (data["client_head_device_id"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: peerId
        val clientHeadSnow = (data["client_head_snow_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() } ?: peerSnowId
        val clientHeadName = (data["client_head_device_name"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: peerName
        val sanitizedClientRoster = sanitizeNonCredentialRoster(data["client_roster"])
        val existingHostRoster = sanitizeNonCredentialRoster(hostMeta["members"])
        @Suppress("UNCHECKED_CAST")
        val existingLinkedNets = (hostMeta["linked_networks"] as? List<Map<String, Any?>>)?.toMutableList() ?: mutableListOf()

        var relationship = "member"
        var netAction = "FORMED"
        var networkConflict = false
        var outMergeTxId: String? = null
        var respNetworkId: String?
        var effectiveHostNetworkId = hostNetId
        var pairedNetId: String?
        var respNetName: String? = hostNetName
        var respHeadDev: String? = existingHeadDev
        var respHeadSnow: String? = existingHeadSnow
        var respHeadName: String? = existingHeadName
        var outRoster: MutableList<Map<String, Any?>> = existingHostRoster.toMutableList()
        var outLinkedNets: MutableList<Map<String, Any?>> = existingLinkedNets
        var outPeerNetName: String? = null
        var outPeerHeadDev: String? = null
        var outPeerHeadSnow: String? = null
        var outPeerHeadName: String? = null

        if (pairingMode == "pair_only") {
            relationship = "direct_peer"
            netAction = "PAIR_ONLY"
            networkConflict = false
            respNetworkId = null
            pairedNetId = null
            respNetName = null
            respHeadDev = null
            respHeadSnow = null
            respHeadName = null
        } else if (pairingMode == "pair_device") {
            if (hostNetId == null && clientNetId == null) {
                val formedId = AndroidPeerHostManager.generateCanonicalNetworkId()
                effectiveHostNetworkId = formedId
                dynamicHostNetworkId = formedId
                respNetworkId = formedId
                pairedNetId = formedId
                netAction = "FORMED"
                respNetName = "SNOW Network ($localHostName)"
                respHeadDev = localDeviceId
                respHeadSnow = hostSnowId
                respHeadName = localHostName
            } else {
                // Case A: either device already belongs to an active network -> direct P2P pair, zero modal/overwrite
                relationship = "direct_peer"
                netAction = "PAIR_DIRECT"
                networkConflict = false
                respNetworkId = hostNetId
                pairedNetId = null
            }
        } else if (hostNetId == null && clientNetId == null) {
            val formedId = AndroidPeerHostManager.generateCanonicalNetworkId()
            effectiveHostNetworkId = formedId
            dynamicHostNetworkId = formedId
            respNetworkId = formedId
            pairedNetId = formedId
            netAction = "FORMED"
            respNetName = "SNOW Network ($localHostName)"
            respHeadDev = localDeviceId
            respHeadSnow = hostSnowId
            respHeadName = localHostName
        } else if (hostNetId != null && clientNetId == null) {
            respNetworkId = hostNetId
            pairedNetId = hostNetId
            netAction = "JOINED"
            respNetName = hostNetName ?: "SNOW Network ($existingHeadName)"
        } else if (hostNetId == null && clientNetId != null) {
            effectiveHostNetworkId = clientNetId
            dynamicHostNetworkId = clientNetId
            respNetworkId = clientNetId
            pairedNetId = clientNetId
            netAction = "ADOPTED"
            respNetName = clientNetName ?: "SNOW Network ($clientHeadName)"
            respHeadDev = clientHeadDev
            respHeadSnow = clientHeadSnow
            respHeadName = clientHeadName
            if (sanitizedClientRoster.isNotEmpty()) {
                outRoster = sanitizedClientRoster.toMutableList()
            }
        } else if (hostNetId == clientNetId) {
            respNetworkId = hostNetId
            pairedNetId = hostNetId
            netAction = "SAME_NETWORK"
            respNetName = hostNetName ?: "SNOW Network ($existingHeadName)"
        } else {
            val safeHostNet = hostNetId!!
            val safeClientNet = clientNetId!!
            val survivingCandidate = (data["surviving_network_id"] as? String)?.trim()?.uppercase()
            val surviving = if (survivingCandidate == safeHostNet || survivingCandidate == safeClientNet) {
                survivingCandidate!!
            } else {
                safeHostNet
            }
            if (pairingMode == "join_network" && decision == null) {
                // Case D: two distinct existing networks under Join Network -> preserve BOTH IDs and link cleanly
                relationship = "external_network"
                netAction = "LINKED"
                networkConflict = false
                respNetworkId = safeHostNet
                pairedNetId = safeClientNet
                outPeerNetName = clientNetName ?: "SNOW Network ($clientHeadName)"
                outPeerHeadDev = clientHeadDev
                outPeerHeadSnow = clientHeadSnow
                outPeerHeadName = clientHeadName
                val linkEntry = linkedMapOf<String, Any?>(
                    "peer_network_id" to safeClientNet,
                    "peer_network_name" to outPeerNetName,
                    "peer_head_device_id" to clientHeadDev,
                    "peer_head_snow_id" to (clientHeadSnow ?: ""),
                    "status" to "ACTIVE"
                )
                outLinkedNets.removeAll {
                    (it["peer_network_id"] as? String)?.equals(safeClientNet, ignoreCase = true) == true
                }
                outLinkedNets.add(linkEntry)
            } else if (decision == "keep_separate") {
                relationship = "external_network"
                netAction = "KEEP_SEPARATE"
                networkConflict = false
                respNetworkId = safeHostNet
                pairedNetId = safeClientNet
            } else {
                val txId = reqTxId ?: nextMergeTxId()
                outMergeTxId = txId
                relationship = "external_network"
                networkConflict = true
                netAction = "DECISION_REQUIRED"
                respNetworkId = safeHostNet
                pairedNetId = safeClientNet

                fallbackMergeProposals[txId] ?: InMemoryMergeProposal(
                    txId = txId,
                    sourceNetworkId = safeHostNet,
                    targetNetworkId = safeClientNet,
                    survivingNetworkId = surviving,
                    sourceOwnerDeviceId = localDeviceId,
                    targetOwnerDeviceId = peerId
                ).also { fallbackMergeProposals[txId] = it }
            }
        }

        if (relationship == "member" && !respNetworkId.isNullOrBlank()) {
            val netForRoster = respNetworkId!!
            val effHead = respHeadDev ?: localDeviceId
            if (outRoster.none { (it["device_id"] as? String)?.equals(localDeviceId, ignoreCase = true) == true }) {
                outRoster.add(0, buildSelfRosterMember(netForRoster, effHead))
            }
            if (outRoster.none { (it["device_id"] as? String)?.equals(peerId, ignoreCase = true) == true }) {
                outRoster.add(
                    linkedMapOf<String, Any?>(
                        "device_id" to peerId,
                        "snow_id" to (peerSnowId ?: ""),
                        "device_name" to peerName,
                        "device_type" to peerType,
                        "is_online" to true,
                        "is_head" to effHead.equals(peerId, ignoreCase = true),
                        "network_id" to netForRoster
                    )
                )
            }
        }

        onNetworkNegotiated?.invoke(
            NetworkNegotiationOutcome(
                peerDeviceId = peerId,
                peerDeviceName = peerName,
                relationship = relationship,
                networkAction = netAction,
                networkConflict = networkConflict,
                effectiveHostNetworkId = effectiveHostNetworkId,
                peerNetworkId = pairedNetId,
                mergeTxId = outMergeTxId,
                survivingNetworkId = respNetworkId,
                networkName = respNetName,
                headDeviceId = respHeadDev,
                headSnowId = respHeadSnow,
                headDeviceName = respHeadName,
                peerNetworkName = outPeerNetName,
                peerHeadDeviceId = outPeerHeadDev,
                peerHeadSnowId = outPeerHeadSnow,
                peerHeadDeviceName = outPeerHeadName,
                roster = outRoster,
                linkedNetworks = outLinkedNets
            )
        )

        val respPayload = mutableMapOf<String, Any?>(
            "status" to "success",
            "action" to "pair_response",
            "session_id" to newSessionId,
            "device_id" to localDeviceId,
            "server_device_id" to localDeviceId,
            "device_type" to "android",
            "device_name" to localHostName,
            "auth_token" to newToken,
            "trust_tier" to assignedTier,
            "permission_profile" to dispatcher.activePermissionProfile,
            "relationship" to relationship,
            "network_action" to netAction,
            "network_conflict" to networkConflict,
            "manifest" to manifestProvider()
        )
        if (!hostSnowId.isNullOrBlank()) respPayload["snow_id"] = hostSnowId
        if (!respNetworkId.isNullOrBlank()) respPayload["network_id"] = respNetworkId
        if (!hostNetId.isNullOrBlank()) respPayload["host_network_id"] = hostNetId
        if (!clientNetId.isNullOrBlank()) respPayload["client_network_id"] = clientNetId
        if (!outMergeTxId.isNullOrBlank()) respPayload["merge_tx_id"] = outMergeTxId
        if (!respNetName.isNullOrBlank()) respPayload["network_name"] = respNetName
        if (!respHeadDev.isNullOrBlank()) respPayload["head_device_id"] = respHeadDev
        if (!respHeadSnow.isNullOrBlank()) respPayload["head_snow_id"] = respHeadSnow
        if (!respHeadName.isNullOrBlank()) respPayload["head_device_name"] = respHeadName
        if (outRoster.isNotEmpty()) respPayload["roster"] = outRoster
        if (outLinkedNets.isNotEmpty()) respPayload["linked_networks"] = outLinkedNets

        val resolvedNetId = respNetworkId ?: pairedNetId ?: effectiveHostNetworkId ?: hostNetId
        val result = PairExecutionResult(
            responsePayload = respPayload,
            peerId = peerId,
            peerName = peerName,
            peerType = peerType,
            peerSnowId = peerSnowId,
            peerCertFingerprint = peerCertFp,
            sessionId = newSessionId,
            transferPort = reqTransferPort,
            peerPort = reqPeerPort,
            resolvedNetworkId = resolvedNetId
        )
        onBeforeNotifyPeerAuthenticated?.invoke(result)
        try {
            onPeerAuthenticated?.invoke(
                PeerAuthEvent(
                    peerDeviceId = peerId,
                    peerDeviceName = peerName,
                    peerDeviceType = peerType,
                    peerSnowId = peerSnowId,
                    peerHost = cleanRemoteHost,
                    transferPort = reqTransferPort,
                    peerPort = reqPeerPort,
                    networkId = resolvedNetId,
                    authToken = newToken,
                    isNewPairing = true,
                    peerCertFingerprint = peerCertFp
                )
            )
        } catch (e: Exception) {
            SafeLog.w(TAG, "onPeerAuthenticated callback error (pair): ${e.message}")
        }
        SafeLog.i(TAG, "Peer paired (${if (rawHandshakeToken != null) "QR handshake" else "PIN"}): device_id=$peerId session=$newSessionId netAction=$netAction")
        return result
    }

    private fun handleIncomingMessage(conn: WebSocket, rawMessage: String) {
        if (rawMessage.length > MAX_FRAME_SIZE) {
            val err = SnowMessage.createError(
                code = ErrorCode.OVERSIZED_MESSAGE,
                message = "Message exceeds maximum size of $MAX_FRAME_SIZE bytes."
            )
            conn.send(JsonSerialization.toJson(err))
            conn.close(1009, "Message too big")
            return
        }

        val message = try {
            JsonSerialization.fromJson(rawMessage)
        } catch (pe: Exception) {
            val err = SnowMessage.createError(
                code = ErrorCode.INVALID_JSON,
                message = "Malformed JSON message: ${pe.message}"
            )
            conn.send(JsonSerialization.toJson(err))
            return
        }

        val session = conn.getAttachment<PeerSession>() ?: PeerSession().also { conn.setAttachment(it) }

        if (message.type == MessageType.HEARTBEAT) {
            val ack = SnowMessage.createHeartbeatAck(correlationId = message.id)
            conn.send(JsonSerialization.toJson(ack))
            return
        }

        if (message.type == MessageType.RESPONSE || message.type == MessageType.ERROR) {
            val corrId = message.correlationId
            if (!corrId.isNullOrBlank()) {
                pendingOutgoingRequests.remove(corrId)?.invoke(message)
            }
            return
        }

        if (message.type != MessageType.REQUEST) {
            return
        }

        val action = message.payload?.get("action") as? String
        @Suppress("UNCHECKED_CAST")
        val data = message.payload?.get("data") as? Map<String, Any?> ?: emptyMap()

        if (action == "pair_request") {
            val remoteHost = runCatching { conn.remoteSocketAddress?.address?.hostAddress }.getOrNull()?.takeIf { it.isNotBlank() }
            val outcome = executePairRequest(data, remoteHost) { res ->
                session.isAuthenticated = true
                session.peerDeviceId = res.peerId
                session.sessionId = res.sessionId
                session.peerDeviceName = res.peerName
                session.peerDeviceType = res.peerType
                session.peerSnowId = res.peerSnowId
                session.peerHost = remoteHost
                session.transferPort = res.transferPort
                session.peerPort = res.peerPort
                session.networkId = res.resolvedNetworkId

                val resp = SnowMessage.createResponse(
                    correlationId = message.id,
                    payload = res.responsePayload ?: emptyMap()
                )
                conn.send(JsonSerialization.toJson(resp))
            }
            if (outcome.error != null) {
                val err = SnowMessage.createError(
                    code = outcome.error.code,
                    message = outcome.error.message,
                    correlationId = message.id
                )
                conn.send(JsonSerialization.toJson(err))
                val closeReason = if (outcome.error.code == ErrorCode.INVALID_PAYLOAD) {
                    "Invalid pairing request"
                } else {
                    "Pairing unauthorized"
                }
                conn.close(1008, closeReason)
            }
        } else if (action == "auth_request") {
            val presentedToken = data["auth_token"] as? String
            val rawPeerId = (data["device_id"] as? String)?.trim()
            val storedDeviceIds = tokenStorage.listStoredDeviceIds()
            val secStoredDeviceIds = secondaryTokenStorage?.listStoredDeviceIds().orEmpty()
            val peerId = if (!rawPeerId.isNullOrBlank()) {
                rawPeerId
            } else if (storedDeviceIds.isEmpty() && secStoredDeviceIds.isEmpty()) {
                // Legacy single-device/validator callers that omit device_id before per-device pairing
                "legacy-peer"
            } else {
                null
            }

            val storedToken = if (!peerId.isNullOrBlank()) {
                tokenStorage.getTokenForDevice(peerId)
                    ?: secondaryTokenStorage?.getTokenForDevice(peerId)
                    ?: if (storedDeviceIds.isEmpty() && secStoredDeviceIds.isEmpty()) tokenStorage.getToken() else null
            } else {
                null
            }
            val isValid = when {
                storedToken != null && presentedToken != null -> {
                    MessageDigest.isEqual(
                        presentedToken.toByteArray(Charsets.UTF_8),
                        storedToken.toByteArray(Charsets.UTF_8)
                    )
                }
                peerTokenValidator != null && presentedToken != null -> {
                    peerTokenValidator.invoke(presentedToken)
                }
                else -> false
            }

            if (isValid && !peerId.isNullOrBlank()) {
                val newSessionId = UUID.randomUUID().toString()
                val peerName = (data["device_name"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: peerId
                val peerType = (data["device_type"] as? String)?.trim()?.lowercase()?.takeIf { it.isNotBlank() } ?: "android"
                val peerSnowId = (data["snow_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
                val peerCertFp = normalizePeerFingerprint(data["cert_fingerprint"])
                val presentedNetId = (data["network_id"] as? String)?.trim()?.uppercase()?.takeIf {
                    AndroidPeerHostManager.isValidCanonicalNetworkId(it)
                }
                val remoteHost = runCatching { conn.remoteSocketAddress?.address?.hostAddress }.getOrNull()?.takeIf { it.isNotBlank() }
                val reqTransferPort = (data["transfer_port"] as? Number)?.toInt()
                    ?: (data["media_port"] as? Number)?.toInt()
                    ?: if (peerType == "windows" || peerType == "pc" || peerType == "desktop") 8766 else AndroidPeerHostManager.DEFAULT_MEDIA_PORT
                val reqPeerPort = (data["host_port"] as? Number)?.toInt()
                    ?: (data["peer_port"] as? Number)?.toInt()
                    ?: if (peerType == "windows" || peerType == "pc" || peerType == "desktop") 8765 else AndroidPeerHostManager.DEFAULT_HOST_PORT
                val liveNetId = currentHostNetworkId() ?: presentedNetId

                session.isAuthenticated = true
                session.peerDeviceId = peerId
                session.sessionId = newSessionId
                session.peerDeviceName = peerName
                session.peerDeviceType = peerType
                session.peerSnowId = peerSnowId
                session.peerHost = remoteHost
                session.transferPort = reqTransferPort
                session.peerPort = reqPeerPort
                session.networkId = liveNetId

                val respPayload = mutableMapOf<String, Any?>(
                    "status" to "success",
                    "session_id" to newSessionId,
                    "device_id" to localDeviceId,
                    "server_device_id" to localDeviceId,
                    "device_type" to "android",
                    "device_name" to (android.os.Build.MODEL ?: "Android Peer"),
                    "permission_profile" to dispatcher.activePermissionProfile,
                    "manifest" to manifestProvider()
                )
                if (!hostSnowId.isNullOrBlank()) respPayload["snow_id"] = hostSnowId
                if (!liveNetId.isNullOrBlank()) respPayload["network_id"] = liveNetId
                val liveMeta = hostNetworkMetaProvider?.invoke()
                if (liveMeta != null && liveMeta.isNotEmpty() && !liveNetId.isNullOrBlank()) {
                    val netRosterMap = LinkedHashMap<String, Any?>()
                    netRosterMap["network_id"] = liveNetId
                    (liveMeta["network_name"] as? String)?.takeIf { it.isNotBlank() }?.let {
                        netRosterMap["network_name"] = it
                        respPayload["network_name"] = it
                    }
                    (liveMeta["head_device_id"] as? String)?.takeIf { it.isNotBlank() }?.let {
                        netRosterMap["head_device_id"] = it
                        respPayload["head_device_id"] = it
                    }
                    (liveMeta["head_snow_id"] as? String)?.takeIf { it.isNotBlank() }?.let {
                        netRosterMap["head_snow_id"] = it
                        respPayload["head_snow_id"] = it
                    }
                    (liveMeta["head_device_name"] as? String)?.takeIf { it.isNotBlank() }?.let {
                        netRosterMap["head_device_name"] = it
                        respPayload["head_device_name"] = it
                    }
                    (liveMeta["approval_policy"] as? String)?.takeIf { it.isNotBlank() }?.let {
                        netRosterMap["approval_policy"] = it
                    }
                    netRosterMap["members"] = sanitizeNonCredentialRoster(liveMeta["members"])
                    (liveMeta["linked_networks"] as? List<*>)?.let { netRosterMap["linked_networks"] = it }
                    respPayload["network_roster"] = netRosterMap
                }

                val resp = SnowMessage.createResponse(
                    correlationId = message.id,
                    payload = respPayload
                )
                conn.send(JsonSerialization.toJson(resp))
                try {
                    onPeerAuthenticated?.invoke(
                        PeerAuthEvent(
                            peerDeviceId = peerId,
                            peerDeviceName = peerName,
                            peerDeviceType = peerType,
                            peerSnowId = peerSnowId,
                            peerHost = remoteHost,
                            transferPort = reqTransferPort,
                            peerPort = reqPeerPort,
                            networkId = liveNetId,
                            authToken = storedToken ?: presentedToken,
                            isNewPairing = false,
                            peerCertFingerprint = peerCertFp
                        )
                    )
                } catch (e: Exception) {
                    SafeLog.w(TAG, "onPeerAuthenticated callback error (auth): ${e.message}")
                }
                SafeLog.i(TAG, "Peer authenticated successfully: device_id=$peerId session=$newSessionId")
            } else {
                val err = SnowMessage.createError(
                    code = ErrorCode.UNAUTHORIZED,
                    message = "Invalid or unverified peer authorization token.",
                    correlationId = message.id
                )
                conn.send(JsonSerialization.toJson(err))
                conn.close(1008, "Unauthorized")
                SafeLog.w(TAG, "Peer authentication rejected for device_id=$peerId")
            }
        } else if (action == "network_merge_decision") {
            if (!session.isAuthenticated) {
                val err = SnowMessage.createError(
                    code = ErrorCode.UNAUTHORIZED,
                    message = "Session not authenticated. Please authenticate first.",
                    correlationId = message.id
                )
                conn.send(JsonSerialization.toJson(err))
                return
            }
            val txId = (data["tx_id"] as? String)?.trim().orEmpty()
            val decision = (data["decision"] as? String)?.trim()?.lowercase().orEmpty()
            val actingDevId = session.peerDeviceId ?: (data["device_id"] as? String)?.trim().orEmpty()
            if (txId.isBlank() || decision !in listOf("merge", "keep_separate", "reject")) {
                val err = SnowMessage.createError(
                    code = ErrorCode.INVALID_PAYLOAD,
                    message = "Requires 'tx_id' and decision in ('merge', 'keep_separate', 'reject').",
                    correlationId = message.id
                )
                conn.send(JsonSerialization.toJson(err))
                return
            }
            val cmdRes = if (mergeDecisionHandler != null) {
                mergeDecisionHandler.invoke(txId, decision, actingDevId)
            } else {
                val prop = fallbackMergeProposals[txId]
                if (prop == null) {
                    NetworkMergeCommandResult(
                        success = false,
                        errorCode = ErrorCode.INVALID_PAYLOAD,
                        errorMessage = "Merge transaction '$txId' not found."
                    )
                } else if (decision == "keep_separate" || decision == "reject") {
                    prop.status = "REJECTED"
                    NetworkMergeCommandResult(
                        success = true,
                        committed = false,
                        networkAction = "KEEP_SEPARATE",
                        networkId = prop.sourceNetworkId,
                        relationship = "external_network"
                    )
                } else {
                    if (actingDevId != prop.sourceOwnerDeviceId && actingDevId != prop.targetOwnerDeviceId) {
                        NetworkMergeCommandResult(
                            success = false,
                            errorCode = ErrorCode.UNAUTHORIZED,
                            errorMessage = "Only network owners can approve merge transactions."
                        )
                    } else {
                        if (actingDevId == prop.sourceOwnerDeviceId) prop.sourceApproved = true
                        if (actingDevId == prop.targetOwnerDeviceId) prop.targetApproved = true
                        if (prop.sourceApproved && prop.targetApproved) {
                            prop.status = "COMMITTED"
                            dynamicHostNetworkId = prop.survivingNetworkId
                            NetworkMergeCommandResult(
                                success = true,
                                committed = true,
                                networkAction = "MERGED",
                                networkId = prop.survivingNetworkId,
                                relationship = "member"
                            )
                        } else {
                            NetworkMergeCommandResult(
                                success = true,
                                committed = false,
                                networkAction = "MERGE_APPROVAL_REQUIRED",
                                networkId = prop.sourceNetworkId,
                                relationship = "external_network"
                            )
                        }
                    }
                }
            }

            if (!cmdRes.success) {
                val err = SnowMessage.createError(
                    code = cmdRes.errorCode ?: ErrorCode.INVALID_PAYLOAD,
                    message = cmdRes.errorMessage ?: "Network merge decision failed.",
                    correlationId = message.id
                )
                conn.send(JsonSerialization.toJson(err))
                return
            }

            val dataMap = mutableMapOf<String, Any?>(
                "tx_id" to txId,
                "committed" to cmdRes.committed
            )
            cmdRes.networkAction?.let { dataMap["network_action"] = it }
            cmdRes.networkId?.let { dataMap["network_id"] = it }
            cmdRes.relationship?.let { dataMap["relationship"] = it }
            val resp = SnowMessage.createResponse(
                correlationId = message.id,
                payload = mapOf(
                    "status" to "success",
                    "action" to "network_merge_decision",
                    "data" to dataMap
                )
            )
            conn.send(JsonSerialization.toJson(resp))
        } else if (action == "ping") {
            val resp = SnowMessage.createResponse(
                correlationId = message.id,
                payload = mapOf(
                    "status" to "success",
                    "action" to "pong"
                )
            )
            conn.send(JsonSerialization.toJson(resp))
        } else {
            if (!session.isAuthenticated) {
                val err = SnowMessage.createError(
                    code = ErrorCode.UNAUTHORIZED,
                    message = "Session not authenticated. Please authenticate first.",
                    correlationId = message.id
                )
                conn.send(JsonSerialization.toJson(err))
                return
            }

            if (action == null) {
                val err = SnowMessage.createError(
                    code = ErrorCode.INVALID_PAYLOAD,
                    message = "Missing request action.",
                    correlationId = message.id
                )
                conn.send(JsonSerialization.toJson(err))
                return
            }

            if (action == "mesh_list_peers") {
                val peerItems = listAuthenticatedPeerDeviceIds().map { pid ->
                    mapOf(
                        "device_id" to pid,
                        "is_online" to true,
                        "network_id" to (currentHostNetworkId() ?: "")
                    )
                }
                val resp = SnowMessage.createResponse(
                    correlationId = message.id,
                    payload = mapOf(
                        "status" to "success",
                        "action" to "mesh_list_peers",
                        "data" to mapOf(
                            "host_device_id" to localDeviceId,
                            "host_snow_id" to (hostSnowId ?: ""),
                            "peers" to peerItems,
                            "count" to peerItems.size
                        )
                    )
                )
                conn.send(JsonSerialization.toJson(resp))
                return
            }

            if (action == "network_roster_sync" || action == "network_head_transfer" || action == "network_link_revoke") {
                val callerId = session.peerDeviceId ?: localDeviceId
                val (ctrlPayload, ctrlErr) = networkControlHandler?.invoke(action, callerId, data)
                    ?: (mapOf("status" to "success", "action" to action) to null)
                if (ctrlErr != null) {
                    conn.send(JsonSerialization.toJson(SnowMessage.createError(ctrlErr.code, ctrlErr.message, message.id)))
                } else {
                    conn.send(JsonSerialization.toJson(SnowMessage.createResponse(correlationId = message.id, payload = ctrlPayload ?: mapOf("status" to "success"))))
                }
                return
            }

            if (action == "peer_relay_request") {
                val targetId = (data["target_device_id"] as? String)?.trim().orEmpty()
                val relayAction = (data["action"] as? String)?.trim().orEmpty()
                @Suppress("UNCHECKED_CAST")
                val rawRelayData = (data["data"] as? Map<String, Any?>)?.toMutableMap() ?: mutableMapOf()
                val visitedNodes = (data["visited_nodes"] as? List<*>)?.mapNotNull { it?.toString() }?.toMutableList() ?: mutableListOf()
                val hopLimit = ((data["hop_limit"] as? Number)?.toInt() ?: 2).coerceAtMost(2)
                if (targetId.isEmpty() || relayAction.isEmpty()) {
                    conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.INVALID_PAYLOAD, "Peer relay requires target_device_id and action.", message.id)))
                    return
                }
                if (localDeviceId in visitedNodes || hopLimit <= 0 || visitedNodes.size >= 2) {
                    conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.INTERNAL_ERROR, "Relay loop or hop limit exceeded.", message.id)))
                    return
                }
                // Enforce caller origin binding and strip privilege/origin spoofing fields
                for (spoofKey in listOf("principal", "trust_tier", "execution_principal", "origin_device_id", "origin_snow_id", "oauth_client_id")) {
                    rawRelayData.remove(spoofKey)
                }
                rawRelayData["origin_device_id"] = session.peerDeviceId ?: "unknown"
                val reqNetId = (data["network_id"] as? String)?.trim()?.uppercase()
                val hostNet = currentHostNetworkId()
                val linkedPeerNets = (hostNetworkMetaProvider?.invoke()?.get("linked_networks") as? List<*>)
                    ?.mapNotNull { entry ->
                        val m = entry as? Map<*, *> ?: return@mapNotNull null
                        val st = (m["status"] as? String)?.trim()?.uppercase() ?: "ACTIVE"
                        if (st != "ACTIVE") return@mapNotNull null
                        (m["peer_network_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
                    }.orEmpty()
                if (!reqNetId.isNullOrBlank() && reqNetId != hostNet && reqNetId !in linkedPeerNets) {
                    conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.UNAUTHORIZED, "Cross-network peer routing denied.", message.id)))
                    return
                }

                val isLocalTarget = targetId.equals(localDeviceId, ignoreCase = true) ||
                    (!hostSnowId.isNullOrBlank() && targetId.equals(hostSnowId, ignoreCase = true))

                (parentScope ?: serverScope).launch(Dispatchers.IO) {
                    if (isLocalTarget) {
                        val callerId = session.peerDeviceId
                        val profile = callerId?.let { perDeviceProfileProvider?.invoke(it) }
                        if (!profile.isNullOrBlank()) {
                            val saved = dispatcher.activePermissionProfile
                            val allowed = try {
                                val prev = saved
                                if (prev == profile) {
                                    dispatcher.isActionAllowedByProfile(relayAction)
                                } else {
                                    isActionAllowedUnderTier(profile, relayAction)
                                }
                            } catch (_: Exception) { false }
                            if (!allowed) {
                                conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.UNAUTHORIZED, "PERMISSION_DENIED by target profile '$profile'.", message.id)))
                                return@launch
                            }
                        }
                        val peerHost = conn.remoteSocketAddress?.address?.hostAddress ?: "127.0.0.1"
                        val (resMap, err) = when {
                            (relayAction == "desktop_file_stage_download" || relayAction == "file_stage_download") && peerDownloadStager != null -> {
                                peerDownloadStager!!.invoke(callerId ?: localDeviceId, rawRelayData)
                            }
                            relayAction == "clipboard_buffer_apply" && clipboardStageHandler != null -> {
                                clipboardStageHandler!!.invoke(callerId ?: localDeviceId, rawRelayData)
                            }
                            else -> {
                                dispatcher.dispatch(relayAction, rawRelayData, peerHost, defaultMediaPort)
                            }
                        }
                        if (err != null) {
                            conn.send(JsonSerialization.toJson(SnowMessage.createError(err.code, err.message, message.id)))
                        } else {
                            conn.send(JsonSerialization.toJson(SnowMessage.createResponse(message.id, mapOf("status" to "success", "action" to "peer_relay_request", "data" to resMap, "relayed_by" to localDeviceId, "target_device_id" to localDeviceId))))
                        }
                    } else {
                        val (fwdRes, fwdErr) = sendRequestToPeer(targetId, relayAction, rawRelayData)
                        if (fwdErr != null || fwdRes == null) {
                            val code = if (fwdErr?.contains("UNAUTHORIZED") == true || fwdErr?.contains("PERMISSION_DENIED") == true) {
                                ErrorCode.UNAUTHORIZED
                            } else {
                                ErrorCode.DEVICE_NOT_FOUND
                            }
                            conn.send(JsonSerialization.toJson(SnowMessage.createError(code, fwdErr ?: "Target device '$targetId' offline.", message.id)))
                        } else {
                            conn.send(JsonSerialization.toJson(SnowMessage.createResponse(message.id, mapOf("status" to "success", "action" to "peer_relay_request", "data" to fwdRes, "relayed_by" to localDeviceId, "target_device_id" to targetId))))
                        }
                    }
                }
                return
            }

            (parentScope ?: serverScope).launch(Dispatchers.IO) {
                val peerHost = conn.remoteSocketAddress?.address?.hostAddress ?: "127.0.0.1"
                val callerId = session.peerDeviceId
                val peerProfile = callerId?.let { perDeviceProfileProvider?.invoke(it) }
                if (!peerProfile.isNullOrBlank() && !isActionAllowedUnderTier(peerProfile, action)) {
                    conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.UNAUTHORIZED, "PERMISSION_DENIED: Action '$action' blocked by profile '$peerProfile'.", message.id)))
                    return@launch
                }
                SafeLog.i(TAG, "Dispatching capability: action=$action peer=${session.peerDeviceId}")

                val (resultPayload, error) = try {
                    when {
                        (action == "desktop_file_stage_download" || action == "file_stage_download") && peerDownloadStager != null -> {
                            peerDownloadStager!!.invoke(callerId ?: localDeviceId, data)
                        }
                        action == "clipboard_buffer_apply" && clipboardStageHandler != null -> {
                            clipboardStageHandler!!.invoke(callerId ?: localDeviceId, data)
                        }
                        action == "clipboard_buffer_list" -> {
                            val limit = (data["limit"] as? Number)?.toInt()?.coerceIn(1, 100) ?: 25
                            val items = clipboardBufferListProvider?.invoke(limit) ?: emptyList()
                            Pair(
                                mapOf(
                                    "status" to "success",
                                    "action" to "clipboard_buffer_list",
                                    "items" to items
                                ),
                                null
                            )
                        }
                        action == "clipboard_buffer_get" -> {
                            val reqId = (data["item_id"] as? String)?.trim().orEmpty()
                            val items = clipboardBufferListProvider?.invoke(50) ?: emptyList()
                            val found = items.firstOrNull { (it["item_id"] as? String)?.trim() == reqId }
                            if (found != null) {
                                val textContent = (found["text_content"] as? String)
                                    ?: (found["preview_text"] as? String)
                                    ?: ""
                                Pair(
                                    mapOf(
                                        "status" to "success",
                                        "action" to "clipboard_buffer_get",
                                        "item" to found,
                                        "text_content" to textContent
                                    ),
                                    null
                                )
                            } else {
                                Pair(null, SnowError(ErrorCode.FILE_NOT_FOUND, "Clipboard item '$reqId' not found."))
                            }
                        }
                        action == "clipboard_buffer_updated" -> {
                            onInboundClipboardUpdate?.invoke(callerId ?: localDeviceId, action, data)
                            dispatcher.dispatch(
                                action = action,
                                data = data,
                                serverHost = peerHost,
                                defaultTransferPort = defaultMediaPort
                            )
                        }
                        else -> {
                            val dispatched = dispatcher.dispatch(
                                action = action,
                                data = data,
                                serverHost = peerHost,
                                defaultTransferPort = defaultMediaPort
                            )
                            if (dispatched.second == null && (action == "clipboard_push" || action == "desktop_clipboard_set") &&
                                dispatched.first?.get("ignored_duplicate") != true &&
                                dispatched.first?.get("ignored_echo") != true
                            ) {
                                onInboundClipboardUpdate?.invoke(callerId ?: localDeviceId, action, data)
                            }
                            dispatched
                        }
                    }
                } catch (e: Exception) {
                    Pair(null, SnowError(ErrorCode.INTERNAL_ERROR, "Execution failed: ${e.message}"))
                }

                if (error != null) {
                    val err = SnowMessage.createError(
                        code = error.code,
                        message = error.message,
                        correlationId = message.id
                    )
                    try {
                        if (conn.isOpen) conn.send(JsonSerialization.toJson(err))
                    } catch (_: Throwable) {}
                } else {
                    val resp = SnowMessage.createResponse(
                        correlationId = message.id,
                        payload = resultPayload ?: mapOf("status" to "success")
                    )
                    try {
                        if (conn.isOpen) conn.send(JsonSerialization.toJson(resp))
                    } catch (_: Throwable) {}
                }
            }
        }
    }

    private fun isActionAllowedUnderTier(profile: String, action: String): Boolean {
        val mappedAction = if (action == "desktop_file_stage_download" || action == "file_stage_download") {
            "file_list"
        } else {
            action
        }
        val temp = AndroidCapabilityDispatcher(
            context = dispatcher.contextProviderForProfileCheck(),
            transferClientProvider = { null }
        )
        temp.activePermissionProfile = profile
        return temp.isActionAllowedByProfile(mappedAction)
    }
}
