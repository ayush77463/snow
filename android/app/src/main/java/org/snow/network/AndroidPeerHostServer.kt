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
    val survivingNetworkId: String? = null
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
    val peerCertFingerprint: String? = null,
    val relationship: String? = null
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
class AndroidPeerHostServer(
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
    private val consentEngine: NetworkConsentEngine? = null,
    private val onlineDeviceIdsProvider: (() -> Set<String>)? = null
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
    var clipboardBufferListProvider: ((limit: Int) -> List<Map<String, Any?>>)? = null

    @Volatile
    var onInboundClipboardUpdate: ((callerDeviceId: String, action: String, data: Map<String, Any?>) -> Unit)? = null

    @Volatile
    var onProposalEvent: ((eventName: String, proposalMap: Map<String, Any?>) -> Unit)? = null

    @Volatile
    var onTransportModeSync: ((fromDeviceId: String, targetDeviceId: String, mode: String, data: Map<String, Any?>) -> Unit)? = null

    @Volatile
    var controlActionHandler: ((sourceDeviceId: String, action: String, data: Map<String, Any?>?, sessionAuthenticated: Boolean, callerNetworkId: String?) -> Pair<Map<String, Any?>?, SnowError?>?)? = null

    @Volatile
    var federationManager: FederationBridgeManager? = null

    private val isRunning = AtomicBoolean(false)
    private var wsServer: WebSocketServer? = null
    private val serverScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val pendingOutgoingRequests = ConcurrentHashMap<String, (org.snow.protocol.SnowMessage) -> Unit>()
    private val fallbackConsentEngine by lazy { NetworkConsentEngine(localDeviceId) }
    @Volatile
    private var dynamicHostNetworkId: String? = hostNetworkId?.trim()?.uppercase()?.takeIf {
        AndroidPeerHostManager.isValidCanonicalNetworkId(it)
    }

    internal fun activeConsentEngine(): NetworkConsentEngine {
        val eng = consentEngine ?: fallbackConsentEngine
        currentHostNetworkId()?.let { net ->
            eng.seedNetwork(net, ownerDeviceId = localDeviceId, memberDeviceIds = listOf(localDeviceId))
        }
        return eng
    }

    private fun getLiveOnlineDeviceIds(): Set<String> {
        val out = linkedSetOf<String>()
        if (localDeviceId.isNotBlank()) out.add(localDeviceId)
        listAuthenticatedPeerDeviceIds().forEach { if (it.isNotBlank()) out.add(it) }
        onlineDeviceIdsProvider?.invoke()?.forEach { if (it.isNotBlank()) out.add(it) }
        return out
    }

    fun broadcastProposalEvent(eventName: String, proposal: NetworkConsentEngine.ConsentProposal) {
        val propMap = proposal.toMap()
        val eligible = (proposal.requiredVoterIds + proposal.sponsorDeviceId).toSet()
        val eventMsg = JsonSerialization.toJson(
            SnowMessage.createRequest(
                action = "network_proposal_event",
                data = mapOf(
                    "event" to eventName,
                    "proposal" to propMap
                )
            )
        )
        wsServer?.connections?.forEach { ws ->
            if (!ws.isOpen) return@forEach
            val sess = ws.getAttachment<PeerSession>() ?: return@forEach
            val peerId = sess.peerDeviceId?.trim() ?: return@forEach
            if (sess.isAuthenticated && peerId in eligible) {
                try {
                    ws.send(eventMsg)
                } catch (_: Throwable) {}
            }
        }
        try {
            onProposalEvent?.invoke(eventName, propMap)
        } catch (_: Exception) {}
    }

    fun broadcastControlActionToPeers(
        targetDeviceIds: Collection<String>?,
        action: String,
        data: Map<String, Any?>
    ) {
        val allowed = targetDeviceIds?.map { it.trim() }?.filter { it.isNotEmpty() }?.toSet()
        val msgJson = JsonSerialization.toJson(SnowMessage.createRequest(action = action, data = data))
        wsServer?.connections?.forEach { ws ->
            if (!ws.isOpen) return@forEach
            val sess = ws.getAttachment<PeerSession>() ?: return@forEach
            val pid = sess.peerDeviceId?.trim() ?: return@forEach
            if (sess.isAuthenticated && (allowed == null || pid in allowed)) {
                try {
                    ws.send(msgJson)
                } catch (_: Throwable) {}
            }
        }
    }

    fun disconnectPeerSession(peerDeviceId: String, reason: String = "Switched to E2E Relay") {
        val clean = peerDeviceId.trim()
        if (clean.isEmpty()) return
        wsServer?.connections?.forEach { ws ->
            val sess = ws.getAttachment<PeerSession>() ?: return@forEach
            if (sess.isAuthenticated && sess.peerDeviceId.equals(clean, ignoreCase = true)) {
                try {
                    ws.close(1000, reason)
                } catch (_: Throwable) {}
            }
        }
    }
    private fun currentHostNetworkId(): String? {
        val provided = hostNetworkIdProvider?.invoke()?.trim()?.uppercase()
        if (AndroidPeerHostManager.isValidCanonicalNetworkId(provided)) return provided
        return dynamicHostNetworkId?.takeIf { AndroidPeerHostManager.isValidCanonicalNetworkId(it) }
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
            val didStart = AtomicBoolean(false)
            val startError = java.util.concurrent.atomic.AtomicReference<Exception?>(null)
            val address = InetSocketAddress(requestedPort)
            val server = object : WebSocketServer(address) {
                override fun onStart() {
                    if (port > 0) {
                        boundPort = port
                    }
                    didStart.set(true)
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
                    if (conn == null && !didStart.get()) {
                        startError.compareAndSet(null, ex ?: RuntimeException("WebSocket server bind failed"))
                        startLatch.countDown()
                    }
                }
            }

            server.isReuseAddr = true
            server.maxPendingConnections = 10
            if (sslContext != null) {
                server.setWebSocketFactory(DefaultSSLWebSocketServerFactory(sslContext))
            }

            server.start()

            // Wait until onStart() has fired and server socket is bound (or failed via onError)
            val latched = startLatch.await(4000, TimeUnit.MILLISECONDS)
            val err = startError.get()
            if (!latched || err != null || !didStart.get()) {
                SafeLog.e(
                    TAG,
                    "AndroidPeerHostServer failed binding on port $requestedPort: ${err?.message ?: "startup timeout"}",
                    err
                )
                try {
                    server.stop()
                } catch (_: Exception) {
                }
                return false
            }

            if (server.port > 0) {
                boundPort = server.port
            }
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
        val peerType = resolveIncomingPeerDeviceType(data)
        val peerSnowId = (data["snow_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        val peerCertFp = normalizePeerFingerprint(data["cert_fingerprint"])
        val cleanRemoteHost = remoteHost?.trim()?.takeIf { it.isNotBlank() }
        val reqTransferPort = (data["transfer_port"] as? Number)?.toInt()
            ?: (data["media_port"] as? Number)?.toInt()
            ?: if (peerType == "windows" || peerType == "pc" || peerType == "desktop") 8766 else AndroidPeerHostManager.DEFAULT_MEDIA_PORT
        val reqPeerPort = (data["host_port"] as? Number)?.toInt()
            ?: (data["peer_port"] as? Number)?.toInt()
            ?: if (peerType == "windows" || peerType == "pc" || peerType == "desktop") 8765 else AndroidPeerHostManager.DEFAULT_HOST_PORT

        val engine = activeConsentEngine()
        val hostNetId = currentHostNetworkId()
        val rawClientNet = (data["client_network_id"] as? String)?.trim()?.uppercase()
        val clientNetId = rawClientNet?.takeIf { AndroidPeerHostManager.isValidCanonicalNetworkId(it) }
        val decision = (data["network_decision"] as? String)?.trim()?.lowercase()
        val pairingMode = (data["pairing_mode"] as? String)?.trim()?.lowercase()?.takeIf { it.isNotBlank() } ?: "pair_only"
        // Never honor client-supplied host_owner_approved or trust_tier in incoming pair_request.
        val assignedTier = "peer"

        var relationship = "direct_peer"
        var netAction = "CONSENT_PENDING"
        var networkConflict = false
        var outMergeTxId: String? = null
        var respNetworkId: String? = null
        val effectiveHostNetworkId = hostNetId
        var pairedNetId: String? = null
        var createdProposal: NetworkConsentEngine.ConsentProposal? = null

        if (pairingMode == "pair_only") {
            relationship = "direct_peer"
            netAction = "PAIR_ONLY"
            networkConflict = false
            respNetworkId = null
            pairedNetId = null
        } else if (hostNetId == null && clientNetId == null) {
            // Standalone A + Standalone B -> direct peer until BOTH approve form_network proposal
            val prop = engine.createOrReuseProposal(
                proposalType = "form_network",
                targetNetworkId = null,
                sourceNetworkId = null,
                candidateDeviceId = peerId,
                candidateName = peerName,
                candidateSnowId = peerSnowId,
                sponsorDeviceId = localDeviceId,
                sponsorName = android.os.Build.MODEL ?: "Android Peer"
            )
            createdProposal = prop
            outMergeTxId = prop.proposalId
            relationship = "direct_peer"
            netAction = "CONSENT_PENDING"
            networkConflict = false
            respNetworkId = null
            pairedNetId = null
        } else if (hostNetId != null && clientNetId == null) {
            // Existing hostNetId + Standalone candidate C -> notify ALL existing members + candidate C;
            // never silently JOINED!
            engine.seedNetwork(hostNetId, ownerDeviceId = localDeviceId, memberDeviceIds = listOf(localDeviceId))
            val prop = engine.createOrReuseProposal(
                proposalType = if (pairingMode == "invite_peers") "invite_peers" else "join_network",
                targetNetworkId = hostNetId,
                sourceNetworkId = null,
                candidateDeviceId = peerId,
                candidateName = peerName,
                candidateSnowId = peerSnowId,
                sponsorDeviceId = localDeviceId,
                sponsorName = android.os.Build.MODEL ?: "Android Peer"
            )
            createdProposal = prop
            outMergeTxId = prop.proposalId
            relationship = "direct_peer"
            netAction = "CONSENT_PENDING"
            networkConflict = false
            respNetworkId = null
            pairedNetId = null
        } else if (hostNetId == null && clientNetId != null) {
            // Standalone host + Existing candidate network CD -> never silently ADOPTED!
            engine.seedNetwork(clientNetId, ownerDeviceId = peerId, memberDeviceIds = listOf(peerId))
            val prop = engine.createOrReuseProposal(
                proposalType = "invite_peers",
                targetNetworkId = clientNetId,
                sourceNetworkId = null,
                candidateDeviceId = localDeviceId,
                candidateName = android.os.Build.MODEL ?: "Android Peer",
                candidateSnowId = hostSnowId,
                sponsorDeviceId = peerId,
                sponsorName = peerName
            )
            createdProposal = prop
            outMergeTxId = prop.proposalId
            relationship = "direct_peer"
            netAction = "CONSENT_PENDING"
            networkConflict = false
            respNetworkId = null
            pairedNetId = null
        } else if (hostNetId == clientNetId) {
            engine.seedNetwork(hostNetId!!, ownerDeviceId = localDeviceId, memberDeviceIds = listOf(localDeviceId, peerId))
            relationship = "member"
            respNetworkId = hostNetId
            pairedNetId = hostNetId
            netAction = "SAME_NETWORK"
        } else {
            val safeHostNet = hostNetId!!
            val safeClientNet = clientNetId!!
            if (decision == "keep_separate") {
                relationship = "external_network"
                netAction = "KEEP_SEPARATE"
                networkConflict = false
                respNetworkId = safeHostNet
                pairedNetId = safeClientNet
            } else {
                engine.seedNetwork(safeHostNet, ownerDeviceId = localDeviceId, memberDeviceIds = listOf(localDeviceId))
                engine.seedNetwork(safeClientNet, ownerDeviceId = peerId, memberDeviceIds = listOf(peerId))
                val prop = engine.createOrReuseProposal(
                    proposalType = "merge_network",
                    targetNetworkId = safeHostNet,
                    sourceNetworkId = safeClientNet,
                    candidateDeviceId = peerId,
                    candidateName = peerName,
                    candidateSnowId = peerSnowId,
                    sponsorDeviceId = localDeviceId,
                    sponsorName = android.os.Build.MODEL ?: "Android Peer"
                )
                createdProposal = prop
                outMergeTxId = prop.proposalId
                relationship = "external_network"
                networkConflict = true
                netAction = "DECISION_REQUIRED"
                respNetworkId = safeHostNet
                pairedNetId = safeClientNet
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
                survivingNetworkId = respNetworkId
            )
        )

        val respPayload = mutableMapOf<String, Any?>(
            "status" to "success",
            "action" to "pair_response",
            "session_id" to newSessionId,
            "device_id" to localDeviceId,
            "server_device_id" to localDeviceId,
            "device_type" to "android",
            "device_name" to (android.os.Build.MODEL ?: "Android Peer"),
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
        if (createdProposal != null) {
            respPayload["membership_proposal_id"] = createdProposal.proposalId
            respPayload["proposal"] = createdProposal.toMap()
        }

        val resolvedNetId = if (relationship == "direct_peer") {
            null
        } else {
            respNetworkId ?: pairedNetId ?: effectiveHostNetworkId ?: hostNetId
        }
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
        if (createdProposal != null) {
            broadcastProposalEvent("proposal_created", createdProposal)
        }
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
                    peerCertFingerprint = peerCertFp,
                    relationship = relationship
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
            val secDeviceIds = secondaryTokenStorage?.listStoredDeviceIds() ?: emptyList()
            val peerId = if (!rawPeerId.isNullOrBlank()) {
                rawPeerId
            } else if (storedDeviceIds.isEmpty() && secDeviceIds.isEmpty()) {
                // Legacy single-device/validator callers that omit device_id before per-device pairing
                "legacy-peer"
            } else {
                null
            }

            val candidateTokens = mutableListOf<String>()
            if (!peerId.isNullOrBlank()) {
                tokenStorage.getTokenForDevice(peerId)?.let { candidateTokens.add(it) }
                secondaryTokenStorage?.getTokenForDevice(peerId)?.let { candidateTokens.add(it) }
                if (candidateTokens.isEmpty() && storedDeviceIds.isEmpty() && secDeviceIds.isEmpty()) {
                    tokenStorage.getToken()?.let { candidateTokens.add(it) }
                    secondaryTokenStorage?.getToken()?.let { candidateTokens.add(it) }
                }
            }
            val matchedStoredToken = if (presentedToken != null) {
                candidateTokens.firstOrNull { candidate ->
                    MessageDigest.isEqual(
                        presentedToken.toByteArray(Charsets.UTF_8),
                        candidate.toByteArray(Charsets.UTF_8)
                    )
                }
            } else {
                null
            }
            val isValid = when {
                matchedStoredToken != null -> true
                candidateTokens.isEmpty() && peerTokenValidator != null && presentedToken != null -> {
                    peerTokenValidator.invoke(presentedToken)
                }
                else -> false
            }
            val storedToken = matchedStoredToken

            if (isValid && !peerId.isNullOrBlank()) {
                val newSessionId = UUID.randomUUID().toString()
                val peerName = (data["device_name"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: peerId
                val peerType = resolveIncomingPeerDeviceType(data)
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
                val res = activeConsentEngine().castVote(
                    proposalId = txId,
                    voterDeviceId = actingDevId,
                    decisionRaw = decision,
                    onlineDeviceIds = getLiveOnlineDeviceIds()
                )
                if (!res.success || res.proposal == null) {
                    NetworkMergeCommandResult(
                        success = false,
                        errorCode = res.errorCode ?: ErrorCode.INVALID_PAYLOAD,
                        errorMessage = res.errorMessage ?: "Merge transaction '$txId' not found."
                    )
                } else {
                    val p = res.proposal
                    broadcastProposalEvent(res.eventName, p)
                    when (p.status) {
                        "APPROVED_FULL" -> {
                            p.resultingNetworkId?.let { dynamicHostNetworkId = it }
                            NetworkMergeCommandResult(
                                success = true,
                                committed = true,
                                networkAction = "MERGED",
                                networkId = p.resultingNetworkId ?: p.targetNetworkId,
                                relationship = "member"
                            )
                        }
                        "APPROVED_SUBSET" -> {
                            NetworkMergeCommandResult(
                                success = true,
                                committed = true,
                                networkAction = "APPROVED_SUBSET",
                                networkId = p.resultingNetworkId,
                                relationship = "member"
                            )
                        }
                        "REJECTED" -> {
                            NetworkMergeCommandResult(
                                success = true,
                                committed = false,
                                networkAction = "KEEP_SEPARATE",
                                networkId = p.targetNetworkId,
                                relationship = "external_network"
                            )
                        }
                        else -> {
                            NetworkMergeCommandResult(
                                success = true,
                                committed = false,
                                networkAction = "MERGE_APPROVAL_REQUIRED",
                                networkId = p.targetNetworkId,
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
        } else if (action == "network_join_request" || action == "federation_bridge_handshake") {
            val callerId = session.peerDeviceId?.takeIf { it.isNotBlank() }
                ?: (data["device_id"] as? String)?.trim()?.takeIf { it.isNotBlank() }
                ?: (data["head_device_id"] as? String)?.trim()?.takeIf { it.isNotBlank() }
                ?: ""
            val handler = controlActionHandler
            if (handler == null) {
                conn.send(
                    JsonSerialization.toJson(
                        SnowMessage.createError(
                            code = ErrorCode.INTERNAL_ERROR,
                            message = "Control action '$action' is unavailable on standalone host.",
                            correlationId = message.id
                        )
                    )
                )
                return
            }
            val (resPayload, err) = handler.invoke(
                callerId,
                action,
                data,
                session.isAuthenticated,
                session.networkId
            ) ?: (null to SnowError(ErrorCode.INTERNAL_ERROR, "Action '$action' unhandled."))
            if (err != null || resPayload == null) {
                conn.send(
                    JsonSerialization.toJson(
                        SnowMessage.createError(
                            code = err?.code ?: ErrorCode.UNAUTHORIZED,
                            message = err?.message ?: "Request '$action' rejected.",
                            correlationId = message.id
                        )
                    )
                )
                return
            }
            if (action == "network_join_request" && resPayload["status"] == "JOINED") {
                val joinedDevId = callerId.ifBlank { (data["device_id"] as? String)?.trim().orEmpty() }
                val issuedTok = (resPayload["auth_token"] as? String)?.trim()
                val joinedNetId = (resPayload["network_id"] as? String)?.trim()?.uppercase()
                if (joinedDevId.isNotBlank() && !issuedTok.isNullOrBlank()) {
                    tokenStorage.saveTokenForDevice(joinedDevId, issuedTok)
                    secondaryTokenStorage?.saveTokenForDevice(joinedDevId, issuedTok)
                    session.isAuthenticated = true
                    session.peerDeviceId = joinedDevId
                    session.peerDeviceName = (data["device_name"] as? String)?.trim()?.ifBlank { joinedDevId } ?: joinedDevId
                    session.peerDeviceType = resolveIncomingPeerDeviceType(data)
                    session.peerSnowId = (data["snow_id"] as? String)?.trim()?.uppercase()
                    session.networkId = joinedNetId
                    val remoteHost = runCatching { conn.remoteSocketAddress?.address?.hostAddress }.getOrNull()?.takeIf { it.isNotBlank() }
                    session.peerHost = remoteHost
                    try {
                        onPeerAuthenticated?.invoke(
                            PeerAuthEvent(
                                peerDeviceId = joinedDevId,
                                peerDeviceName = session.peerDeviceName ?: joinedDevId,
                                peerDeviceType = session.peerDeviceType ?: "android",
                                peerSnowId = session.peerSnowId,
                                peerHost = remoteHost,
                                transferPort = (data["transfer_port"] as? Number)?.toInt() ?: defaultMediaPort,
                                peerPort = (data["host_port"] as? Number)?.toInt() ?: requestedPort,
                                networkId = joinedNetId,
                                authToken = issuedTok,
                                isNewPairing = true,
                                peerCertFingerprint = normalizePeerFingerprint(data["cert_fingerprint"]),
                                relationship = "member"
                            )
                        )
                    } catch (_: Exception) {}
                }
            }
            conn.send(JsonSerialization.toJson(SnowMessage.createResponse(correlationId = message.id, payload = resPayload)))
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

            if (action in setOf(
                    "network_roster_sync",
                    "network_head_transfer",
                    "network_member_remove",
                    "network_join_decision",
                    "federation_tier_update",
                    "federation_grant_update",
                    "federation_revoke",
                    "federation_kill_switch"
                )
            ) {
                val callerId = session.peerDeviceId ?: ""
                val handler = controlActionHandler
                val handled = handler?.invoke(callerId, action, data, true, session.networkId)
                    ?: run {
                        val principal = (data["principal"] as? String) ?: (data["execution_principal"] as? String)
                        if (NetworkConsentEngine.isAiMcpPrincipal(principal)) {
                            null to SnowError(ErrorCode.UNAUTHORIZED, "${NetworkConsentEngine.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from network or federation mutations.")
                        } else {
                            val eng = activeConsentEngine()
                            when (action) {
                                "network_roster_sync" -> {
                                    val res = eng.applyRosterSync(callerId.ifBlank { null }, data)
                                    if (res.success) {
                                        mapOf("status" to "success", "action" to action, "data" to (res.network?.toMap() ?: mapOf("network_id" to res.networkId, "dissolved" to res.dissolved))) to null
                                    } else {
                                        null to SnowError(ErrorCode.UNAUTHORIZED, res.errorMessage ?: "Roster sync rejected.")
                                    }
                                }
                                "network_head_transfer" -> {
                                    val netId = (data["network_id"] as? String)?.trim().orEmpty()
                                    val tgtId = ((data["target_device_id"] as? String) ?: (data["new_head_device_id"] as? String)).orEmpty()
                                    val res = eng.transferHead(netId, callerId, tgtId)
                                    if (res.success && res.network != null) {
                                        mapOf("status" to "success", "action" to action, "data" to res.network.toMap()) to null
                                    } else {
                                        null to SnowError(ErrorCode.UNAUTHORIZED, res.errorMessage ?: "Head transfer rejected.")
                                    }
                                }
                                "network_member_remove" -> {
                                    val netId = (data["network_id"] as? String)?.trim().orEmpty()
                                    val tgtId = ((data["member_id"] as? String) ?: (data["target_device_id"] as? String) ?: callerId).trim()
                                    val res = eng.removeOrLeaveMember(netId, callerId, tgtId)
                                    if (res.success) {
                                        mapOf("status" to "success", "action" to action, "data" to (res.network?.toMap() ?: mapOf("network_id" to res.networkId, "dissolved" to true))) to null
                                    } else {
                                        null to SnowError(ErrorCode.UNAUTHORIZED, res.errorMessage ?: "Member remove rejected.")
                                    }
                                }
                                else -> mapOf("status" to "success", "action" to action) to null
                            }
                        }
                    }
                val (resMap, err) = handled
                if (err != null || resMap == null) {
                    conn.send(JsonSerialization.toJson(SnowMessage.createError(err?.code ?: ErrorCode.UNAUTHORIZED, err?.message ?: "Control action '$action' rejected.", message.id)))
                } else {
                    conn.send(JsonSerialization.toJson(SnowMessage.createResponse(correlationId = message.id, payload = resMap)))
                }
                return
            }

            if (action == "networks_list") {
                val eng = activeConsentEngine()
                val nets = eng.listNetworksForDevice().map { it.toMap() }
                conn.send(
                    JsonSerialization.toJson(
                        SnowMessage.createResponse(
                            correlationId = message.id,
                            payload = mapOf(
                                "status" to "success",
                                "action" to "networks_list",
                                "data" to mapOf(
                                    "networks" to nets,
                                    "count" to nets.size
                                )
                            )
                        )
                    )
                )
                return
            }

            if (action == "network_proposals_list") {
                val eng = activeConsentEngine()
                val callerId = session.peerDeviceId
                val props = eng.listPendingProposalsForDevice(callerId).map { it.toMap() }
                conn.send(
                    JsonSerialization.toJson(
                        SnowMessage.createResponse(
                            correlationId = message.id,
                            payload = mapOf(
                                "status" to "success",
                                "action" to "network_proposals_list",
                                "data" to mapOf(
                                    "proposals" to props,
                                    "count" to props.size
                                )
                            )
                        )
                    )
                )
                return
            }

            if (action == "network_proposal_create" || action == "network_membership_proposal") {
                val eng = activeConsentEngine()
                val callerId = session.peerDeviceId ?: run {
                    conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.UNAUTHORIZED, "Missing caller device identity.", message.id)))
                    return
                }
                // Security invariant: NEVER honor caller-supplied required_voter_ids, online_member_ids, or finalize
                val targetNetId = ((data["target_network_id"] as? String) ?: (data["network_id"] as? String))
                    ?.trim()?.uppercase()?.takeIf { AndroidPeerHostManager.isValidCanonicalNetworkId(it) }
                val sourceNetId = (data["source_network_id"] as? String)
                    ?.trim()?.uppercase()?.takeIf { AndroidPeerHostManager.isValidCanonicalNetworkId(it) }
                val candidateId = ((data["candidate_device_id"] as? String) ?: (data["target_device_id"] as? String))
                    ?.trim().orEmpty()
                if (candidateId.isBlank()) {
                    conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.INVALID_PAYLOAD, "Missing candidate_device_id.", message.id)))
                    return
                }
                val candidateName = ((data["candidate_name"] as? String) ?: (data["candidate_device_name"] as? String))
                    ?.trim()?.takeIf { it.isNotBlank() } ?: candidateId
                val candidateSnowId = (data["candidate_snow_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
                val rawType = ((data["proposal_type"] as? String) ?: (data["action_type"] as? String))?.trim()?.lowercase()
                val proposalType = when {
                    rawType == "merge_network" || rawType == "merge_networks" -> "merge_network"
                    rawType in listOf("form_network", "join_network", "invite_peers") -> rawType!!
                    sourceNetId != null && targetNetId != null -> "merge_network"
                    targetNetId != null -> "join_network"
                    else -> "form_network"
                }

                // Authorization check against authoritative network memberships
                if (proposalType != "form_network" && targetNetId != null) {
                    val net = eng.getNetwork(targetNetId)
                    if (net != null && callerId !in net.memberDeviceIds && callerId != candidateId && callerId != localDeviceId) {
                        conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.UNAUTHORIZED, "Caller '$callerId' is not authorized to propose membership for network '$targetNetId'.", message.id)))
                        return
                    }
                } else if (proposalType == "form_network") {
                    if (callerId != candidateId && callerId != localDeviceId) {
                        conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.UNAUTHORIZED, "Caller cannot create third-party form_network proposals.", message.id)))
                        return
                    }
                }

                val prop = eng.createOrReuseProposal(
                    proposalType = proposalType,
                    targetNetworkId = targetNetId,
                    sourceNetworkId = sourceNetId,
                    candidateDeviceId = candidateId,
                    candidateName = candidateName,
                    candidateSnowId = candidateSnowId,
                    sponsorDeviceId = callerId,
                    sponsorName = session.peerDeviceName ?: callerId
                )
                conn.send(
                    JsonSerialization.toJson(
                        SnowMessage.createResponse(
                            correlationId = message.id,
                            payload = mapOf(
                                "status" to "success",
                                "action" to action,
                                "data" to prop.toMap()
                            )
                        )
                    )
                )
                broadcastProposalEvent("proposal_created", prop)
                return
            }

            if (action == "network_proposal_vote" || action == "network_membership_vote") {
                val eng = activeConsentEngine()
                val voterId = session.peerDeviceId ?: run {
                    conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.UNAUTHORIZED, "Missing caller device identity.", message.id)))
                    return
                }
                val propId = (data["proposal_id"] as? String)?.trim().orEmpty()
                val rawDecision = (data["decision"] as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: when (val approveVal = data["approve"]) {
                        is Boolean -> if (approveVal) "approve" else "reject"
                        else -> ""
                    }
                if (propId.isBlank() || rawDecision.isBlank()) {
                    conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.INVALID_PAYLOAD, "Requires proposal_id and decision ('approve'|'reject').", message.id)))
                    return
                }
                val outcome = eng.castVote(
                    proposalId = propId,
                    voterDeviceId = voterId,
                    decisionRaw = rawDecision,
                    onlineDeviceIds = getLiveOnlineDeviceIds()
                )
                if (!outcome.success || outcome.proposal == null) {
                    conn.send(
                        JsonSerialization.toJson(
                            SnowMessage.createError(
                                code = outcome.errorCode ?: ErrorCode.INVALID_PAYLOAD,
                                message = outcome.errorMessage ?: "Vote rejected.",
                                correlationId = message.id
                            )
                        )
                    )
                    return
                }
                val updated = outcome.proposal
                conn.send(
                    JsonSerialization.toJson(
                        SnowMessage.createResponse(
                            correlationId = message.id,
                            payload = mapOf(
                                "status" to "success",
                                "action" to action,
                                "data" to updated.toMap()
                            )
                        )
                    )
                )
                broadcastProposalEvent(outcome.eventName, updated)
                return
            }

            if (action == "transport_mode_sync") {
                val callerId = session.peerDeviceId ?: ""
                val reqTargetId = (data["target_device_id"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: callerId
                val rawMode = (data["mode"] as? String)?.trim()?.lowercase() ?: "auto"
                val normMode = when (rawMode) {
                    "remote", "remote_relay", "remote_only" -> "remote"
                    "wifi", "wifi_lan" -> "wifi"
                    "usb", "usb_adb" -> "usb"
                    "hotspot" -> "hotspot"
                    "local_only" -> "auto"
                    else -> "auto"
                }
                conn.send(
                    JsonSerialization.toJson(
                        SnowMessage.createResponse(
                            correlationId = message.id,
                            payload = mapOf(
                                "status" to "success",
                                "action" to "transport_mode_sync",
                                "data" to mapOf(
                                    "mode" to normMode,
                                    "device_id" to localDeviceId,
                                    "target_device_id" to callerId
                                )
                            )
                        )
                    )
                )
                try {
                    onTransportModeSync?.invoke(callerId, reqTargetId, normMode, data)
                } catch (_: Exception) {}
                if (onTransportModeSync == null && normMode == "remote" && callerId.isNotBlank()) {
                    try {
                        conn.close(1000, "Bilateral switch to E2E Relay")
                    } catch (_: Throwable) {}
                }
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
                if (!reqNetId.isNullOrBlank() && reqNetId != hostNet) {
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
                        val (resMap, err) = dispatchLocalPeerHostAction(callerId, relayAction, rawRelayData, peerHost)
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
                val fedMgr = federationManager
                if (fedMgr != null && callerId != null) {
                    val isLocalNetMember = activeConsentEngine().listNetworksForDevice(localDeviceId).any { callerId in it.memberDeviceIds }
                    if (!isLocalNetMember) {
                        val fedGrant = fedMgr.findActiveGrantForCaller(callerId, session.networkId)
                        if (fedGrant != null) {
                            val (allowed, denyMsg) = FederationBridgePolicy.evaluateFederatedRequest(
                                deviceProfile = peerProfile ?: dispatcher.activePermissionProfile,
                                grantTier = fedGrant.tier,
                                action = action,
                                transitHops = (data["transit_hops"] as? Number)?.toInt() ?: 0,
                                viaNetworkId = data["via_network_id"] as? String,
                                sourceNetworkId = (data["source_network_id"] as? String) ?: fedGrant.peerNetworkId,
                                targetNetworkId = (data["target_network_id"] as? String) ?: fedGrant.localNetworkId
                            )
                            if (!allowed) {
                                conn.send(JsonSerialization.toJson(SnowMessage.createError(ErrorCode.UNAUTHORIZED, denyMsg ?: "PERMISSION_DENIED over federation.", message.id)))
                                return@launch
                            }
                        }
                    }
                }
                SafeLog.i(TAG, "Dispatching capability: action=$action peer=${session.peerDeviceId}")

                val (resultPayload, error) = try {
                    dispatchLocalPeerHostAction(callerId, action, data, peerHost)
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

    private fun resolveIncomingPeerDeviceType(data: Map<String, Any?>): String {
        val manifest = data["manifest"] as? Map<*, *>
        val raw = ((data["device_type"] as? String)
            ?: (data["platform"] as? String)
            ?: (manifest?.get("platform") as? String)
            ?: (manifest?.get("device_type") as? String))?.trim()?.lowercase()
        return when {
            raw.isNullOrBlank() || raw == "peer" || raw == "phone" || raw == "android" || raw == "mobile" -> "android"
            else -> raw
        }
    }

    private suspend fun dispatchLocalPeerHostAction(
        callerId: String?,
        action: String,
        data: Map<String, Any?>,
        peerHost: String
    ): Pair<Map<String, Any?>?, SnowError?> {
        return when {
            (action == "desktop_file_stage_download" || action == "file_stage_download") && peerDownloadStager != null -> {
                peerDownloadStager!!.invoke(callerId ?: localDeviceId, data)
            }
            action == "clipboard_buffer_list" -> {
                val provider = clipboardBufferListProvider
                if (provider != null) {
                    val limit = (data["limit"] as? Number)?.toInt()?.coerceIn(1, 100) ?: 25
                    val items = provider.invoke(limit)
                    Pair(
                        mapOf(
                            "status" to "success",
                            "action" to "clipboard_buffer_list",
                            "items" to items
                        ),
                        null
                    )
                } else {
                    dispatcher.dispatch(action, data, peerHost, defaultMediaPort)
                }
            }
            action == "clipboard_buffer_get" -> {
                val reqId = (data["item_id"] as? String)?.trim().orEmpty()
                val dispatched = dispatcher.dispatch(action, data, peerHost, defaultMediaPort)
                if (dispatched.second == null && dispatched.first != null) {
                    dispatched
                } else {
                    val items = clipboardBufferListProvider?.invoke(100) ?: emptyList()
                    val found = items.firstOrNull { (it["item_id"] as? String)?.trim() == reqId }
                    if (found != null) {
                        val textContent = (found["text_content"] as? String)
                            ?: (found["text"] as? String)
                            ?: (found["content"] as? String)
                            ?: (found["preview_text"] as? String).orEmpty()
                        Pair(
                            mapOf(
                                "status" to "success",
                                "action" to "clipboard_buffer_get",
                                "item_id" to reqId,
                                "item" to found,
                                "text_content" to textContent
                            ),
                            null
                        )
                    } else {
                        dispatched.takeIf { it.second != null }
                            ?: Pair(null, SnowError(ErrorCode.FILE_NOT_FOUND, "Clipboard item '$reqId' not found."))
                    }
                }
            }
            action == "clipboard_buffer_pin" ||
                action == "clipboard_buffer_clear" ||
                action == "clipboard_buffer_apply" -> {
                dispatcher.dispatch(action, data, peerHost, defaultMediaPort)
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
                if (dispatched.second == null && (action == "clipboard_push" || action == "desktop_clipboard_set")) {
                    onInboundClipboardUpdate?.invoke(callerId ?: localDeviceId, action, data)
                }
                dispatched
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
