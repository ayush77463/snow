package org.snow.network

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import kotlinx.coroutines.CompletableDeferred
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
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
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

/**
 * Determine deterministic TLS role for end-to-end encrypted relay tunnels.
 * The node with lexicographically greater device_id acts as server.
 */
fun isTlsServerRole(localId: String, remoteId: String): Boolean = localId > remoteId

data class HubSessionAuthMaterial(
    val hubToken: String,
    val networkId: String = "",
    val networkIds: List<String> = emptyList(),
    val peerSnowIds: List<String> = emptyList(),
    val federatedNetworkIds: List<String> = emptyList(),
    val headDeviceId: String = "",
    val headSnowId: String = "",
    val headDeviceName: String = "",
    val isNetworkHead: Boolean = false
)

/**
 * Android client managing a single persistent WebSocket session to SNOW Remote Relay / Render Hub
 * and multiplexing independent End-to-End TLS 1.3 inner tunnels (`peerTunnels`) per pinned peer
 * alongside the bounded `SNOW_FILE_CHUNK\0` binary data plane.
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
    val heartbeatIntervalMs: Long = 20_000L,
    val networkIds: List<String> = emptyList(),
    val peerSnowIds: List<String> = emptyList(),
    val federatedNetworkIds: List<String> = emptyList(),
    val headDeviceId: String = "",
    val headSnowId: String = "",
    val headDeviceName: String = "",
    val isNetworkHead: Boolean = false
) {
    companion object {
        private const val TAG = "RelayClient"
        private val TUNNEL_INIT_SIGNAL = "SNOW_TUNNEL_INIT".toByteArray(Charsets.UTF_8)
        private val MEDIA_FRAME_MAGIC = "SNOW_MEDIA_JPG\u0000".toByteArray(Charsets.UTF_8)
        val FILE_CHUNK_MAGIC = "SNOW_FILE_CHUNK\u0000".toByteArray(Charsets.UTF_8)
        const val MAX_RELAY_MEDIA_FRAME_BYTES = 524288
        const val MAX_RELAY_CHUNK_BYTES = 64 * 1024
        const val MAX_RELAY_TRANSFER_BYTES = 100L * 1024L * 1024L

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
            snowId: String = "",
            networkIds: List<String> = emptyList(),
            peerSnowIds: List<String> = emptyList(),
            federatedNetworkIds: List<String> = emptyList(),
            headDeviceId: String = "",
            headSnowId: String = "",
            headDeviceName: String = "",
            isNetworkHead: Boolean? = null
        ): JSONObject {
            return JSONObject().apply {
                put("type", "hello")
                val cleanNetId = networkId.trim().uppercase()
                val cleanGroupId = groupId.trim()
                val cleanSnowId = snowId.trim().uppercase()
                val cleanNetIds = networkIds.map { it.trim().uppercase() }.filter { it.isNotEmpty() }.distinct().sorted()
                val cleanPeerSnowIds = peerSnowIds.map { it.trim().uppercase() }.filter { it.isNotEmpty() && it != cleanSnowId }.distinct().sorted()
                val cleanFedNetIds = federatedNetworkIds.map { it.trim().uppercase() }.filter { it.isNotEmpty() }.distinct().sorted()
                when {
                    hubToken.isNotBlank() -> {
                        put("hub_token", hubToken.trim())
                        if (cleanNetId.isNotEmpty()) {
                            put("network_id", cleanNetId)
                        } else if (cleanGroupId.isNotEmpty() && !cleanGroupId.equals("default_group", ignoreCase = true)) {
                            put("network_id", cleanGroupId)
                        }
                        if (cleanNetIds.isNotEmpty()) {
                            put("network_ids", JSONArray(cleanNetIds))
                        }
                        if (cleanPeerSnowIds.isNotEmpty()) {
                            put("peer_snow_ids", JSONArray(cleanPeerSnowIds))
                        }
                        if (cleanFedNetIds.isNotEmpty()) {
                            put("federated_network_ids", JSONArray(cleanFedNetIds))
                        }
                        if (headDeviceId.isNotBlank()) put("head_device_id", headDeviceId.trim())
                        if (headSnowId.isNotBlank()) put("head_snow_id", headSnowId.trim().uppercase())
                        if (headDeviceName.isNotBlank()) put("head_device_name", headDeviceName.trim())
                        if (isNetworkHead != null) put("is_network_head", isNetworkHead)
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

    private data class PeerTunnelEntry(
        val peerId: String,
        val tunnel: E2eRelayTunnel,
        val pinnedFingerprint: String?,
        val unpinnedPairingOnly: Boolean,
        val isServerRole: Boolean,
        @Volatile var established: Boolean = false,
        @Volatile var receivedPeerHandshakeBytes: Boolean = false,
        val handshakeWaiter: CompletableDeferred<Boolean> = CompletableDeferred(),
        val linkedWaiters: MutableList<CompletableDeferred<Boolean>> = mutableListOf(),
        val createdAtMs: Long = System.currentTimeMillis()
    )

    private fun completeTunnelWaiters(entry: PeerTunnelEntry, ok: Boolean) {
        if (!entry.handshakeWaiter.isCompleted) {
            entry.handshakeWaiter.complete(ok)
        }
        synchronized(entry.linkedWaiters) {
            for (w in entry.linkedWaiters) {
                if (!w.isCompleted) w.complete(ok)
            }
            entry.linkedWaiters.clear()
        }
    }

    private data class IncomingRelayFileState(
        val transferId: String,
        val sourceId: String,
        val kind: String,
        val fileName: String,
        val mimeType: String,
        val totalSize: Long,
        val expectedSha256: String,
        val partFile: File,
        val outStream: BufferedOutputStream,
        val digest: MessageDigest,
        val meta: Map<String, Any?>,
        var expectedSeq: Int = 0,
        var bytesWritten: Long = 0L
    )

    private var webSocket: WebSocket? = null
    private val peerTunnels = ConcurrentHashMap<String, PeerTunnelEntry>()
    private val incomingFileTransfers = ConcurrentHashMap<String, IncomingRelayFileState>()
    private val cancelledTransfers = ConcurrentHashMap.newKeySet<String>()
    private val pendingFileAcks = ConcurrentHashMap<String, CompletableDeferred<Map<String, Any?>>>()

    private val _reachabilityState = MutableStateFlow(ReachabilityState.UNREACHABLE_OFFLINE)
    val reachabilityState: StateFlow<ReachabilityState> = _reachabilityState.asStateFlow()

    private val _tunnelEstablished = MutableStateFlow(false)
    val tunnelEstablished: StateFlow<Boolean> = _tunnelEstablished.asStateFlow()

    private val _establishedPeers = MutableStateFlow<Set<String>>(emptySet())
    val establishedPeers: StateFlow<Set<String>> = _establishedPeers.asStateFlow()

    @Volatile
    private var currentHubToken: String = hubToken
    @Volatile
    private var currentNetworkId: String = networkId
    @Volatile
    private var currentNetworkIds: List<String> = networkIds
    @Volatile
    private var currentPeerSnowIds: List<String> = peerSnowIds
    @Volatile
    private var currentFederatedNetworkIds: List<String> = federatedNetworkIds
    @Volatile
    private var currentHeadDeviceId: String = headDeviceId
    @Volatile
    private var currentHeadSnowId: String = headSnowId
    @Volatile
    private var currentHeadDeviceName: String = headDeviceName
    @Volatile
    private var currentIsNetworkHead: Boolean = isNetworkHead
    @Volatile
    private var hubNetworkIds: List<String> = emptyList()
    @Volatile
    private var hubPeerSnowIds: List<String> = emptyList()
    @Volatile
    private var hubFederatedNetworkIds: List<String> = emptyList()

    private val routingUpdateLock = Any()
    @Volatile
    private var pendingRoutingWaiter: CompletableDeferred<Boolean>? = null
    @Volatile
    private var pendingRoutingToken: String = ""
    @Volatile
    private var pendingRoutingNetworkId: String = ""
    @Volatile
    private var pendingRoutingNetworkIds: List<String> = emptyList()
    @Volatile
    private var pendingRoutingPeerSnowIds: List<String> = emptyList()
    @Volatile
    private var pendingRoutingFederatedNetworkIds: List<String> = emptyList()

    @Volatile
    var lastErrorMessage: String? = null
        private set

    var requestDispatcher: (suspend (action: String, data: Map<String, Any?>?) -> Pair<Map<String, Any?>?, SnowError?>)? = null
    var requestDispatcherWithSource: (suspend (sourceId: String, action: String, data: Map<String, Any?>?) -> Pair<Map<String, Any?>?, SnowError?>)? = null
    var pairingRequestDispatcher: (suspend (action: String, data: Map<String, Any?>?, sourcePeerId: String) -> Pair<Map<String, Any?>?, SnowError?>)? = null
    var standbyPairingAllowedProvider: (() -> Boolean)? = null
    var mediaFrameHandler: ((sourceId: String, meta: Map<String, Any?>, jpegBytes: ByteArray) -> Unit)? = null
    var fileReceiveValidator: ((sourceId: String, meta: Map<String, Any?>) -> Boolean)? = null
    var fileReceiveHandler: (suspend (sourceId: String, meta: Map<String, Any?>, stagedFile: File) -> Map<String, Any?>)? = null
    var fileProgressHandler: ((sourceId: String, transferId: String, offset: Long, totalSize: Long) -> Unit)? = null
    var hubTokenRefresher: (suspend () -> HubSessionAuthMaterial?)? = null
    var cacheStagingDir: File? = null
    var onTunnelEstablished: (() -> Unit)? = null
    var onTunnelFailed: ((String) -> Unit)? = null
    var webSocketFactory: ((Request, WebSocketListener) -> WebSocket)? = null
    private val pendingRequests = ConcurrentHashMap<String, (SnowMessage) -> Unit>()

    fun isSessionAndTunnelVerified(): Boolean =
        _reachabilityState.value == ReachabilityState.ONLINE_RELAYED &&
            (_tunnelEstablished.value || peerTunnels.values.any { it.established })

    fun isPeerTunnelEstablished(peerId: String): Boolean {
        val clean = peerId.trim()
        if (clean.isEmpty()) return false
        val entry = peerTunnels[clean] ?: peerTunnels.entries.firstOrNull {
            it.key.equals(clean, ignoreCase = true)
        }?.value
        return entry?.established == true && entry.tunnel.handshakeDone &&
            _reachabilityState.value == ReachabilityState.ONLINE_RELAYED
    }

    fun listEstablishedPeers(): List<String> =
        peerTunnels.values.filter { it.established && it.tunnel.handshakeDone }.map { it.peerId }

    @Volatile
    private var shouldReconnect = false
    private var reconnectAttempts = 0
    private var reconnectJob: Job? = null
    private var heartbeatJob: Job? = null

    val isServer: Boolean = !isClientMode

    internal fun resolveExpectedPeerFingerprint(peerId: String = targetPeerId): String? {
        val cleanPeer = peerId.trim()
        if (cleanPeer.isBlank()) return null
        if (cleanPeer.equals(targetPeerId, ignoreCase = true)) {
            val explicit = expectedPeerFingerprint?.replace(":", "")?.replace(" ", "")?.trim()?.takeIf { it.isNotBlank() }
            if (explicit != null) return explicit
        }
        val storage = certPinStorage ?: return null
        val perDevice = storage.getPinnedFingerprintForDevice(cleanPeer)
            ?.replace(":", "")?.replace(" ", "")?.trim()?.takeIf { it.isNotBlank() }
        if (perDevice != null) return perDevice
        return if (targetPeerId.isNotBlank() && cleanPeer.equals(targetPeerId, ignoreCase = true) && storage.listPinnedDeviceIds().isEmpty()) {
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

    private fun createPeerTunnelSslContext(
        pinnedFp: String?,
        allowUnpinnedPairing: Boolean,
        peerId: String
    ): SSLContext {
        val storage = certPinStorage
        val isExplicitTarget = targetPeerId.isNotBlank() && peerId.equals(targetPeerId, ignoreCase = true)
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
                override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
            }
            storage != null && isExplicitTarget ->
                SnowTrustManager(pinStorage = storage, targetDeviceIdProvider = { targetPeerId })
            isExplicitTarget -> object : javax.net.ssl.X509TrustManager {
                override fun checkClientTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out java.security.cert.X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = arrayOf()
            }
            else -> throw SecurityException("Peer '$peerId' is not pinned and standby pairing is inactive.")
        }
        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(keyManagers, arrayOf(trustManager), java.security.SecureRandom())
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

    private fun updateTunnelFlows() {
        val establishedSet = peerTunnels.values.filter { it.established && it.tunnel.handshakeDone }.map { it.peerId }.toSet()
        _establishedPeers.value = establishedSet
        _tunnelEstablished.value = establishedSet.isNotEmpty()
    }

    private fun getOrCreatePeerTunnelEntry(
        peerId: String,
        forceServerRole: Boolean? = null,
        allowStandbyOverride: Boolean? = null
    ): PeerTunnelEntry? {
        val cleanPeer = peerId.trim()
        if (cleanPeer.isEmpty()) return null
        peerTunnels[cleanPeer]?.let { return it }

        val isExplicitTarget = targetPeerId.isNotBlank() && cleanPeer.equals(targetPeerId, ignoreCase = true)
        val pinnedFp = resolveExpectedPeerFingerprint(cleanPeer)
        val allowStandby = allowStandbyOverride ?: (standbyPairingAllowedProvider?.invoke() == true)
        if (pinnedFp == null && !allowStandby && !isExplicitTarget) {
            return null
        }
        val isServerRole = forceServerRole ?: isTlsServerRole(deviceId, cleanPeer)
        val sslCtx = createPeerTunnelSslContext(
            pinnedFp = pinnedFp,
            allowUnpinnedPairing = (pinnedFp == null && allowStandby),
            peerId = cleanPeer
        )
        val created = PeerTunnelEntry(
            peerId = cleanPeer,
            tunnel = E2eRelayTunnel(
                sslContext = sslCtx,
                isServer = isServerRole,
                expectedPeerFingerprint = pinnedFp
            ),
            pinnedFingerprint = pinnedFp,
            unpinnedPairingOnly = (pinnedFp == null),
            isServerRole = isServerRole
        )
        val race = peerTunnels.putIfAbsent(cleanPeer, created)
        return race ?: created
    }

    suspend fun ensurePeerTunnel(peerId: String, timeoutMs: Long = 10_000L): Boolean {
        val cleanPeer = peerId.trim()
        if (cleanPeer.isEmpty()) return false
        val ws = webSocket ?: return false
        if (_reachabilityState.value != ReachabilityState.ONLINE_RELAYED) return false

        val existing = peerTunnels[cleanPeer]
        if (existing != null && existing.established && existing.tunnel.handshakeDone) {
            return true
        }
        val entry = try {
            getOrCreatePeerTunnelEntry(cleanPeer)
        } catch (e: Exception) {
            lastErrorMessage = "Cannot initialize E2E tunnel for [$cleanPeer]: ${e.message}"
            SafeLog.w(TAG, "Cannot initialize E2E tunnel for [$cleanPeer]: ${e.message}")
            return false
        } ?: run {
            lastErrorMessage = "No pinned fingerprint for [$cleanPeer]"
            return false
        }

        if (entry.established && entry.tunnel.handshakeDone) {
            return true
        }
        try {
            if (!entry.isServerRole) {
                val (done, outBytes) = entry.tunnel.driveHandshake()
                if (outBytes.isNotEmpty()) {
                    sendRelayFrame(ws, cleanPeer, outBytes)
                }
                if (done) {
                    entry.established = true
                    completeTunnelWaiters(entry, true)
                    updateTunnelFlows()
                    return true
                }
            } else {
                sendRelayFrame(ws, cleanPeer, TUNNEL_INIT_SIGNAL)
            }
        } catch (e: Exception) {
            lastErrorMessage = "E2E handshake init failed for [$cleanPeer]: ${e.javaClass.simpleName}: ${e.message}"
            SafeLog.w(TAG, "E2E handshake initiation failed for [$cleanPeer]: ${e.message}")
            peerTunnels.remove(cleanPeer, entry)
            completeTunnelWaiters(entry, false)
            updateTunnelFlows()
            return false
        }

        val ok = withTimeoutOrNull(timeoutMs.coerceAtLeast(500L)) {
            entry.handshakeWaiter.await()
        } == true
        if (!ok && (!entry.established || !entry.tunnel.handshakeDone)) {
            peerTunnels.remove(cleanPeer, entry)
            updateTunnelFlows()
        }
        return ok
    }

    fun confirmedHubNetworkIds(): List<String> = hubNetworkIds

    fun confirmedHubPeerSnowIds(): List<String> = hubPeerSnowIds

    @JvmOverloads
    fun needsRoutingRefresh(
        desiredNetworkIds: List<String>,
        desiredPeerSnowIds: List<String>,
        desiredFederatedNetworkIds: List<String> = currentFederatedNetworkIds
    ): Boolean {
        val cleanSelfSnow = snowId.trim().uppercase()
        val desiredNets = desiredNetworkIds.map { it.trim().uppercase() }.filter { it.isNotEmpty() }.toSet()
        val desiredPeers = desiredPeerSnowIds.map { it.trim().uppercase() }.filter { it.isNotEmpty() && it != cleanSelfSnow }.toSet()
        val desiredFeds = desiredFederatedNetworkIds.map { it.trim().uppercase() }.filter { it.isNotEmpty() }.toSet()
        val confirmedNets = hubNetworkIds.map { it.trim().uppercase() }.filter { it.isNotEmpty() }.toSet()
        val confirmedPeers = hubPeerSnowIds.map { it.trim().uppercase() }.filter { it.isNotEmpty() && it != cleanSelfSnow }.toSet()
        val confirmedFeds = hubFederatedNetworkIds.map { it.trim().uppercase() }.filter { it.isNotEmpty() }.toSet()
        return desiredNets != confirmedNets || desiredPeers != confirmedPeers || desiredFeds != confirmedFeds
    }

    @JvmOverloads
    fun updateRoutingContext(
        networkId: String,
        networkIds: List<String>,
        peerSnowIds: List<String>,
        federatedNetworkIds: List<String> = currentFederatedNetworkIds,
        headDeviceId: String = currentHeadDeviceId,
        headSnowId: String = currentHeadSnowId,
        headDeviceName: String = currentHeadDeviceName,
        isNetworkHead: Boolean = currentIsNetworkHead
    ) {
        currentNetworkId = networkId
        currentNetworkIds = networkIds
        currentPeerSnowIds = peerSnowIds
        currentFederatedNetworkIds = federatedNetworkIds
        currentHeadDeviceId = headDeviceId
        currentHeadSnowId = headSnowId
        currentHeadDeviceName = headDeviceName
        currentIsNetworkHead = isNetworkHead
    }

    @JvmOverloads
    suspend fun refreshRoutingOnHub(
        hubToken: String,
        networkId: String?,
        networkIds: List<String>,
        peerSnowIds: List<String>,
        timeoutMs: Long = 8_000L,
        federatedNetworkIds: List<String> = currentFederatedNetworkIds,
        headDeviceId: String = currentHeadDeviceId,
        headSnowId: String = currentHeadSnowId,
        headDeviceName: String = currentHeadDeviceName,
        isNetworkHead: Boolean = currentIsNetworkHead
    ): Boolean {
        val cleanNet = networkId?.trim()?.uppercase().orEmpty()
        val cleanNets = org.snow.security.DeviceKeyIdentity.normalizeNetworkIds(networkIds, primaryNetworkId = cleanNet)
        val cleanPeers = org.snow.security.DeviceKeyIdentity.normalizePeerSnowIds(peerSnowIds, selfSnowId = snowId)
        val cleanFeds = org.snow.security.DeviceKeyIdentity.normalizeFederatedNetworkIds(federatedNetworkIds)
        val cleanToken = hubToken.trim()

        val ws = webSocket
        if (ws == null || _reachabilityState.value != ReachabilityState.ONLINE_RELAYED) {
            if (cleanToken.isNotEmpty()) currentHubToken = cleanToken
            if (cleanNet.isNotEmpty()) currentNetworkId = cleanNet
            currentNetworkIds = cleanNets
            currentPeerSnowIds = cleanPeers
            currentFederatedNetworkIds = cleanFeds
            currentHeadDeviceId = headDeviceId
            currentHeadSnowId = headSnowId
            currentHeadDeviceName = headDeviceName
            currentIsNetworkHead = isNetworkHead
            return false
        }

        val waiter = CompletableDeferred<Boolean>()
        synchronized(routingUpdateLock) {
            pendingRoutingWaiter?.complete(false)
            pendingRoutingWaiter = waiter
            pendingRoutingToken = cleanToken
            pendingRoutingNetworkId = cleanNet
            pendingRoutingNetworkIds = cleanNets
            pendingRoutingPeerSnowIds = cleanPeers
            pendingRoutingFederatedNetworkIds = cleanFeds
        }

        val sent = try {
            val frame = JSONObject().apply {
                put("type", "update_routing")
                if (cleanToken.isNotEmpty()) put("hub_token", cleanToken)
                if (cleanNet.isNotEmpty()) put("network_id", cleanNet)
                put("network_ids", JSONArray(cleanNets))
                put("peer_snow_ids", JSONArray(cleanPeers))
                put("federated_network_ids", JSONArray(cleanFeds))
                if (headDeviceId.isNotBlank()) put("head_device_id", headDeviceId.trim())
                if (headSnowId.isNotBlank()) put("head_snow_id", headSnowId.trim().uppercase())
                if (headDeviceName.isNotBlank()) put("head_device_name", headDeviceName.trim())
                put("is_network_head", isNetworkHead)
            }
            ws.send(frame.toString())
        } catch (e: Exception) {
            SafeLog.w(TAG, "Failed sending update_routing frame: ${e.message}")
            false
        }
        if (!sent) {
            synchronized(routingUpdateLock) {
                if (pendingRoutingWaiter === waiter) pendingRoutingWaiter = null
            }
            return false
        }

        val ok = withTimeoutOrNull(timeoutMs.coerceAtLeast(250L)) {
            waiter.await()
        } ?: false
        if (!ok) {
            synchronized(routingUpdateLock) {
                if (pendingRoutingWaiter === waiter) pendingRoutingWaiter = null
            }
        }
        return ok
    }

    fun connect() {
        val curState = _reachabilityState.value
        if (curState == ReachabilityState.ONLINE_RELAYED &&
            (targetPeerId.isBlank() || isPeerTunnelEstablished(targetPeerId))
        ) {
            return
        }

        shouldReconnect = true
        reconnectJob?.cancel()
        cancelHeartbeat()
        _tunnelEstablished.value = false
        _establishedPeers.value = emptySet()
        lastErrorMessage = null

        try {
            webSocket?.close(1000, "Reconnecting")
        } catch (_: Exception) {}
        webSocket = null
        peerTunnels.clear()

        _reachabilityState.value = ReachabilityState.CONNECTED_SESSION

        try {
            if (targetPeerId.isNotBlank()) {
                val isRoleServer = !isClientMode
                getOrCreatePeerTunnelEntry(targetPeerId, forceServerRole = isRoleServer)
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
            _establishedPeers.value = emptySet()
            _reachabilityState.value = ReachabilityState.UNREACHABLE_OFFLINE
            onTunnelFailed?.invoke(msg)
            scheduleReconnect(refreshAuthFirst = false)
        }
    }

    private fun clearAllPeerTunnelsAndPending(reason: String) {
        for (peerKey in peerTunnels.keys.toList()) {
            peerTunnels.remove(peerKey)?.let { entry ->
                entry.established = false
                completeTunnelWaiters(entry, false)
            }
        }
        for (corrId in pendingRequests.keys.toList()) {
            val cb = pendingRequests.remove(corrId) ?: continue
            try {
                cb.invoke(
                    SnowMessage.createError(
                        code = ErrorCode.INTERNAL_ERROR,
                        message = reason,
                        correlationId = corrId
                    )
                )
            } catch (_: Exception) {}
        }
        updateTunnelFlows()
        hubNetworkIds = emptyList()
        hubPeerSnowIds = emptyList()
        synchronized(routingUpdateLock) {
            pendingRoutingWaiter?.complete(false)
            pendingRoutingWaiter = null
        }
        _reachabilityState.value = ReachabilityState.UNREACHABLE_OFFLINE
    }

    fun disconnect() {
        shouldReconnect = false
        reconnectJob?.cancel()
        cancelHeartbeat()
        try {
            webSocket?.close(1000, "Normal disconnect")
        } catch (_: Exception) {}
        webSocket = null
        clearAllPeerTunnelsAndPending("Relay disconnected")
        cleanupAllIncomingTransfers()
    }

    /**
     * Triggered when OS network connectivity returns: immediately nudges an existing
     * `ONLINE_RELAYED` socket with a keepalive ping, or triggers immediate reconnect if dropped.
     */
    fun nudgeKeepaliveOrReconnect() {
        val ws = webSocket
        val state = _reachabilityState.value
        if (ws == null || state == ReachabilityState.UNREACHABLE_OFFLINE) {
            if (shouldReconnect || state == ReachabilityState.UNREACHABLE_OFFLINE) {
                reconnectJob?.cancel()
                reconnectJob = null
                reconnectAttempts = 0
                connect()
            }
            return
        }
        if (state == ReachabilityState.ONLINE_RELAYED) {
            val ok = try {
                ws.send(
                    JSONObject().apply {
                        put("type", "ping")
                        put("time", System.currentTimeMillis())
                    }.toString()
                )
            } catch (_: Exception) {
                false
            }
            if (!ok) {
                SafeLog.w(TAG, "Relay keepalive ping failed on network available; reconnecting immediately.")
                reconnectJob?.cancel()
                reconnectJob = null
                reconnectAttempts = 0
                _reachabilityState.value = ReachabilityState.UNREACHABLE_OFFLINE
                connect()
            }
        }
    }

    private fun cleanupAllIncomingTransfers() {
        for (key in incomingFileTransfers.keys().toList()) {
            val st = incomingFileTransfers.remove(key) ?: continue
            try { st.outStream.close() } catch (_: Exception) {}
            try { st.partFile.delete() } catch (_: Exception) {}
        }
        for (tid in pendingFileAcks.keys().toList()) {
            pendingFileAcks.remove(tid)?.complete(
                mapOf("success" to false, "status" to "DISCONNECTED", "error" to "Relay disconnected.")
            )
        }
    }

    fun cancelTransfer(transferId: String) {
        val clean = transferId.trim()
        if (clean.isEmpty()) return
        if (cancelledTransfers.size >= 512) cancelledTransfers.clear()
        cancelledTransfers.add(clean)
        for (key in incomingFileTransfers.keys().toList()) {
            if (key.endsWith(":$clean")) {
                incomingFileTransfers.remove(key)?.let { st ->
                    try { st.outStream.close() } catch (_: Exception) {}
                    try { st.partFile.delete() } catch (_: Exception) {}
                }
            }
        }
        pendingFileAcks.remove(clean)?.complete(
            mapOf("success" to false, "status" to "CANCELLED", "error" to "Transfer cancelled.")
        )
    }

    @Synchronized
    private fun scheduleReconnect(refreshAuthFirst: Boolean = false) {
        if (!shouldReconnect) return
        if (reconnectJob?.isActive == true) return
        val backoffSchedule = BackoffPolicy.STAGE6C_BATTERY_SCHEDULE_MS
        val backoffMs = if (refreshAuthFirst) 400L else backoffSchedule[minOf(reconnectAttempts, backoffSchedule.lastIndex)]
        reconnectAttempts++
        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            SafeLog.i(TAG, "Scheduling relay reconnect in ${backoffMs}ms (attempt $reconnectAttempts)...")
            delay(backoffMs)
            if (!shouldReconnect) return@launch
            val refresher = hubTokenRefresher
            if (refresher != null && bootstrapToken.isBlank() && ticket.isBlank()) {
                try {
                    val refreshed = refresher.invoke()
                    if (refreshed != null && refreshed.hubToken.isNotBlank()) {
                        currentHubToken = refreshed.hubToken
                        if (refreshed.networkId.isNotBlank() || currentNetworkIds.isEmpty()) {
                            currentNetworkId = refreshed.networkId
                        }
                        if (refreshed.networkIds.isNotEmpty()) {
                            currentNetworkIds = refreshed.networkIds
                        }
                        if (refreshed.peerSnowIds.isNotEmpty()) {
                            currentPeerSnowIds = refreshed.peerSnowIds
                        }
                        if (refreshed.federatedNetworkIds.isNotEmpty() || currentFederatedNetworkIds.isNotEmpty()) {
                            currentFederatedNetworkIds = refreshed.federatedNetworkIds
                        }
                        if (refreshed.headDeviceId.isNotBlank()) currentHeadDeviceId = refreshed.headDeviceId
                        if (refreshed.headSnowId.isNotBlank()) currentHeadSnowId = refreshed.headSnowId
                        if (refreshed.headDeviceName.isNotBlank()) currentHeadDeviceName = refreshed.headDeviceName
                        currentIsNetworkHead = refreshed.isNetworkHead
                    }
                } catch (e: Exception) {
                    SafeLog.w(TAG, "Relay hub token refresh failed: ${e.message}")
                }
            }
            connect()
        }
    }

    fun sendRequest(
        action: String,
        data: Map<String, Any?>,
        onResponse: (SnowMessage) -> Unit
    ): Boolean = sendRequest(
        targetPeerId = this.targetPeerId,
        action = action,
        data = data,
        onResponse = onResponse
    )

    fun sendRequest(
        targetPeerId: String,
        action: String,
        data: Map<String, Any?>,
        onResponse: (SnowMessage) -> Unit
    ): Boolean {
        val cleanTarget = targetPeerId.trim().ifBlank { this.targetPeerId.trim() }
        val req = SnowMessage.createRequest(action = action, data = data)
        pendingRequests[req.id] = onResponse
        if (cleanTarget.isNotEmpty() && isPeerTunnelEstablished(cleanTarget)) {
            val ok = sendRelayMessage(req, targetOverride = cleanTarget)
            if (!ok) {
                pendingRequests.remove(req.id)
            }
            return ok
        }
        scope.launch {
            val ready = cleanTarget.isNotEmpty() && ensurePeerTunnel(cleanTarget, timeoutMs = 10_000L)
            val sent = if (ready) sendRelayMessage(req, targetOverride = cleanTarget) else false
            if (!sent) {
                pendingRequests.remove(req.id)?.invoke(
                    SnowMessage.createError(
                        code = ErrorCode.DEVICE_NOT_FOUND,
                        message = "Relay E2E tunnel unavailable for peer '$cleanTarget'.",
                        correlationId = req.id
                    )
                )
            }
        }
        return true
    }

    suspend fun sendRequestAwait(
        targetPeerId: String,
        action: String,
        data: Map<String, Any?>,
        timeoutMs: Long = 30_000L
    ): SnowMessage? {
        val cleanTarget = targetPeerId.trim().ifBlank { this.targetPeerId.trim() }
        if (cleanTarget.isEmpty()) return null
        if (!ensurePeerTunnel(cleanTarget, timeoutMs = 10_000L)) return null
        val def = CompletableDeferred<SnowMessage>()
        val ok = sendRequest(cleanTarget, action, data) { resp ->
            if (!def.isCompleted) def.complete(resp)
        }
        if (!ok) return null
        return withTimeoutOrNull(timeoutMs.coerceAtLeast(1_000L)) { def.await() }
    }

    @JvmOverloads
    fun sendRelayMessage(
        message: SnowMessage,
        targetOverride: String = targetPeerId,
        tunnelOverride: E2eRelayTunnel? = null
    ): Boolean {
        val cleanTarget = targetOverride.trim()
        val tun = tunnelOverride ?: peerTunnels[cleanTarget]?.tunnel
            ?: peerTunnels.entries.firstOrNull { it.key.equals(cleanTarget, ignoreCase = true) }?.value?.tunnel
            ?: return false
        val ws = webSocket ?: return false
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

    fun sendScreenFrame(meta: Map<String, Any?>, jpegBytes: ByteArray): Boolean =
        sendScreenFrame(targetPeerId = targetPeerId, meta = meta, jpegBytes = jpegBytes)

    fun sendScreenFrame(targetPeerId: String, meta: Map<String, Any?>, jpegBytes: ByteArray): Boolean {
        val cleanTarget = targetPeerId.trim()
        if (cleanTarget.isEmpty() || jpegBytes.isEmpty() || jpegBytes.size > MAX_RELAY_MEDIA_FRAME_BYTES) return false
        val tun = peerTunnels[cleanTarget]?.tunnel
            ?: peerTunnels.entries.firstOrNull { it.key.equals(cleanTarget, ignoreCase = true) }?.value?.tunnel
            ?: return false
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
                put("target", cleanTarget)
                put("payload_b64", payloadB64)
            }
            ws.send(frame.toString())
        } catch (e: Exception) {
            SafeLog.w(TAG, "Error sending E2E screen frame to [$cleanTarget]: ${e.message}")
            false
        }
    }

    suspend fun sendFileViaRelay(
        targetPeerId: String,
        sourceFile: File,
        transferId: String = UUID.randomUUID().toString().replace("-", ""),
        kind: String = "file",
        fileName: String = sourceFile.name,
        mimeType: String = "application/octet-stream",
        sha256: String? = null,
        itemId: String = "",
        extraMeta: Map<String, Any?> = emptyMap(),
        waitAck: Boolean = true,
        ackTimeoutMs: Long = 60_000L,
        progressCb: ((Long, Long) -> Unit)? = null,
        cancelCheck: (() -> Boolean)? = null
    ): Map<String, Any?> = withContext(Dispatchers.IO) {
        if (!sourceFile.isFile) {
            return@withContext mapOf("success" to false, "status" to "FILE_NOT_FOUND", "error" to "Source file missing.")
        }
        val totalSize = sourceFile.length()
        val cleanSha = if (!sha256.isNullOrBlank() && sha256.trim().length == 64) {
            sha256.trim().lowercase()
        } else {
            val md = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(MAX_RELAY_CHUNK_BYTES)
            BufferedInputStream(FileInputStream(sourceFile)).use { ins ->
                while (true) {
                    val r = ins.read(buf)
                    if (r <= 0) break
                    md.update(buf, 0, r)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        }
        sendStreamViaRelay(
            targetPeerId = targetPeerId,
            streamOpener = { FileInputStream(sourceFile) },
            totalSize = totalSize,
            transferId = transferId,
            kind = kind,
            fileName = fileName,
            mimeType = mimeType,
            sha256 = cleanSha,
            itemId = itemId,
            extraMeta = extraMeta,
            waitAck = waitAck,
            ackTimeoutMs = ackTimeoutMs,
            progressCb = progressCb,
            cancelCheck = cancelCheck
        )
    }

    suspend fun sendStreamViaRelay(
        targetPeerId: String,
        streamOpener: () -> InputStream,
        totalSize: Long,
        transferId: String = UUID.randomUUID().toString().replace("-", ""),
        kind: String = "file",
        fileName: String,
        mimeType: String = "application/octet-stream",
        sha256: String,
        itemId: String = "",
        extraMeta: Map<String, Any?> = emptyMap(),
        waitAck: Boolean = true,
        ackTimeoutMs: Long = 60_000L,
        progressCb: ((Long, Long) -> Unit)? = null,
        cancelCheck: (() -> Boolean)? = null
    ): Map<String, Any?> = withContext(Dispatchers.IO) {
        if (totalSize < 0L || totalSize > MAX_RELAY_TRANSFER_BYTES) {
            return@withContext mapOf(
                "success" to false,
                "status" to "RELAY_QUOTA_EXCEEDED",
                "max_relay_bytes" to MAX_RELAY_TRANSFER_BYTES,
                "error" to "File exceeds the 100 MiB Remote Relay transfer cap. Connect via USB, Hotspot, or Wi-Fi LAN."
            )
        }
        val cleanTarget = targetPeerId.trim().ifBlank { this@RelayClient.targetPeerId.trim() }
        if (cleanTarget.isEmpty() || !ensurePeerTunnel(cleanTarget, timeoutMs = 10_000L)) {
            return@withContext mapOf("success" to false, "status" to "TUNNEL_UNAVAILABLE", "error" to "Relay E2E tunnel unavailable for '$cleanTarget'.")
        }
        val cleanName = File(fileName.trim().ifEmpty { "relay_${transferId.take(8)}.bin" }).name
        val cleanSha = sha256.trim().lowercase()
        val ackDef = if (waitAck) CompletableDeferred<Map<String, Any?>>().also { pendingFileAcks[transferId] = it } else null
        cancelledTransfers.remove(transferId)

        var seq = 0
        var offset = 0L
        try {
            val chunkBuf = ByteArray(MAX_RELAY_CHUNK_BYTES)
            streamOpener().use { rawIn ->
                val ins = BufferedInputStream(rawIn, MAX_RELAY_CHUNK_BYTES)
                while (true) {
                    if (cancelledTransfers.contains(transferId) || cancelCheck?.invoke() == true) {
                        val cancelHdr = JSONObject().apply {
                            put("transfer_id", transferId)
                            put("kind", kind)
                            put("file_name", cleanName)
                            put("cancelled", true)
                            put("eof", true)
                            put("is_last", true)
                        }.toString().toByteArray(Charsets.UTF_8)
                        val plain = FILE_CHUNK_MAGIC + cancelHdr + byteArrayOf(0)
                        val tunCur = peerTunnels[cleanTarget]?.tunnel
                        val wsCur = webSocket
                        if (tunCur != null && tunCur.handshakeDone && wsCur != null) {
                            sendRelayFrame(wsCur, cleanTarget, tunCur.encryptApplicationData(plain))
                        }
                        return@withContext mapOf("success" to false, "status" to "CANCELLED", "transfer_id" to transferId, "error" to "Transfer cancelled.")
                    }

                    val readBytes = ins.read(chunkBuf)
                    val payloadSlice: ByteArray
                    val isLast: Boolean
                    if (readBytes <= 0) {
                        if (seq == 0) {
                            payloadSlice = ByteArray(0)
                            isLast = true
                        } else {
                            break
                        }
                    } else {
                        payloadSlice = chunkBuf.copyOf(readBytes)
                        isLast = (offset + readBytes) >= totalSize
                    }

                    val hdr = JSONObject().apply {
                        put("transfer_id", transferId)
                        put("kind", kind)
                        put("file_name", cleanName)
                        put("mime_type", mimeType)
                        put("seq", seq)
                        put("offset", offset)
                        put("total_size", totalSize)
                        put("sha256", cleanSha)
                        put("is_last", isLast)
                        put("eof", isLast)
                        if (itemId.isNotEmpty()) put("item_id", itemId)
                        extraMeta.forEach { (k, v) -> if (v != null && !has(k)) put(k, v) }
                    }
                    val hdrBytes = hdr.toString().toByteArray(Charsets.UTF_8)
                    val plaintext = ByteArray(FILE_CHUNK_MAGIC.size + hdrBytes.size + 1 + payloadSlice.size)
                    System.arraycopy(FILE_CHUNK_MAGIC, 0, plaintext, 0, FILE_CHUNK_MAGIC.size)
                    System.arraycopy(hdrBytes, 0, plaintext, FILE_CHUNK_MAGIC.size, hdrBytes.size)
                    plaintext[FILE_CHUNK_MAGIC.size + hdrBytes.size] = 0
                    if (payloadSlice.isNotEmpty()) {
                        System.arraycopy(payloadSlice, 0, plaintext, FILE_CHUNK_MAGIC.size + hdrBytes.size + 1, payloadSlice.size)
                    }

                    val entryCur = peerTunnels[cleanTarget]
                    val wsCur = webSocket
                    if (entryCur == null || !entryCur.tunnel.handshakeDone || wsCur == null ||
                        _reachabilityState.value != ReachabilityState.ONLINE_RELAYED
                    ) {
                        return@withContext mapOf("success" to false, "status" to "DISCONNECTED", "transfer_id" to transferId, "error" to "Relay disconnected during transfer.")
                    }
                    val encrypted = entryCur.tunnel.encryptApplicationData(plaintext)
                    sendRelayFrame(wsCur, cleanTarget, encrypted)

                    offset += payloadSlice.size
                    seq += 1
                    progressCb?.invoke(offset, totalSize)
                    yield()
                    if (isLast) break
                }
            }

            if (ackDef != null) {
                val ackRes = withTimeoutOrNull(ackTimeoutMs.coerceAtLeast(2_000L)) { ackDef.await() }
                    ?: return@withContext mapOf("success" to false, "status" to "REQUEST_TIMEOUT", "transfer_id" to transferId, "error" to "Timed out waiting for relay file acknowledgement.")
                if (ackRes["success"] != true) {
                    return@withContext mapOf(
                        "success" to false,
                        "status" to (ackRes["status"]?.toString() ?: "TRANSFER_FAILED"),
                        "transfer_id" to transferId,
                        "file_name" to cleanName,
                        "sha256" to cleanSha,
                        "error" to (ackRes["error"]?.toString() ?: "Peer rejected relay file transfer.")
                    )
                }
                return@withContext mapOf(
                    "success" to true,
                    "status" to "SUCCESS",
                    "transfer_id" to transferId,
                    "file_name" to cleanName,
                    "sha256" to cleanSha,
                    "size_bytes" to totalSize,
                    "saved_path" to ackRes["saved_path"],
                    "transport" to "remote_relay",
                    "transport_badge" to "Remote • Uses Data",
                    "route_badge" to "Remote • Uses Data",
                    "ack" to ackRes
                )
            }
            mapOf(
                "success" to true,
                "status" to "SUCCESS",
                "transfer_id" to transferId,
                "file_name" to cleanName,
                "sha256" to cleanSha,
                "size_bytes" to totalSize,
                "transport" to "remote_relay",
                "transport_badge" to "Remote • Uses Data",
                "route_badge" to "Remote • Uses Data"
            )
        } catch (e: Exception) {
            mapOf("success" to false, "status" to "TRANSFER_FAILED", "transfer_id" to transferId, "error" to (e.message ?: "Relay stream error"))
        } finally {
            pendingFileAcks.remove(transferId)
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
                hubToken = currentHubToken,
                networkId = currentNetworkId,
                snowId = snowId,
                networkIds = currentNetworkIds,
                peerSnowIds = currentPeerSnowIds,
                federatedNetworkIds = currentFederatedNetworkIds,
                headDeviceId = currentHeadDeviceId,
                headSnowId = currentHeadSnowId,
                headDeviceName = currentHeadDeviceName,
                isNetworkHead = if (currentHeadDeviceId.isNotBlank() || currentIsNetworkHead) currentIsNetworkHead else null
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
                            val parsedNets = mutableListOf<String>()
                            data.optJSONArray("network_ids")?.let { arr ->
                                for (i in 0 until arr.length()) {
                                    arr.optString(i).trim().uppercase().takeIf { it.isNotEmpty() }?.let { parsedNets.add(it) }
                                }
                            }
                            val ackPrimaryNet = data.optString("network_id").trim().uppercase()
                            if (ackPrimaryNet.isNotEmpty() && !parsedNets.contains(ackPrimaryNet)) {
                                parsedNets.add(ackPrimaryNet)
                            }
                            val cleanSelfSnow = snowId.trim().uppercase()
                            val parsedPeers = mutableListOf<String>()
                            data.optJSONArray("peer_snow_ids")?.let { arr ->
                                for (i in 0 until arr.length()) {
                                    val sid = arr.optString(i).trim().uppercase()
                                    if (sid.isNotEmpty() && sid != cleanSelfSnow) {
                                        parsedPeers.add(sid)
                                    }
                                }
                            }
                            val parsedFeds = mutableListOf<String>()
                            data.optJSONArray("federated_network_ids")?.let { arr ->
                                for (i in 0 until arr.length()) {
                                    arr.optString(i).trim().uppercase().takeIf { it.isNotEmpty() }?.let { parsedFeds.add(it) }
                                }
                            }
                            hubNetworkIds = parsedNets.distinct().sorted()
                            hubPeerSnowIds = parsedPeers.distinct().sorted()
                            hubFederatedNetworkIds = parsedFeds.distinct().sorted()
                            SafeLog.i(TAG, "Relay authenticated successfully as [$deviceId] (nets=${hubNetworkIds.size}, peers=${hubPeerSnowIds.size})")
                            _reachabilityState.value = ReachabilityState.ONLINE_RELAYED
                            startHeartbeat(webSocket)

                            if (targetPeerId.isNotBlank()) {
                                val entry = peerTunnels[targetPeerId]
                                if (entry != null) {
                                    if (!entry.isServerRole) {
                                        val (_, outBytes) = entry.tunnel.driveHandshake()
                                        if (outBytes.isNotEmpty()) {
                                            sendRelayFrame(webSocket, targetPeerId, outBytes)
                                        }
                                    } else {
                                        sendRelayFrame(webSocket, targetPeerId, TUNNEL_INIT_SIGNAL)
                                    }
                                }
                            }
                        } else {
                            cancelHeartbeat()
                            val err = data.optString("error").ifBlank { "Relay hello authentication failed" }
                            lastErrorMessage = err
                            SafeLog.w(TAG, "Relay hello authentication failed: $err")
                            _tunnelEstablished.value = false
                            _establishedPeers.value = emptySet()
                            _reachabilityState.value = ReachabilityState.UNREACHABLE_OFFLINE
                            onTunnelFailed?.invoke(err)
                            scheduleReconnect(refreshAuthFirst = true)
                        }
                    }
                    "routing_updated" -> {
                        val success = data.optBoolean("success", false)
                        val waiterToComplete: CompletableDeferred<Boolean>?
                        synchronized(routingUpdateLock) {
                            waiterToComplete = pendingRoutingWaiter
                            pendingRoutingWaiter = null
                            if (success) {
                                val parsedNets = mutableListOf<String>()
                                data.optJSONArray("network_ids")?.let { arr ->
                                    for (i in 0 until arr.length()) {
                                        arr.optString(i).trim().uppercase().takeIf { it.isNotEmpty() }?.let { parsedNets.add(it) }
                                    }
                                }
                                val ackPrimaryNet = data.optString("network_id").trim().uppercase()
                                if (ackPrimaryNet.isNotEmpty() && !parsedNets.contains(ackPrimaryNet)) {
                                    parsedNets.add(ackPrimaryNet)
                                }
                                val cleanSelfSnow = snowId.trim().uppercase()
                                val parsedPeers = mutableListOf<String>()
                                data.optJSONArray("peer_snow_ids")?.let { arr ->
                                    for (i in 0 until arr.length()) {
                                        val sid = arr.optString(i).trim().uppercase()
                                        if (sid.isNotEmpty() && sid != cleanSelfSnow) {
                                            parsedPeers.add(sid)
                                        }
                                    }
                                }
                                val confirmedNets = if (data.has("network_ids") || ackPrimaryNet.isNotEmpty()) {
                                    parsedNets.distinct().sorted()
                                } else {
                                    pendingRoutingNetworkIds
                                }
                                val confirmedPeers = if (data.has("peer_snow_ids")) {
                                    parsedPeers.distinct().sorted()
                                } else {
                                    pendingRoutingPeerSnowIds
                                }
                                val parsedFeds = mutableListOf<String>()
                                data.optJSONArray("federated_network_ids")?.let { arr ->
                                    for (i in 0 until arr.length()) {
                                        arr.optString(i).trim().uppercase().takeIf { it.isNotEmpty() }?.let { parsedFeds.add(it) }
                                    }
                                }
                                val confirmedFeds = if (data.has("federated_network_ids")) {
                                    parsedFeds.distinct().sorted()
                                } else {
                                    pendingRoutingFederatedNetworkIds
                                }
                                if (pendingRoutingToken.isNotEmpty()) {
                                    currentHubToken = pendingRoutingToken
                                }
                                val nextNet = ackPrimaryNet.ifEmpty { pendingRoutingNetworkId }
                                if (nextNet.isNotEmpty()) {
                                    currentNetworkId = nextNet
                                }
                                currentNetworkIds = confirmedNets
                                currentPeerSnowIds = confirmedPeers
                                currentFederatedNetworkIds = confirmedFeds
                                hubNetworkIds = confirmedNets
                                hubPeerSnowIds = confirmedPeers
                                hubFederatedNetworkIds = confirmedFeds
                            } else {
                                val err = data.optString("error").ifBlank { "Relay routing update failed" }
                                lastErrorMessage = err
                                SafeLog.w(TAG, "Relay routing_updated failed: $err")
                            }
                        }
                        waiterToComplete?.complete(success)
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
                        val target = data.optString("target")
                        val msg = data.optString("message").ifBlank { errCode.ifBlank { "Relay error" } }
                        lastErrorMessage = msg
                        SafeLog.w(TAG, "Relay reported error: $msg ($errCode) target=$target")
                        if (target.isNotBlank()) {
                            peerTunnels.remove(target)?.let { ent ->
                                ent.established = false
                                completeTunnelWaiters(ent, false)
                            }
                            updateTunnelFlows()
                        } else if (!isSessionAndTunnelVerified() ||
                            errCode in setOf("AUTH_FAILED", "FORBIDDEN", "UNAUTHORIZED")
                        ) {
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
            clearAllPeerTunnelsAndPending(msg)
            cleanupAllIncomingTransfers()
            onTunnelFailed?.invoke(msg)
            scheduleReconnect(refreshAuthFirst = false)
        }

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            SafeLog.i(TAG, "Relay WebSocket closing: code=$code, reason=$reason")
            try {
                webSocket.close(code, reason)
            } catch (_: Exception) {}
        }

        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
            SafeLog.i(TAG, "Relay WebSocket closed: code=$code, reason=$reason")
            cancelHeartbeat()
            val closeMsg = reason.ifBlank { "Relay WebSocket closed (code=$code)" }
            clearAllPeerTunnelsAndPending(closeMsg)
            cleanupAllIncomingTransfers()
            if (code != 1000) {
                val msg = reason.ifBlank { "Relay WebSocket closed unexpectedly (code=$code)" }
                lastErrorMessage = msg
                onTunnelFailed?.invoke(msg)
                scheduleReconnect(refreshAuthFirst = (code == 4001 || code == 4003))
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

    private fun sendFileAck(targetId: String, tunnel: E2eRelayTunnel, payload: Map<String, Any?>) {
        val ackMsg = SnowMessage.createRequest(action = "relay_file_ack", data = payload)
        sendRelayMessage(ackMsg, targetOverride = targetId, tunnelOverride = tunnel)
    }

    private fun handleDecryptedFileChunk(source: String, decrypted: ByteArray, replyTunnel: E2eRelayTunnel) {
        var sepIdx = -1
        for (i in FILE_CHUNK_MAGIC.size until decrypted.size) {
            if (decrypted[i] == 0.toByte()) {
                sepIdx = i
                break
            }
        }
        if (sepIdx <= FILE_CHUNK_MAGIC.size) return
        val hdrStr = String(decrypted, FILE_CHUNK_MAGIC.size, sepIdx - FILE_CHUNK_MAGIC.size, Charsets.UTF_8)
        val metaObj = try { JSONObject(hdrStr) } catch (_: Exception) { return }
        val metaMap = mutableMapOf<String, Any?>()
        metaObj.keys().forEach { k -> metaMap[k] = metaObj.opt(k) }

        val txId = metaObj.optString("transfer_id").trim()
        if (txId.isEmpty()) return
        val chunkBytes = if (sepIdx + 1 < decrypted.size) decrypted.copyOfRange(sepIdx + 1, decrypted.size) else ByteArray(0)
        val key = "$source:$txId"

        if (metaObj.optBoolean("cancelled", false) || cancelledTransfers.contains(txId)) {
            incomingFileTransfers.remove(key)?.let { st ->
                try { st.outStream.close() } catch (_: Exception) {}
                try { st.partFile.delete() } catch (_: Exception) {}
            }
            return
        }

        if (chunkBytes.size > MAX_RELAY_CHUNK_BYTES) {
            sendFileAck(source, replyTunnel, mapOf("transfer_id" to txId, "success" to false, "status" to "CHUNK_TOO_LARGE", "error" to "Chunk exceeds 64 KiB limit."))
            return
        }

        var st = incomingFileTransfers[key]
        if (st == null) {
            val seq = metaObj.optInt("seq", -1)
            val offset = metaObj.optLong("offset", -1L)
            val totalSize = metaObj.optLong("total_size", -1L)
            if (seq != 0 || offset != 0L || totalSize < 0L || totalSize > MAX_RELAY_TRANSFER_BYTES) {
                sendFileAck(source, replyTunnel, mapOf("transfer_id" to txId, "success" to false, "status" to "INVALID_FILE_STREAM", "error" to "Invalid initial chunk bounds or quota exceeded."))
                return
            }
            if (fileReceiveValidator != null && fileReceiveValidator?.invoke(source, metaMap) != true) {
                sendFileAck(source, replyTunnel, mapOf("transfer_id" to txId, "success" to false, "status" to "UNAUTHORIZED", "error" to "Unauthorized relay upload."))
                return
            }
            val cleanName = File(metaObj.optString("file_name", "relay_${txId.take(8)}.bin")).name.ifBlank { "relay_${txId.take(8)}.bin" }
            val kind = metaObj.optString("kind", "file").trim().lowercase()
            val mimeType = metaObj.optString("mime_type", "application/octet-stream").trim()
            val expectedSha = metaObj.optString("sha256", "").trim().lowercase()
            val dir = cacheStagingDir ?: File(System.getProperty("java.io.tmpdir"), "snow_relay_staging")
            dir.mkdirs()
            val partFile = File(dir, ".relay_${UUID.randomUUID().toString().replace("-", "")}_$cleanName.part")
            val fos = BufferedOutputStream(FileOutputStream(partFile), MAX_RELAY_CHUNK_BYTES)
            st = IncomingRelayFileState(
                transferId = txId,
                sourceId = source,
                kind = kind,
                fileName = cleanName,
                mimeType = mimeType,
                totalSize = totalSize,
                expectedSha256 = expectedSha,
                partFile = partFile,
                outStream = fos,
                digest = MessageDigest.getInstance("SHA-256"),
                meta = metaMap
            )
            incomingFileTransfers[key] = st
        }

        val seq = metaObj.optInt("seq", -1)
        val offset = metaObj.optLong("offset", -1L)
        if (seq != st.expectedSeq || offset != st.bytesWritten || (st.bytesWritten + chunkBytes.size) > st.totalSize) {
            incomingFileTransfers.remove(key)
            try { st.outStream.close() } catch (_: Exception) {}
            try { st.partFile.delete() } catch (_: Exception) {}
            sendFileAck(source, replyTunnel, mapOf("transfer_id" to txId, "success" to false, "status" to "SEQUENCE_ERROR", "error" to "Out-of-order or oversized chunk."))
            return
        }

        if (chunkBytes.isNotEmpty()) {
            st.outStream.write(chunkBytes)
            st.digest.update(chunkBytes)
            st.bytesWritten += chunkBytes.size
        }
        st.expectedSeq += 1
        fileProgressHandler?.invoke(source, txId, st.bytesWritten, st.totalSize)

        val isDone = metaObj.optBoolean("is_last", false) || metaObj.optBoolean("eof", false)
        if (!isDone) return

        incomingFileTransfers.remove(key)
        try {
            st.outStream.flush()
            st.outStream.close()
        } catch (_: Exception) {}

        val computedSha = st.digest.digest().joinToString("") { "%02x".format(it) }.lowercase()
        if (st.bytesWritten != st.totalSize || (st.expectedSha256.isNotEmpty() && computedSha != st.expectedSha256)) {
            st.partFile.delete()
            sendFileAck(
                source,
                replyTunnel,
                mapOf("transfer_id" to txId, "kind" to st.kind, "file_name" to st.fileName, "success" to false, "status" to "INTEGRITY_MISMATCH", "error" to "SHA-256 or size mismatch.")
            )
            return
        }

        val finalMeta = LinkedHashMap(st.meta).apply {
            putAll(metaMap)
            put("verified_sha256", computedSha)
            put("verified_size", st.bytesWritten)
        }
        scope.launch {
            val ackPayload = LinkedHashMap<String, Any?>(
                mapOf(
                    "transfer_id" to txId,
                    "kind" to st.kind,
                    "file_name" to st.fileName,
                    "sha256" to computedSha,
                    "size_bytes" to st.bytesWritten,
                    "success" to true,
                    "status" to "SUCCESS",
                    "transport" to "remote_relay",
                    "transport_badge" to "Remote • Uses Data",
                    "route_badge" to "Remote • Uses Data"
                )
            )
            try {
                val handlerRes = fileReceiveHandler?.invoke(source, finalMeta, st.partFile)
                if (handlerRes != null) ackPayload.putAll(handlerRes)
            } catch (e: Exception) {
                ackPayload["success"] = false
                ackPayload["status"] = "COMMIT_FAILED"
                ackPayload["error"] = e.message ?: "Failed committing staged file."
            } finally {
                if (st.partFile.exists()) st.partFile.delete()
            }
            sendFileAck(source, replyTunnel, ackPayload)
        }
    }

    private fun handleIncomingRelayBytes(ws: WebSocket, source: String, rawBytes: ByteArray) {
        val cleanSource = source.trim()
        if (cleanSource.isEmpty()) return

        fun startClientFromTunnelInit(expectedPrev: PeerTunnelEntry?) {
            val prev = if (expectedPrev == null) {
                peerTunnels.remove(cleanSource)
            } else {
                if (!peerTunnels.remove(cleanSource, expectedPrev)) return
                expectedPrev
            }
            val entry = try {
                getOrCreatePeerTunnelEntry(cleanSource, forceServerRole = false)
            } catch (e: Exception) {
                SafeLog.w(TAG, "Ignoring TUNNEL_INIT from [$cleanSource]: ${e.message}")
                if (prev != null) completeTunnelWaiters(prev, false)
                null
            } ?: return
            if (prev != null) {
                synchronized(entry.linkedWaiters) {
                    if (!prev.handshakeWaiter.isCompleted) {
                        entry.linkedWaiters.add(prev.handshakeWaiter)
                    }
                    synchronized(prev.linkedWaiters) {
                        entry.linkedWaiters.addAll(prev.linkedWaiters)
                        prev.linkedWaiters.clear()
                    }
                }
            }
            val (done, outBytes) = entry.tunnel.driveHandshake()
            if (outBytes.isNotEmpty()) {
                sendRelayFrame(ws, cleanSource, outBytes)
            }
            if (done) {
                entry.established = true
                completeTunnelWaiters(entry, true)
                updateTunnelFlows()
                onTunnelEstablished?.invoke()
            }
        }

        if (rawBytes.contentEquals(TUNNEL_INIT_SIGNAL)) {
            val existing = peerTunnels[cleanSource]
            if (existing != null && !existing.isServerRole) {
                if (existing.established || existing.receivedPeerHandshakeBytes) {
                    SafeLog.i(TAG, "Ignoring TUNNEL_INIT from [$cleanSource]: handshake already active or established.")
                    return
                }
                if ((System.currentTimeMillis() - existing.createdAtMs) < 1_000L) {
                    scope.launch {
                        delay(250)
                        val cur = peerTunnels[cleanSource]
                        if (cur === existing && !cur.established && !cur.receivedPeerHandshakeBytes && webSocket === ws) {
                            SafeLog.i(TAG, "Re-initiating client handshake after deferred TUNNEL_INIT for [$cleanSource].")
                            startClientFromTunnelInit(existing)
                        }
                    }
                    return
                }
            }
            startClientFromTunnelInit(null)
            return
        }

        val entry = try {
            getOrCreatePeerTunnelEntry(cleanSource)
        } catch (e: Exception) {
            SafeLog.w(TAG, "Ignoring relay bytes from unpinned peer [$cleanSource]: ${e.message}")
            null
        } ?: return

        try {
            entry.receivedPeerHandshakeBytes = true
            val wasDone = entry.tunnel.handshakeDone
            entry.tunnel.feedNetworkData(rawBytes)

            if (!entry.tunnel.handshakeDone) {
                val (done, outBytes) = entry.tunnel.driveHandshake()
                if (outBytes.isNotEmpty()) {
                    sendRelayFrame(ws, cleanSource, outBytes)
                }
                if (done) {
                    entry.established = true
                    completeTunnelWaiters(entry, true)
                    updateTunnelFlows()
                    SafeLog.i(TAG, "E2E TLS 1.3 inner tunnel established with peer [$cleanSource]")
                    onTunnelEstablished?.invoke()
                }
            } else if (!wasDone) {
                entry.established = true
                completeTunnelWaiters(entry, true)
                updateTunnelFlows()
                onTunnelEstablished?.invoke()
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
                    if (decrypted.size > FILE_CHUNK_MAGIC.size &&
                        decrypted.copyOfRange(0, FILE_CHUNK_MAGIC.size).contentEquals(FILE_CHUNK_MAGIC)
                    ) {
                        if (entry.unpinnedPairingOnly) {
                            SafeLog.w(TAG, "Blocked file chunk on unpinned pairing-only tunnel from [$cleanSource].")
                            return
                        }
                        handleDecryptedFileChunk(cleanSource, decrypted, entry.tunnel)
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
            lastErrorMessage = "E2E relay tunnel error for [$cleanSource]: ${e.javaClass.simpleName}: ${e.message}"
            SafeLog.w(TAG, "E2E relay tunnel error for [$cleanSource]: ${e.message}")
            peerTunnels.remove(cleanSource, entry).let {
                entry.established = false
                completeTunnelWaiters(entry, false)
            }
            updateTunnelFlows()
            if (cleanSource.equals(targetPeerId, ignoreCase = true) && (e is SecurityException || e is javax.net.ssl.SSLException)) {
                onTunnelFailed?.invoke(e.message ?: "E2E relay tunnel error")
                disconnect()
            }
        }
    }

    private fun handleDecryptedMessage(
        source: String,
        message: SnowMessage,
        replyTunnel: E2eRelayTunnel,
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
        if (action == "relay_file_ack") {
            val ackMap = data ?: emptyMap()
            val ackTid = ackMap["transfer_id"]?.toString()?.trim().orEmpty()
            if (ackTid.isNotEmpty()) {
                pendingFileAcks.remove(ackTid)?.complete(ackMap)
            }
            return
        }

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

        val srcDisp = requestDispatcherWithSource
        val fallbackDisp = requestDispatcher
        if (action != null && (srcDisp != null || fallbackDisp != null)) {
            scope.launch {
                val (respPayload, error) = try {
                    if (srcDisp != null) srcDisp.invoke(source, action, data) else fallbackDisp!!.invoke(action, data)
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
