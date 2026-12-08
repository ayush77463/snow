package org.snow.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Binder
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import org.snow.R
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.network.AuthState
import org.snow.network.ConnectionState
import org.snow.network.DiscoveryManager
import org.snow.network.SnowWebSocketClient
import org.snow.protocol.Constants
import org.snow.security.DeviceIdentity
import org.snow.security.EncryptedCertPinStorage
import org.snow.security.SafeLog
import org.snow.security.SharedPreferencesTokenStorage
import org.snow.transfer.FileTransferClient
import org.snow.ui.MainActivity
import org.snow.ui.SnowUiRepository

/**
 * Foreground service maintaining active connection and heartbeat loop to the SNOW desktop core.
 */
class SnowForegroundService : Service() {

    internal var baseContextOverrideForTest: Context? = null

    override fun getApplicationContext(): Context = baseContextOverrideForTest ?: super.getApplicationContext()

    override fun getSharedPreferences(name: String?, mode: Int): android.content.SharedPreferences =
        baseContextOverrideForTest?.getSharedPreferences(name, mode) ?: super.getSharedPreferences(name, mode)

    override fun getFilesDir(): java.io.File = baseContextOverrideForTest?.filesDir ?: super.getFilesDir()

    override fun getCacheDir(): java.io.File = baseContextOverrideForTest?.cacheDir ?: super.getCacheDir()

    override fun getPackageName(): String = baseContextOverrideForTest?.packageName ?: super.getPackageName()

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var stateObserverJob: Job? = null
    private var discoveryObserverJob: Job? = null
    private var authObserverJob: Job? = null
    private var relayConnectJob: Job? = null
    private var adoptedNetObserverJob: Job? = null
    private var savedDevicesObserverJob: Job? = null
    private val hubHttpClient: okhttp3.OkHttpClient by lazy {
        okhttp3.OkHttpClient.Builder()
            .connectTimeout(10, java.util.concurrent.TimeUnit.SECONDS)
            .readTimeout(12, java.util.concurrent.TimeUnit.SECONDS)
            .writeTimeout(12, java.util.concurrent.TimeUnit.SECONDS)
            .build()
    }

    val peerClients = java.util.concurrent.ConcurrentHashMap<String, SnowWebSocketClient>()
    private val peerClientObserverJobs = java.util.concurrent.ConcurrentHashMap<String, Job>()

    val client: SnowWebSocketClient by lazy {
        createConfiguredOutboundClient(isPrimary = true)
    }

    private fun createConfiguredOutboundClient(isPrimary: Boolean): SnowWebSocketClient {
        val identity = DeviceIdentity.getOrCreate(applicationContext)
        val tokenStorage = relayTokenStorageOverrideForTest ?: SharedPreferencesTokenStorage(applicationContext)
        val certPinStorage = certPinStorageOverrideForTest ?: EncryptedCertPinStorage(applicationContext)
        val autoConnect = getSharedPreferences(org.snow.ui.SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
            .getBoolean(org.snow.ui.SnowUiRepository.PREF_KEY_AUTO_CONNECT_ENABLED, true)
        return SnowWebSocketClient(
            certPinStorage = certPinStorage,
            tokenStorage = tokenStorage,
            identity = identity,
            useTls = true,
            context = applicationContext
        ).apply {
            autoReconnectEnabled = autoConnect
            targetDeviceLookupByEndpoint = { h, _ ->
                org.snow.ui.SnowUiRepository.getInstance(applicationContext).resolveDeviceIdForHost(h)
            }
            localSnowIdProvider = {
                try {
                    org.snow.security.DeviceKeyManager(applicationContext).getOrCreate().snowId
                } catch (_: Throwable) {
                    null
                }
            }
            localPeerHostFingerprintProvider = {
                peerHostManager.hostState.value.certFingerprint
                    .takeIf { it.isNotBlank() && it != "--" }
                    ?: try {
                        org.snow.security.AndroidSelfSignedCertGenerator.loadOrCreate(
                            org.snow.security.EncryptedFilePeerHostCertStorage(applicationContext)
                        ).fingerprint
                    } catch (_: Throwable) {
                        null
                    }
            }
            localTransferPortProvider = {
                peerHostManager.activeMediaPort.takeIf { it in 1..65535 }
                    ?: org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
            }
            attachInboundRequestDispatcher(this)
            if (isPrimary) {
                onDeviceRevoked = { _ ->
                    userDisconnected = true
                    isUserDisconnected = true
                    _isServiceRunningFlow.value = false
                    setDisconnectedByUser(applicationContext, true)
                    cancelAutoConnect()
                    discoveryManager.stopListening()
                    ServiceCompat.stopForeground(this@SnowForegroundService, ServiceCompat.STOP_FOREGROUND_REMOVE)
                    val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                    manager?.cancel(NOTIFICATION_ID)
                }
            }
        }
    }

    private fun attachInboundRequestDispatcher(wsClient: SnowWebSocketClient) {
        wsClient.requestDispatcher = { action, data ->
            val targetId = (wsClient.authState.value as? AuthState.Authenticated)
                ?.peerDeviceId?.takeIf { it.isNotBlank() }
                ?: wsClient.activeTargetDeviceId()
            val normAct = action.trim().lowercase(java.util.Locale.ROOT)
            val repoRef = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
            when (normAct) {
                "transport_mode_sync" -> {
                    val syncRes = repoRef.handleInboundTransportModeSync(targetId ?: wsClient.currentTargetHost, data ?: emptyMap())
                    syncRes to null
                }
                "network_roster_sync", "network_head_transfer", "network_link_revoke" -> {
                    repoRef.handleInboundNetworkControlAction(targetId ?: wsClient.currentTargetHost, normAct, data ?: emptyMap())
                }
                else -> {
                    val enriched = LinkedHashMap<String, Any?>(data ?: emptyMap()).apply {
                        if (!targetId.isNullOrBlank() && (get("peer_device_id") as? String).isNullOrBlank()) {
                            put("peer_device_id", targetId)
                        }
                    }
                    capabilityDispatcher.dispatch(
                        action = action,
                        data = enriched,
                        serverHost = wsClient.currentTargetHost,
                        defaultTransferPort = repoRef.resolveActiveTransferPort(targetId)
                    )
                }
            }
        }
    }

    fun getPeerClient(deviceId: String?): SnowWebSocketClient? {
        val clean = deviceId?.trim()?.takeIf { it.isNotBlank() } ?: return null
        peerClients[clean]?.let { return it }
        return peerClients.entries.firstOrNull { it.key.equals(clean, ignoreCase = true) }?.value
    }

    fun getConnectedPeerClient(deviceId: String?): SnowWebSocketClient? {
        val ws = getPeerClient(deviceId) ?: return null
        return if (ws.connectionState.value == ConnectionState.CONNECTED && ws.authState.value is AuthState.Authenticated) {
            ws
        } else {
            null
        }
    }

    fun getOrCreatePeerClient(targetDeviceId: String): SnowWebSocketClient {
        val clean = targetDeviceId.trim()
        getPeerClient(clean)?.let { return it }
        val ws = createConfiguredOutboundClient(isPrimary = false)
        val prev = peerClients.putIfAbsent(clean, ws)
        if (prev != null) {
            ws.teardown()
            return prev
        }
        val job = serviceScope.launch {
            val repo = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
            launch {
                ws.connectionState.collectLatest {
                    repo.refreshUnifiedConnectedPeers()
                }
            }
            launch {
                ws.authState.collectLatest { auth ->
                    if (auth is AuthState.Authenticated) {
                        val host = ws.currentTargetHost
                        val port = ws.currentTargetPort
                        val devKey = auth.peerDeviceId?.takeIf { it.isNotBlank() }
                            ?: ws.activeTargetDeviceId()
                            ?: clean
                        if (host.isNotBlank() && devKey.isNotBlank()) {
                            val activeRoute = org.snow.network.TransportClassifier.classifyRoute(host = host)
                            transportOrchestrator.markVerified(
                                deviceId = devKey,
                                route = activeRoute,
                                host = host,
                                port = port,
                                isActive = true
                            )
                        }
                    }
                    repo.refreshUnifiedConnectedPeers()
                }
            }
        }
        peerClientObserverJobs[clean]?.cancel()
        peerClientObserverJobs[clean] = job
        return ws
    }

    fun connectPeerClient(
        host: String,
        port: Int,
        targetDeviceId: String,
        handshakeMode: org.snow.network.ConnectionHandshakeMode = org.snow.network.ConnectionHandshakeMode.STANDARD_OR_AUTO
    ): SnowWebSocketClient {
        val ws = getOrCreatePeerClient(targetDeviceId)
        ws.connect(host, port, targetDeviceId.trim(), handshakeMode)
        return ws
    }

    fun disconnectPeerClient(deviceId: String) {
        val clean = deviceId.trim()
        if (clean.isBlank()) return
        val matchingKeys = peerClients.keys.filter { it.equals(clean, ignoreCase = true) }
        matchingKeys.forEach { k ->
            peerClientObserverJobs.remove(k)?.cancel()
            peerClients.remove(k)?.let { ws ->
                ws.disconnect()
                ws.teardown()
            }
        }
        org.snow.ui.SnowUiRepository.getInstance(applicationContext).refreshUnifiedConnectedPeers()
    }

    val discoveryManager: DiscoveryManager by lazy {
        val identity = org.snow.security.DeviceIdentity.getOrCreate(applicationContext)
        val certPinStorage = certPinStorageOverrideForTest ?: EncryptedCertPinStorage(applicationContext)
        val tokenStorage = relayTokenStorageOverrideForTest ?: SharedPreferencesTokenStorage(applicationContext)
        DiscoveryManager(
            certPinStorage = certPinStorage,
            tokenStorage = tokenStorage,
            localDeviceId = identity.deviceId,
            onWakeTargetMatched = { peer ->
                if (!userDisconnected && client.autoReconnectEnabled &&
                    client.connectionState.value == ConnectionState.DISCONNECTED
                ) {
                    SafeLog.i("SnowForegroundService", "Wake beacon matched for ${peer.ipAddress}:${peer.port}; reconnecting...")
                    client.connect(peer.ipAddress, peer.port)
                }
            }
        )
    }

    val transferClient: FileTransferClient by lazy {
        val identity = DeviceIdentity.getOrCreate(applicationContext)
        val tokenStorage = relayTokenStorageOverrideForTest ?: SharedPreferencesTokenStorage(applicationContext)
        val certPinStorage = certPinStorageOverrideForTest ?: EncryptedCertPinStorage(applicationContext)
        FileTransferClient(
            context = applicationContext,
            deviceId = identity.deviceId,
            certPinStorage = certPinStorage,
            tokenStorage = tokenStorage,
            useTls = true,
            targetDeviceIdProvider = { client.activeTargetDeviceId() }
        ).apply {
            transportOrchestrator = this@SnowForegroundService.transportOrchestrator
            usbMappingVerifiedProvider = {
                org.snow.network.TransportClassifier.isLoopbackHost(client.currentTargetHost) &&
                    client.connectionState.value == ConnectionState.CONNECTED
            }
            fallbackTargetProvider = { failedHost, failedRoute ->
                buildTransferFallbackTargets(failedHost, failedRoute, client.activeTargetDeviceId())
            }
            fallbackTargetForDeviceProvider = { failedHost, failedRoute, devId ->
                buildTransferFallbackTargets(failedHost, failedRoute, devId ?: client.activeTargetDeviceId())
            }
            targetHostTokenLookup = { host ->
                org.snow.ui.SnowUiRepository.getInstance(applicationContext).resolveTransferTokenForHost(host)
            }
            targetHostDeviceLookup = { host ->
                org.snow.ui.SnowUiRepository.getInstance(applicationContext).resolveDeviceIdForHost(host)
            }
            targetDeviceTokenLookup = { devId ->
                org.snow.ui.SnowUiRepository.getInstance(applicationContext).resolveTransferTokenForDevice(devId)
            }
            onTransferSessionStarted = { tid, fname, dir, host ->
                org.snow.ui.SnowUiRepository.getInstance(applicationContext)
                    .onTransferSessionStartedFromClient(tid, fname, dir, host)
            }
        }
    }

    fun buildTransferFallbackTargets(
        failedHost: String,
        failedRoute: org.snow.network.TransportRoute,
        targetDeviceId: String? = null
    ): Pair<String, Int>? {
        val peerId = targetDeviceId?.trim()?.takeIf { it.isNotBlank() }
            ?: client.activeTargetDeviceId()
            ?: failedHost
        transportOrchestrator.selectTransferFallbackTarget(
            deviceId = peerId,
            failedHost = failedHost,
            failedRoute = failedRoute
        )?.let { return it }

        val repo = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
        val mode = transportOrchestrator.getMode(peerId)
        if (mode.isSingleRouteOverride() && mode.targetRouteOrNull() == failedRoute) {
            return null
        }
        val matchedSaved = repo.savedDevices.value.firstOrNull { it.deviceId.equals(peerId, ignoreCase = true) }
        val fallbackTransferPort = matchedSaved?.transferPort?.takeIf { it in 1..65535 } ?: 8766
        val epPrefs = getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
        if (failedRoute == org.snow.network.TransportRoute.USB) {
            val nonLoopback = resolveUsbFallbackTarget(
                lastWifiHost = epPrefs.getString(PREF_LAST_WIFI_HOST, null),
                lastWifiPort = fallbackTransferPort,
                savedHost = epPrefs.getString(PREF_SAVED_HOST, null),
                savedPort = fallbackTransferPort
            )
            if (nonLoopback != null) {
                return nonLoopback.first to fallbackTransferPort
            }
        }
        val cleanSaved = matchedSaved?.host?.trim()?.takeIf {
            it.isNotBlank() &&
                !it.equals(failedHost.trim(), ignoreCase = true) &&
                !it.equals("relay", ignoreCase = true)
        }
        return cleanSaved?.let { it to fallbackTransferPort }
    }

    val capabilityDispatcher: AndroidCapabilityDispatcher by lazy {
        AndroidCapabilityDispatcher(
            context = applicationContext,
            transferClientProvider = { transferClient }
        ).apply {
            relayClientProvider = { relayClient }
            clipboardBufferExecutor = { action, params ->
                org.snow.ui.SnowUiRepository.getInstance(applicationContext)
                    .executeLocalClipboardBufferAction(action, params)
            }
            stageDownloadHandler = { srcId, data ->
                peerHostManager.handleRelayedControlAction(srcId, "desktop_file_stage_download", data, capabilityDispatcher)
            }
            transferStatusReporter = { payload ->
                val activeRelay = relayClient
                val targetPeer = (payload["target_device_id"] as? String)?.trim()
                val activeClientPeer = (client.authState.value as? AuthState.Authenticated)
                    ?.peerDeviceId?.takeIf { it.isNotBlank() }
                    ?: client.activeTargetDeviceId()
                val clientConnected = client.connectionState.value == ConnectionState.CONNECTED &&
                    client.authState.value is AuthState.Authenticated
                val clientMatchesTarget = clientConnected && (
                    targetPeer.isNullOrBlank() ||
                        activeClientPeer.isNullOrBlank() ||
                        activeClientPeer.equals(targetPeer, ignoreCase = true)
                    )
                val pooledTarget = if (!targetPeer.isNullOrBlank()) getConnectedPeerClient(targetPeer) else null
                if (clientMatchesTarget) {
                    client.sendRequest("file_transfer_update", payload) {}
                } else if (pooledTarget != null) {
                    pooledTarget.sendRequest("file_transfer_update", payload) {}
                } else if (!targetPeer.isNullOrBlank() &&
                    peerHostManager.listAuthenticatedPeers().any { it.equals(targetPeer, ignoreCase = true) }
                ) {
                    serviceScope.launch(Dispatchers.IO) {
                        peerHostManager.sendRequestToPeer(targetPeer, "file_transfer_update", payload)
                    }
                } else if (activeRelay != null &&
                    (activeRelay.isSessionAndTunnelVerified() ||
                        activeRelay.reachabilityState.value == org.snow.network.ReachabilityState.ONLINE_RELAYED)
                ) {
                    val peer = targetPeer?.takeIf { it.isNotBlank() }
                        ?: activeRelay.targetPeerId.takeIf { it.isNotBlank() }
                        ?: activeRelay.listEstablishedPeers().singleOrNull()
                        ?: ""
                    if (peer.isNotBlank()) {
                        activeRelay.sendRequest(peer, "file_transfer_update", payload) {}
                    }
                }
            }
            fileHandler.defaultCompletionNotifier = transferStatusReporter
        }
    }

    val liveScreenHandler: org.snow.capabilities.LiveScreenStreamHandler by lazy {
        org.snow.capabilities.LiveScreenStreamHandler(
            context = applicationContext,
            transferClientProvider = { transferClient }
        )
    }

    internal var certPinStorageOverrideForTest: org.snow.security.CertPinStorage? = null
    internal var peerHostCertStorageOverrideForTest: org.snow.security.PeerHostCertStorage? = null
    internal var relayTokenStorageOverrideForTest: org.snow.security.TokenStorage? = null
    internal var peerHostTokenStorageOverrideForTest: org.snow.security.TokenStorage? = null
    internal var deviceKeyIdentityOverrideForTest: org.snow.security.DeviceKeyIdentity? = null
    internal var relayWebSocketFactoryOverrideForTest: ((okhttp3.Request, okhttp3.WebSocketListener) -> okhttp3.WebSocket)? = null
    internal var hubHttpBaseOverrideForTest: String? = null
    internal var peerHostPortOverrideForTest: Int? = null
    internal var peerMediaPortOverrideForTest: Int? = null

    val peerHostManager: org.snow.network.AndroidPeerHostManager by lazy {
        peerHostCertStorageOverrideForTest?.let {
            org.snow.network.AndroidPeerHostManager(it).apply {
                attachAppContextForTest(applicationContext)
            }
        } ?: org.snow.network.AndroidPeerHostManager(applicationContext)
    }

    var relayClient: org.snow.network.RelayClient? = null
    val transportOrchestrator: org.snow.network.TransportOrchestrator by lazy {
        org.snow.network.TransportOrchestrator()
    }
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile internal var userDisconnected = false
    private var autoConnectJob: Job? = null

    fun cancelAutoConnect() {
        autoConnectJob?.cancel()
        autoConnectJob = null
    }

    @Volatile
    private var lastUsbProbeAttemptMs: Long = 0L

    private var usbPromotionJob: kotlinx.coroutines.Job? = null
    private var usbFallbackJob: kotlinx.coroutines.Job? = null
    private var usbBurstJob: kotlinx.coroutines.Job? = null
    private var usbBroadcastReceiver: BroadcastReceiver? = null

    internal var clockMsProvider: () -> Long = { System.currentTimeMillis() }

    internal var usbReachableProbe: suspend () -> Boolean = {
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            try {
                java.net.Socket().use { sock ->
                    sock.connect(java.net.InetSocketAddress("127.0.0.1", Constants.DEFAULT_PORT), 350)
                    true
                }
            } catch (_: Exception) {
                false
            }
        }
    }

    internal fun createConfiguredRelayClient(
        endpoint: String,
        targetDeviceId: String? = null,
        overrideHubToken: String? = null,
        overrideNetworkId: String? = null
    ): Pair<org.snow.network.RelayClient?, String?> {
        val effectiveEndpoint = resolveEffectiveRelayEndpoint(endpoint)
        if (effectiveEndpoint.isBlank() ||
            (!effectiveEndpoint.startsWith("wss://") && !effectiveEndpoint.startsWith("ws://"))
        ) {
            return null to "Remote relay endpoint is not configured or invalid."
        }
        val deviceId = org.snow.security.DeviceIdentity.getOrCreate(applicationContext).deviceId
        val certPinStorage = certPinStorageOverrideForTest ?: EncryptedCertPinStorage(applicationContext)
        val relaySecurityPrefs = getSharedPreferences("snow_relay_security", Context.MODE_PRIVATE)
        val relayTokenStorage = relayTokenStorageOverrideForTest ?: SharedPreferencesTokenStorage(
            applicationContext,
            prefName = "snow_relay_security"
        )
        val repo = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
        val prefs = getSharedPreferences(org.snow.ui.SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
        val allNetworkIds = repo.getAllEffectiveNetworkIds()
        val peerSnowIds = repo.getAllPairedPeerSnowIds()
        val routingDigest = "${allNetworkIds.joinToString(",")}|${peerSnowIds.joinToString(",")}"
        val cachedExpMs = relaySecurityPrefs.getLong(PREF_RELAY_HUB_TOKEN_EXPIRES_AT, 0L)
        val rawCachedHub = relaySecurityPrefs.getString(PREF_RELAY_HUB_TOKEN, null)
        val cachedDigest = relaySecurityPrefs.getString("relay_routing_digest", null)
        val digestStale = cachedDigest != null && cachedDigest != routingDigest
        val validCachedHub = if (digestStale || (cachedExpMs > 0L && clockMsProvider() + 30_000L >= cachedExpMs)) null else rawCachedHub
        val effectiveHubToken = overrideHubToken?.trim()?.takeIf { it.isNotBlank() } ?: validCachedHub
        val authMaterial = resolveEffectiveRelayAuth(
            ticket = relayTokenStorage.getToken(),
            bootstrapToken = relaySecurityPrefs.getString(PREF_RELAY_BOOTSTRAP_TOKEN, null),
            hubToken = effectiveHubToken
        )
        if (authMaterial == null) {
            SafeLog.i("SnowForegroundService", "Remote relay standby: awaiting Render Hub hub_token or pairing credentials.")
            return null to "No usable relay credentials available (awaiting Render Hub session or pairing credentials)."
        }
        val savedNetId = overrideNetworkId?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
            ?: allNetworkIds.firstOrNull()
            ?: repo.getEffectiveNetworkId()?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
            ?: relaySecurityPrefs.getString(PREF_RELAY_NETWORK_ID, null)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
            ?: prefs.getString("last_known_network_id", null)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
            ?: ""
        if (savedNetId.isNotBlank()) {
            relaySecurityPrefs.edit().putString(PREF_RELAY_NETWORK_ID, savedNetId).apply()
        }
        val configuredTargetPeer = prefs.getString("remote_relay_target_peer", null)?.trim()
        val savedPeers = repo.savedDevices.value
        val explicitTarget = targetDeviceId?.trim()?.takeIf { it.isNotBlank() }
            ?: configuredTargetPeer?.takeIf { it.isNotBlank() }
        val singleSavedPeer = if (savedPeers.size == 1) savedPeers.firstOrNull()?.deviceId?.trim() else null
        val standbyPairingActive = peerHostManager.hasActivePairingCredential() &&
            (peerHostManager.isHostModeActive() || peerHostManager.isHostModeSettingEnabled())
        val hasAnyPinnedPeer = savedPeers.any { !resolveRelayTargetFingerprint(certPinStorage, it.deviceId).isNullOrBlank() } ||
            certPinStorage.listPinnedDeviceIds().any { !resolveRelayTargetFingerprint(certPinStorage, it).isNullOrBlank() }
        // Multi-peer multiplexing: when savedPeers.size > 1 and no explicit single target is pinned,
        // connect in multiplexed mode (targetPeerId = "") and open per-peer E2E TLS tunnels lazily on demand.
        var targetPeerId = explicitTarget
            ?: singleSavedPeer?.takeIf { it.isNotBlank() }
            ?: if (savedPeers.isEmpty() && !standbyPairingActive && certPinStorage.listPinnedDeviceIds().isEmpty()) "desktop-core" else ""
        var expectedFingerprint = if (targetPeerId.isNotBlank()) {
            resolveRelayTargetFingerprint(certPinStorage, targetPeerId)
        } else {
            null
        }
        if (targetPeerId.isNotBlank() && expectedFingerprint.isNullOrBlank()) {
            if (standbyPairingActive || hasAnyPinnedPeer) {
                targetPeerId = ""
                expectedFingerprint = null
            } else {
                val errDetail = "No pinned TLS certificate fingerprint for target device '$targetPeerId'."
                SafeLog.w("SnowForegroundService", "Refusing startRelay: $errDetail")
                return null to errDetail
            }
        } else if (targetPeerId.isBlank() && !hasAnyPinnedPeer && !standbyPairingActive && authMaterial.hubToken.isBlank()) {
            val errDetail = "No paired peer or standby credentials available for Remote Relay."
            SafeLog.w("SnowForegroundService", "Refusing startRelay: $errDetail")
            return null to errDetail
        }
        val matchedSaved = if (targetPeerId.isNotBlank()) {
            savedPeers.find { it.deviceId.equals(targetPeerId, ignoreCase = true) }
        } else {
            null
        }
        val defaultTransferPort = resolveRelayTransferPort(matchedSaved?.deviceType)
        val usePublicCaOuter = effectiveEndpoint.startsWith("wss://") &&
            !effectiveEndpoint.contains("127.0.0.1") &&
            !effectiveEndpoint.contains("localhost")
        val isClientMode = if (targetPeerId.isBlank()) false else (deviceId < targetPeerId)
        val localSnowId = try {
            (deviceKeyIdentityOverrideForTest ?: org.snow.security.DeviceKeyManager(applicationContext).getOrCreate()).snowId
        } catch (_: Throwable) {
            ""
        }
        val localKeyManagers: Array<javax.net.ssl.KeyManager>? = try {
            org.snow.security.AndroidSelfSignedCertGenerator.loadOrCreate(
                peerHostCertStorageOverrideForTest ?: org.snow.security.EncryptedFilePeerHostCertStorage(applicationContext)
            ).keyManagers
        } catch (e: Exception) {
            if (!isClientMode) {
                SafeLog.e("SnowForegroundService", "Refusing startRelay server role without valid TLS keyManagers: ${e.message}")
                return null to "Missing local TLS key material for relay handshake: ${e.message}"
            }
            null
        }
        if (!isClientMode && (localKeyManagers == null || localKeyManagers.isEmpty())) {
            SafeLog.e("SnowForegroundService", "Refusing startRelay server role: keyManagers empty.")
            return null to "Empty TLS key managers for relay server role."
        }

        val hubBaseForRefresh = hubHttpBaseOverrideForTest ?: toHttpHubBaseUrl(effectiveEndpoint)
        val stagingDir = java.io.File(applicationContext.cacheDir, "snow_relay_staging")
        val initialFedNets = repo.getLinkedFederatedNetworkIds()
        val initialHeadMeta = if (savedNetId.isNotBlank()) repo.getLocalNetworkHeadMeta(savedNetId) else emptyMap()
        val initialHeadDev = (initialHeadMeta["head_device_id"] as? String)?.trim().orEmpty()
        val initialHeadSnow = (initialHeadMeta["head_snow_id"] as? String)?.trim()?.uppercase().orEmpty()
        val initialHeadName = (initialHeadMeta["head_device_name"] as? String)?.trim().orEmpty()
        val initialIsHead = initialHeadDev.isNotBlank() && initialHeadDev.equals(deviceId, ignoreCase = true)
        val configured = org.snow.network.RelayClient(
            relayUrl = effectiveEndpoint,
            deviceId = deviceId,
            groupId = if (savedNetId.isNotBlank()) savedNetId else "",
            ticket = authMaterial.ticket,
            targetPeerId = targetPeerId,
            certPinStorage = certPinStorage,
            expectedPeerFingerprint = expectedFingerprint,
            isClientMode = isClientMode,
            bootstrapToken = authMaterial.bootstrapToken,
            hubToken = authMaterial.hubToken,
            networkId = savedNetId,
            usePublicCaForOuterRelay = usePublicCaOuter,
            snowId = localSnowId,
            networkIds = allNetworkIds,
            peerSnowIds = peerSnowIds,
            federatedNetworkIds = initialFedNets,
            headDeviceId = initialHeadDev,
            headSnowId = initialHeadSnow,
            headDeviceName = initialHeadName,
            isNetworkHead = initialIsHead
        ).apply {
            keyManagers = localKeyManagers
            cacheStagingDir = stagingDir
            relayWebSocketFactoryOverrideForTest?.let { webSocketFactory = it }
            hubTokenRefresher = {
                val curNets = repo.getAllEffectiveNetworkIds()
                val primNet = curNets.firstOrNull() ?: resolveTargetNetworkIdForRelay()
                val curPeers = repo.getAllPairedPeerSnowIds()
                val curFeds = repo.getLinkedFederatedNetworkIds()
                val hMeta = if (primNet.isNotBlank()) repo.getLocalNetworkHeadMeta(primNet) else emptyMap()
                val hDev = (hMeta["head_device_id"] as? String)?.trim().orEmpty()
                val hSnow = (hMeta["head_snow_id"] as? String)?.trim()?.uppercase().orEmpty()
                val hName = (hMeta["head_device_name"] as? String)?.trim().orEmpty()
                val isH = hDev.isNotBlank() && hDev.equals(deviceId, ignoreCase = true)
                val freshTok = acquireDeviceHubSessionToken(hubBaseForRefresh, primNet, curNets, curPeers, curFeds)
                freshTok?.let {
                    org.snow.network.HubSessionAuthMaterial(
                        hubToken = it,
                        networkId = primNet,
                        networkIds = curNets,
                        peerSnowIds = curPeers,
                        federatedNetworkIds = curFeds,
                        headDeviceId = hDev,
                        headSnowId = hSnow,
                        headDeviceName = hName,
                        isNetworkHead = isH
                    )
                }
            }
            standbyPairingAllowedProvider = {
                peerHostManager.hasActivePairingCredential()
            }
            pairingRequestDispatcher = { action, data, sourceId ->
                if (action == "pair_request") {
                    if (!peerHostManager.isHostModeActive() && peerHostManager.hasActivePairingCredential()) {
                        startPeerHost(preserveActivePairingCredentials = true)
                    }
                    peerHostManager.handleRelayedPairRequest(data ?: emptyMap(), sourceId)
                } else {
                    null to org.snow.protocol.SnowError(
                        org.snow.protocol.ErrorCode.UNAUTHORIZED,
                        "Authentication required: complete pairing first."
                    )
                }
            }
            requestDispatcherWithSource = { sourceId, action, data ->
                val enriched = LinkedHashMap<String, Any?>(data ?: emptyMap()).apply {
                    put("relay_mode", true)
                    put("relay_source_id", sourceId)
                }
                when (action.trim().lowercase(java.util.Locale.ROOT)) {
                    "transport_mode_sync" -> {
                        val syncRes = repo.handleInboundTransportModeSync(sourceId, enriched)
                        syncRes to null
                    }
                    "network_roster_sync", "network_head_transfer", "network_link_revoke" -> {
                        repo.handleInboundNetworkControlAction(sourceId, action, enriched)
                    }
                    "desktop_file_stage_download", "file_stage_download", "clipboard_buffer_list", "clipboard_buffer_get", "clipboard_buffer_apply" -> {
                        peerHostManager.clipboardBufferListProvider = { limit ->
                            repo.exportClipboardBufferMaps(limit)
                        }
                        peerHostManager.clipboardImageFileLookupProvider = { itemId, _ ->
                            val cacheDir = org.snow.capabilities.ClipboardHandler.getClipboardCacheDir(applicationContext)
                            repo.findCachedClipboardImageFile(cacheDir, itemId)
                        }
                        peerHostManager.handleRelayedControlAction(sourceId, action, enriched, capabilityDispatcher)
                    }
                    else -> {
                        capabilityDispatcher.dispatch(
                            action = action,
                            data = enriched,
                            serverHost = effectiveEndpoint,
                            defaultTransferPort = defaultTransferPort
                        )
                    }
                }
            }
            requestDispatcher = { action, data ->
                val enriched = LinkedHashMap<String, Any?>(data ?: emptyMap()).apply {
                    put("relay_mode", true)
                }
                capabilityDispatcher.dispatch(
                    action = action,
                    data = enriched,
                    serverHost = effectiveEndpoint,
                    defaultTransferPort = defaultTransferPort
                )
            }
            fileReceiveValidator = { sourceId, _ ->
                !resolveRelayTargetFingerprint(certPinStorage, sourceId).isNullOrBlank()
            }
            fileReceiveHandler = { sourceId, meta, stagedFile ->
                repo.handleIncomingRelayFile(sourceId, meta, stagedFile)
            }
            fileProgressHandler = { sourceId, txId, offset, totalSize ->
                repo.onIncomingRelayFileProgress(sourceId, txId, offset, totalSize)
            }
            mediaFrameHandler = { sourceId, meta, jpegBytes ->
                org.snow.ui.SnowUiRepository.getInstance(applicationContext)
                    .onIncomingRelayScreenFrame(sourceId, meta, jpegBytes)
            }
        }
        return configured to null
    }

    private suspend fun acquireDeviceHubSessionToken(
        hubHttpBase: String,
        networkId: String,
        networkIds: List<String> = SnowUiRepository.getInstance(applicationContext).getAllEffectiveNetworkIds(),
        peerSnowIds: List<String> = SnowUiRepository.getInstance(applicationContext).getAllPairedPeerSnowIds(),
        federatedNetworkIds: List<String> = SnowUiRepository.getInstance(applicationContext).getLinkedFederatedNetworkIds()
    ): String? = withContext(Dispatchers.IO) {
        val cleanBase = hubHttpBase.trim().trimEnd('/')
        if (!cleanBase.startsWith("https://") && !cleanBase.startsWith("http://")) {
            return@withContext null
        }
        try {
            val devKey = deviceKeyIdentityOverrideForTest ?: org.snow.security.DeviceKeyManager(applicationContext).getOrCreate()
            val devId = DeviceIdentity.getOrCreate(applicationContext).deviceId
            val cleanNet = networkId.trim().uppercase()
            val cleanNets = org.snow.security.DeviceKeyIdentity.normalizeNetworkIds(networkIds, primaryNetworkId = cleanNet)
            val cleanPeers = org.snow.security.DeviceKeyIdentity.normalizePeerSnowIds(peerSnowIds, selfSnowId = devKey.snowId)
            val cleanFeds = org.snow.security.DeviceKeyIdentity.normalizeFederatedNetworkIds(federatedNetworkIds)
            val jsonMedia = "application/json; charset=utf-8".toMediaType()

            val chBody = org.json.JSONObject().apply {
                put("snow_id", devKey.snowId)
                put("public_key", devKey.publicKeyB64)
                put("device_id", devId)
                if (cleanNet.isNotEmpty()) put("network_id", cleanNet)
                if (cleanNets.isNotEmpty()) put("network_ids", org.json.JSONArray(cleanNets))
                if (cleanPeers.isNotEmpty()) put("peer_snow_ids", org.json.JSONArray(cleanPeers))
                if (cleanFeds.isNotEmpty()) put("federated_network_ids", org.json.JSONArray(cleanFeds))
            }
            val chReq = okhttp3.Request.Builder()
                .url("$cleanBase/v1/hub/challenge")
                .post(chBody.toString().toRequestBody(jsonMedia))
                .build()
            val chObj = hubHttpClient.newCall(chReq).execute().use { resp ->
                if (!resp.isSuccessful) {
                    SafeLog.w("SnowForegroundService", "Render Hub challenge failed (HTTP ${resp.code})")
                    return@withContext null
                }
                org.json.JSONObject(resp.body?.string().orEmpty())
            }
            val challengeId = chObj.optString("challenge_id").trim()
            val nonce = chObj.optString("nonce").trim()
            val expiresAt = chObj.optLong("expires_at", 0L)
            val audience = chObj.optString("audience", "render-hub-tunnel").trim()
            if (challengeId.isEmpty() || nonce.isEmpty() || expiresAt <= 0L) return@withContext null

            val sigB64 = devKey.signDeviceHubChallenge(
                challengeId = challengeId,
                nonce = nonce,
                expiresAt = expiresAt,
                deviceId = devId,
                networkId = cleanNet,
                audience = audience,
                networkIds = if (cleanNets.isNotEmpty()) cleanNets else null,
                peerSnowIds = if (cleanPeers.isNotEmpty()) cleanPeers else null,
                federatedNetworkIds = if (cleanFeds.isNotEmpty()) cleanFeds else null
            )
            val sessBody = org.json.JSONObject().apply {
                put("challenge_id", challengeId)
                put("snow_id", devKey.snowId)
                put("public_key", devKey.publicKeyB64)
                put("signature", sigB64)
                put("device_id", devId)
                if (cleanNet.isNotEmpty()) put("network_id", cleanNet)
                if (cleanNets.isNotEmpty()) put("network_ids", org.json.JSONArray(cleanNets))
                if (cleanPeers.isNotEmpty()) put("peer_snow_ids", org.json.JSONArray(cleanPeers))
                if (cleanFeds.isNotEmpty()) put("federated_network_ids", org.json.JSONArray(cleanFeds))
            }
            val sessReq = okhttp3.Request.Builder()
                .url("$cleanBase/v1/hub/session")
                .post(sessBody.toString().toRequestBody(jsonMedia))
                .build()
            hubHttpClient.newCall(sessReq).execute().use { resp ->
                if (!resp.isSuccessful) {
                    SafeLog.w("SnowForegroundService", "Render Hub session exchange failed (HTTP ${resp.code})")
                    return@withContext null
                }
                val obj = org.json.JSONObject(resp.body?.string().orEmpty())
                val tok = obj.optString("token").trim()
                val ttlSec = obj.optLong("expires_in", 300L).coerceAtLeast(60L)
                if (tok.isNotEmpty()) {
                    val relayPrefs = getSharedPreferences("snow_relay_security", Context.MODE_PRIVATE)
                    relayPrefs.edit()
                        .putString(PREF_RELAY_HUB_TOKEN, tok)
                        .putLong(PREF_RELAY_HUB_TOKEN_EXPIRES_AT, clockMsProvider() + ttlSec * 1000L)
                        .putString("relay_routing_digest", "${cleanNets.joinToString(",")}|${cleanPeers.joinToString(",")}|${cleanFeds.joinToString(",")}")
                        .apply {
                            if (cleanNet.isNotEmpty()) putString(PREF_RELAY_NETWORK_ID, cleanNet)
                        }
                        .apply()
                }
                tok.takeIf { it.isNotEmpty() }
            }
        } catch (e: Exception) {
            SafeLog.w("SnowForegroundService", "acquireDeviceHubSessionToken error: ${e.message}")
            null
        }
    }

    private fun resolveTargetNetworkIdForRelay(): String {
        val repo = SnowUiRepository.getInstance(applicationContext)
        val relaySecurityPrefs = getSharedPreferences("snow_relay_security", Context.MODE_PRIVATE)
        val settingsPrefs = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
        return repo.getEffectiveNetworkId()?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
            ?: relaySecurityPrefs.getString(PREF_RELAY_NETWORK_ID, null)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
            ?: settingsPrefs.getString("last_known_network_id", null)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
            ?: ""
    }

    private fun hasPinnedRelayPeerTarget(): Boolean {
        val certPinStorage = certPinStorageOverrideForTest ?: EncryptedCertPinStorage(applicationContext)
        val savedPeers = SnowUiRepository.getInstance(applicationContext).savedDevices.value
        if (savedPeers.any { !resolveRelayTargetFingerprint(certPinStorage, it.deviceId).isNullOrBlank() }) {
            return true
        }
        return certPinStorage.listPinnedDeviceIds().any { !resolveRelayTargetFingerprint(certPinStorage, it).isNullOrBlank() } ||
            !certPinStorage.getPinnedFingerprint().isNullOrBlank()
    }

    internal fun isStandbyRelayPairingEligible(): Boolean =
        peerHostManager.hasActivePairingCredential() &&
            (peerHostManager.isHostModeActive() || peerHostManager.isHostModeSettingEnabled())

    internal fun isPersistentRelayEligible(): Boolean {
        if (userDisconnected) return false
        val prefs = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
        val relayEnabled = prefs.getBoolean(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENABLED, true)
        if (!relayEnabled) return false
        return hasPinnedRelayPeerTarget() || isStandbyRelayPairingEligible()
    }

    fun ensurePersistentRelaySupervisor() {
        if (!isPersistentRelayEligible()) return
        val prefs = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
        val endpoint = resolveEffectiveRelayEndpoint(
            prefs.getString(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENDPOINT, null)
        )
        if (endpoint.isBlank()) return
        val existing = relayClient
        val currentState = existing?.reachabilityState?.value
        if (existing != null &&
            existing.relayUrl.equals(endpoint, ignoreCase = true) &&
            (currentState == org.snow.network.ReachabilityState.ONLINE_RELAYED ||
                currentState == org.snow.network.ReachabilityState.CONNECTED_SESSION)
        ) {
            return
        }
        if (relayConnectJob?.isActive == true) return
        SafeLog.i("SnowForegroundService", "Persistent relay supervisor starting Render Hub /v1/tunnel session.")
        startRelay(endpoint)
    }

    suspend fun awaitStandbyRelayForPairing(timeoutMs: Long = 3_500L): Boolean {
        if (!isStandbyRelayPairingEligible()) return false
        val prefs = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
        val relayEnabled = prefs.getBoolean(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENABLED, true)
        if (!relayEnabled) return false
        ensureStandbyRelayForPairing()
        val boundedMs = timeoutMs.coerceIn(250L, 4_000L)
        val deadline = clockMsProvider() + boundedMs
        while (clockMsProvider() < deadline) {
            if (relayClient?.reachabilityState?.value == org.snow.network.ReachabilityState.ONLINE_RELAYED) {
                return true
            }
            delay(50L)
        }
        return relayClient?.reachabilityState?.value == org.snow.network.ReachabilityState.ONLINE_RELAYED
    }

    fun ensureStandbyRelayForPairing() {
        if (!isStandbyRelayPairingEligible()) return
        val prefs = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
        val relayEnabled = prefs.getBoolean(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENABLED, true)
        if (!relayEnabled) return
        val endpoint = resolveEffectiveRelayEndpoint(prefs.getString(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENDPOINT, null))
        if (endpoint.isBlank()) return
        val currentState = relayClient?.reachabilityState?.value
        if (currentState == org.snow.network.ReachabilityState.ONLINE_RELAYED ||
            currentState == org.snow.network.ReachabilityState.CONNECTED_SESSION ||
            relayConnectJob?.isActive == true
        ) {
            return
        }
        SafeLog.i("SnowForegroundService", "Starting standby Render Hub /v1/tunnel listener for active Peer Host pairing.")
        startRelay(endpoint)
    }

    fun startRelay(endpoint: String) {
        val effectiveEndpoint = resolveEffectiveRelayEndpoint(endpoint)
        val existing = relayClient
        val repo = SnowUiRepository.getInstance(applicationContext)
        val desiredNets = repo.getAllEffectiveNetworkIds()
        val desiredPeers = repo.getAllPairedPeerSnowIds()
        val desiredFeds = repo.getLinkedFederatedNetworkIds()
        val primNet = desiredNets.firstOrNull() ?: resolveTargetNetworkIdForRelay()
        val localDevId = DeviceIdentity.getOrCreate(applicationContext).deviceId
        val headMeta = if (primNet.isNotBlank()) repo.getLocalNetworkHeadMeta(primNet) else emptyMap()
        val hDev = (headMeta["head_device_id"] as? String)?.trim().orEmpty()
        val hSnow = (headMeta["head_snow_id"] as? String)?.trim()?.uppercase().orEmpty()
        val hName = (headMeta["head_device_name"] as? String)?.trim().orEmpty()
        val isHead = hDev.isNotBlank() && hDev.equals(localDevId, ignoreCase = true)

        if (existing != null &&
            existing.bootstrapToken.isBlank() &&
            existing.relayUrl.equals(effectiveEndpoint, ignoreCase = true) &&
            existing.reachabilityState.value == org.snow.network.ReachabilityState.ONLINE_RELAYED
        ) {
            relayConnectJob?.cancel()
            relayConnectJob = serviceScope.launch(Dispatchers.IO) {
                val hubBase = hubHttpBaseOverrideForTest ?: toHttpHubBaseUrl(effectiveEndpoint)
                val needsRefresh = existing.needsRoutingRefresh(desiredNets, desiredPeers, desiredFeds)
                val freshTok = if (hubBase.isNotBlank()) {
                    acquireDeviceHubSessionToken(hubBase, primNet, desiredNets, desiredPeers, desiredFeds)
                } else null
                val ok = if (needsRefresh || !freshTok.isNullOrBlank()) {
                    existing.refreshRoutingOnHub(
                        hubToken = freshTok.orEmpty(),
                        networkId = primNet,
                        networkIds = desiredNets,
                        peerSnowIds = desiredPeers,
                        timeoutMs = 8_000L,
                        federatedNetworkIds = desiredFeds,
                        headDeviceId = hDev,
                        headSnowId = hSnow,
                        headDeviceName = hName,
                        isNetworkHead = isHead
                    )
                } else {
                    true
                }
                if (!ok && isActive && !userDisconnected && relayClient === existing) {
                    SafeLog.w("SnowForegroundService", "In-band Hub routing refresh failed; recreating relay session.")
                    stopRelay()
                    val (rebuilt, _) = createConfiguredRelayClient(
                        endpoint = effectiveEndpoint,
                        overrideHubToken = freshTok,
                        overrideNetworkId = primNet
                    )
                    if (rebuilt != null) {
                        relayClient = rebuilt
                        rebuilt.connect()
                    }
                } else if (ok) {
                    val targetId = existing.targetPeerId.takeIf { it.isNotBlank() }
                    if (targetId != null && !existing.isPeerTunnelEstablished(targetId)) {
                        existing.ensurePeerTunnel(targetId, 6_000L)
                    }
                }
            }
            return
        }

        stopRelay()
        val (configured, _) = createConfiguredRelayClient(endpoint)
        if (configured != null) {
            relayClient = configured
            configured.connect()
            return
        }
        if (effectiveEndpoint.isBlank() || (!hasPinnedRelayPeerTarget() && !isStandbyRelayPairingEligible())) {
            return
        }
        val hubBase = hubHttpBaseOverrideForTest ?: toHttpHubBaseUrl(effectiveEndpoint)
        if (hubBase.isBlank()) return

        relayConnectJob?.cancel()
        relayConnectJob = serviceScope.launch(Dispatchers.IO) {
            val schedule = org.snow.network.BackoffPolicy.STAGE6C_BATTERY_SCHEDULE_MS
            for (attempt in 0..schedule.size) {
                if (!isActive || userDisconnected) return@launch
                val curNets = repo.getAllEffectiveNetworkIds()
                val curPeers = repo.getAllPairedPeerSnowIds()
                val netId = curNets.firstOrNull() ?: resolveTargetNetworkIdForRelay()
                val acquiredTok = acquireDeviceHubSessionToken(hubBase, netId, curNets, curPeers)
                if (!acquiredTok.isNullOrBlank()) {
                    val (asyncClient, _) = createConfiguredRelayClient(
                        endpoint = effectiveEndpoint,
                        overrideHubToken = acquiredTok,
                        overrideNetworkId = netId
                    )
                    if (asyncClient != null) {
                        relayClient = asyncClient
                        asyncClient.connect()
                        return@launch
                    }
                    return@launch
                }
                if (attempt < schedule.size) {
                    delay(schedule[attempt])
                }
            }
        }
    }

    /**
     * Start Remote Relay (or refresh an existing healthy Hub session in-band) and await real
     * authenticated hub registration (`ONLINE_RELAYED`) plus E2E TLS handshake for [targetDeviceId].
     * Never tears down healthy tunnels for unrelated peers when adding/verifying a peer.
     */
    suspend fun startRelayAndVerify(
        endpoint: String,
        targetDeviceId: String? = null,
        timeoutMs: Long = 8_000L
    ): Pair<Boolean, String> {
        val effectiveEndpoint = resolveEffectiveRelayEndpoint(endpoint)
        val repo = SnowUiRepository.getInstance(applicationContext)
        val allNets = repo.getAllEffectiveNetworkIds()
        val allPeers = repo.getAllPairedPeerSnowIds()
        val allFeds = repo.getLinkedFederatedNetworkIds()
        val netId = allNets.firstOrNull() ?: resolveTargetNetworkIdForRelay()
        val localDevId = DeviceIdentity.getOrCreate(applicationContext).deviceId
        val headMeta = if (netId.isNotBlank()) repo.getLocalNetworkHeadMeta(netId) else emptyMap()
        val hDev = (headMeta["head_device_id"] as? String)?.trim().orEmpty()
        val hSnow = (headMeta["head_snow_id"] as? String)?.trim()?.uppercase().orEmpty()
        val hName = (headMeta["head_device_name"] as? String)?.trim().orEmpty()
        val isHead = hDev.isNotBlank() && hDev.equals(localDevId, ignoreCase = true)
        val desiredTarget = targetDeviceId?.trim()?.takeIf { it.isNotBlank() }
        val hubBase = hubHttpBaseOverrideForTest ?: toHttpHubBaseUrl(effectiveEndpoint)

        val existing = relayClient
        if (existing != null &&
            existing.bootstrapToken.isBlank() &&
            existing.relayUrl.equals(effectiveEndpoint, ignoreCase = true) &&
            existing.reachabilityState.value == org.snow.network.ReachabilityState.ONLINE_RELAYED
        ) {
            val startMs = clockMsProvider()
            val needsRefresh = existing.needsRoutingRefresh(allNets, allPeers, allFeds)
            val freshTok = if (hubBase.isNotBlank()) {
                acquireDeviceHubSessionToken(hubBase, netId, allNets, allPeers, allFeds)
            } else null
            val routingOk = if (needsRefresh || !freshTok.isNullOrBlank()) {
                existing.refreshRoutingOnHub(
                    hubToken = freshTok.orEmpty(),
                    networkId = netId,
                    networkIds = allNets,
                    peerSnowIds = allPeers,
                    timeoutMs = timeoutMs.coerceAtLeast(1_500L),
                    federatedNetworkIds = allFeds,
                    headDeviceId = hDev,
                    headSnowId = hSnow,
                    headDeviceName = hName,
                    isNetworkHead = isHead
                )
            } else {
                true
            }
            if (routingOk) {
                if (desiredTarget != null) {
                    val elapsed = (clockMsProvider() - startMs).coerceAtLeast(0L)
                    val remMs = (timeoutMs - elapsed).coerceAtLeast(1_500L)
                    val peerOk = existing.ensurePeerTunnel(desiredTarget, remMs)
                    if (peerOk) {
                        return true to "Remote relay authenticated and verified."
                    }
                    return false to (existing.lastErrorMessage?.takeIf { it.isNotBlank() }
                        ?: "Timed out waiting for E2E peer tunnel to $desiredTarget.")
                }
                if (existing.isSessionAndTunnelVerified() ||
                    existing.reachabilityState.value == org.snow.network.ReachabilityState.ONLINE_RELAYED
                ) {
                    return true to "Remote relay authenticated and verified."
                }
            }
            // Existing session could not refresh routing in-band; fall back to clean reconnect below.
        }

        stopRelay()
        var (configured, prepErr) = createConfiguredRelayClient(effectiveEndpoint, desiredTarget)
        if (configured == null && hubBase.isNotBlank()) {
            val freshToken = acquireDeviceHubSessionToken(hubBase, netId, allNets, allPeers)
            if (!freshToken.isNullOrBlank()) {
                val retry = createConfiguredRelayClient(
                    endpoint = effectiveEndpoint,
                    targetDeviceId = desiredTarget,
                    overrideHubToken = freshToken,
                    overrideNetworkId = netId
                )
                configured = retry.first
                prepErr = retry.second
            }
        }
        if (configured == null) {
            return false to (prepErr ?: "Remote relay could not be initialized.")
        }

        val resultDeferred = kotlinx.coroutines.CompletableDeferred<Pair<Boolean, String>>()
        val expectedTarget = desiredTarget ?: configured.targetPeerId

        fun evaluateReady() {
            if (configured.reachabilityState.value != org.snow.network.ReachabilityState.ONLINE_RELAYED) return
            val targetVerified = if (expectedTarget.isNotBlank()) {
                configured.isPeerTunnelEstablished(expectedTarget)
            } else {
                configured.tunnelEstablished.value
            }
            if (targetVerified && !resultDeferred.isCompleted) {
                resultDeferred.complete(true to "Remote relay authenticated and verified.")
            }
        }

        configured.onTunnelEstablished = { evaluateReady() }
        configured.onTunnelFailed = { err ->
            if (!resultDeferred.isCompleted) {
                resultDeferred.complete(false to err.ifBlank { "Remote relay authentication failed." })
            }
        }

        relayClient = configured
        val observerJob = serviceScope.launch {
            configured.tunnelEstablished.collectLatest { established ->
                if (established) {
                    evaluateReady()
                }
            }
        }
        val peerVerifyJob = serviceScope.launch(Dispatchers.IO) {
            configured.reachabilityState.collectLatest { st ->
                if (st == org.snow.network.ReachabilityState.ONLINE_RELAYED &&
                    expectedTarget.isNotBlank() &&
                    !configured.isPeerTunnelEstablished(expectedTarget)
                ) {
                    val peerOk = configured.ensurePeerTunnel(expectedTarget, timeoutMs.coerceAtLeast(1_500L))
                    if (peerOk) {
                        evaluateReady()
                    } else if (!resultDeferred.isCompleted &&
                        configured.reachabilityState.value == org.snow.network.ReachabilityState.ONLINE_RELAYED
                    ) {
                        resultDeferred.complete(
                            false to (configured.lastErrorMessage?.takeIf { it.isNotBlank() }
                                ?: "Timed out waiting for E2E peer tunnel to $expectedTarget.")
                        )
                    }
                }
            }
        }

        return try {
            configured.connect()
            evaluateReady()
            val outcome = kotlinx.coroutines.withTimeoutOrNull(timeoutMs.coerceAtLeast(250L)) {
                resultDeferred.await()
            } ?: (false to (configured.lastErrorMessage?.takeIf { it.isNotBlank() }
                ?: "Timed out waiting for authenticated Remote Relay handshake."))
            val hubOnline = configured.reachabilityState.value == org.snow.network.ReachabilityState.ONLINE_RELAYED
            if (!outcome.first && !hubOnline) {
                stopRelay()
            }
            outcome
        } finally {
            peerVerifyJob.cancel()
            observerJob.cancel()
        }
    }

    suspend fun ensurePermanentRelayTunnelWithRetry(
        endpoint: String,
        targetDeviceId: String,
        maxAttempts: Int = 3,
        totalBudgetMs: Long = 5_000L
    ): Pair<Boolean, String> {
        val startMs = clockMsProvider()
        val budget = totalBudgetMs.coerceAtLeast(1_000L)
        var lastOutcome: Pair<Boolean, String> = false to "Remote relay unavailable."
        val attempts = maxAttempts.coerceIn(1, 5)
        for (attempt in 1..attempts) {
            val elapsed = (clockMsProvider() - startMs).coerceAtLeast(0L)
            val remaining = budget - elapsed
            if (remaining < 400L && attempt > 1) break
            val perAttemptTimeout = if (attempt == attempts) remaining.coerceAtLeast(500L) else minOf(2_200L, remaining.coerceAtLeast(500L))
            lastOutcome = startRelayAndVerify(
                endpoint = endpoint,
                targetDeviceId = targetDeviceId,
                timeoutMs = perAttemptTimeout
            )
            if (lastOutcome.first) return lastOutcome
            val remAfter = budget - (clockMsProvider() - startMs).coerceAtLeast(0L)
            if (attempt < attempts && remAfter > 300L) {
                delay(minOf(300L, remAfter / 2L))
            }
        }
        return lastOutcome
    }

    fun stopRelay() {
        relayConnectJob?.cancel()
        relayConnectJob = null
        relayClient?.disconnect()
        relayClient = null
    }

    fun registerNetworkCallback() {
        if (networkCallback != null) return
        val connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (userDisconnected) {
                    SafeLog.i("SnowForegroundService", "Network restored but userDisconnected == true; suppressing reconnection.")
                    return
                }
                if (androidRemoteMcpController.isEnabled()) {
                    androidRemoteMcpController.relayForwarder.ensureConnectedOnNetworkAvailable()
                }
                if (isPersistentRelayEligible()) {
                    relayClient?.nudgeKeepaliveOrReconnect()
                    ensurePersistentRelaySupervisor()
                }
                val autoConnectEnabled = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
                    .getBoolean(SnowUiRepository.PREF_KEY_AUTO_CONNECT_ENABLED, true)
                if (!autoConnectEnabled) {
                    SafeLog.i("SnowForegroundService", "Network restored but autoConnectEnabled == false; suppressing local reconnection.")
                    return
                }
                if (client.connectionState.value == ConnectionState.DISCONNECTED ||
                    client.connectionState.value == ConnectionState.RECONNECTING) {
                    discoveryManager.startListening()
                    val prefs = getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
                    val savedHost = prefs.getString(PREF_SAVED_HOST, null)
                    val savedPort = prefs.getInt(PREF_SAVED_PORT, Constants.DEFAULT_PORT)
                    if (!savedHost.isNullOrBlank()) {
                        SafeLog.i("SnowForegroundService", "Network restored: triggering reconnect to $savedHost:$savedPort")
                        client.onNetworkRestored(savedHost, savedPort)
                    }
                } else if (relayClient != null || DiscoveryManager.isRelayEndpoint(client.currentTargetHost)) {
                    // Network transition while on Remote Relay: scan briefly for local promotion without dropping relay first.
                    discoveryManager.startListening()
                    promoteLocalRouteFromDiscoveryIfAvailable()
                }
            }
        }
        try {
            connectivityManager.registerNetworkCallback(request, callback)
            networkCallback = callback
        } catch (e: Exception) {
            SafeLog.w("SnowForegroundService", "Failed to register network callback: ${e.message}")
        }
    }

    fun unregisterNetworkCallback() {
        val callback = networkCallback ?: return
        val connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        try {
            connectivityManager?.unregisterNetworkCallback(callback)
        } catch (_: Exception) {}
        networkCallback = null
    }

    @JvmOverloads
    fun startPeerHost(preserveActivePairingCredentials: Boolean = false) {
        peerHostManager.setHostModeSettingEnabled(true)
        val identity = DeviceIdentity.getOrCreate(applicationContext)
        val repo = SnowUiRepository.getInstance(applicationContext)
        val snowId = try {
            (deviceKeyIdentityOverrideForTest ?: repo.getPermanentDeviceKeyIdentity()).snowId
        } catch (_: Exception) {
            SnowUiRepository.deriveCanonicalSnowId(identity.deviceId)
        }
        peerHostManager.hubHttpUrlProvider = { repo.getDefaultHubUrl(allowDevLoopback = false) }
        peerHostManager.deviceKeyIdentityProvider = {
            deviceKeyIdentityOverrideForTest ?: try { repo.getPermanentDeviceKeyIdentity() } catch (_: Exception) { null }
        }
        peerHostManager.localDeviceIdProvider = { identity.deviceId }
        peerHostManager.onRendezvousSlotOpened = {
            ensureStandbyRelayForPairing()
        }
        peerHostManager.relayStandbyAwaiter = { timeout ->
            awaitStandbyRelayForPairing(timeout)
        }
        peerHostManager.onPeerAuthenticated = { event ->
            repo.onInboundPeerAuthenticated(event)
        }
        peerHostManager.onPeerDisconnected = { peerId ->
            repo.onInboundPeerDisconnected(peerId)
        }
        val tokenStorage = peerHostTokenStorageOverrideForTest ?: SharedPreferencesTokenStorage(
            applicationContext,
            prefName = SharedPreferencesTokenStorage.PEER_HOST_PREFS_NAME
        )
        val primaryTokenStorage = relayTokenStorageOverrideForTest ?: SharedPreferencesTokenStorage(applicationContext)
        val transferDir = java.io.File(applicationContext.filesDir, "peer_transfers").apply { mkdirs() }
        // Wire clipboard callbacks BEFORE enableHostMode so initial startup peers never see null callbacks
        peerHostManager.clipboardBufferListProvider = { limit ->
            repo.exportClipboardBufferMaps(limit)
        }
        peerHostManager.clipboardImageFileLookupProvider = { itemId, _ ->
            val cacheDir = org.snow.capabilities.ClipboardHandler.getClipboardCacheDir(applicationContext)
            repo.findCachedClipboardImageFile(cacheDir, itemId)
        }
        peerHostManager.onInboundClipboardUpdate = { callerId, action, data ->
            repo.onInboundPeerClipboardEvent(callerId, action, data)
        }
        peerHostManager.hostNetworkMetaProvider = {
            repo.getLocalNetworkHeadMeta()
        }
        peerHostManager.federatedNetworkIdsProvider = {
            repo.getLinkedFederatedNetworkIds()
        }
        peerHostManager.onNetworkNegotiationOutcomeCallback = { outcome ->
            repo.handleHostNegotiationOutcome(outcome)
        }
        peerHostManager.networkControlHandler = { action, callerId, data ->
            repo.handleInboundNetworkControlAction(callerId, action, data)
        }
        val success = peerHostManager.enableHostMode(
            port = peerHostPortOverrideForTest ?: org.snow.network.AndroidPeerHostManager.DEFAULT_HOST_PORT,
            tokenStorage = tokenStorage,
            dispatcher = capabilityDispatcher,
            localDeviceId = identity.deviceId,
            manifestProvider = { org.snow.network.DeviceNode.buildAndroidManifest(applicationContext).toMap() },
            parentScope = serviceScope,
            mediaPort = peerMediaPortOverrideForTest ?: org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT,
            snowId = snowId,
            networkId = repo.getEffectiveNetworkId(),
            transferStorageDir = transferDir,
            perDeviceProfileProvider = { peerDevId ->
                repo.savedDevices.value.find { it.deviceId.equals(peerDevId, ignoreCase = true) }?.permissionProfile
                    ?: capabilityDispatcher.activePermissionProfile
            },
            onHostNetworkUpdated = { netId ->
                repo.applyHostNegotiatedNetworkId(netId)
            },
            secondaryTokenStorage = primaryTokenStorage,
            commitReceivedFileCallback = { partFile, fileName ->
                repo.commitPeerMediaUploadToUserStorage(partFile, fileName)
            },
            preservePairingCredentials = preserveActivePairingCredentials
        )
        if (success) {
            val hs = peerHostManager.hostState.value
            discoveryManager.startPeerHostBeacon(
                deviceId = identity.deviceId,
                deviceName = identity.deviceName,
                port = peerHostManager.activePort,
                transferPort = peerHostManager.activeMediaPort,
                certFingerprint = hs.certFingerprint,
                snowId = snowId,
                candidateIpsProvider = { peerHostManager.enumerateLocalIpv4Candidates() }
            )
            updateNotification("Peer Host Active on Port ${peerHostManager.activePort}")
            ensureStandbyRelayForPairing()
        }
    }

    fun stopPeerHost() {
        discoveryManager.stopPeerHostBeacon()
        peerHostManager.setHostModeSettingEnabled(false)
        peerHostManager.disableHostMode()
        updateNotification("Peer Host Stopped")
    }

    private val binder = LocalBinder()

    inner class LocalBinder : Binder() {
        val service: SnowForegroundService
            get() = this@SnowForegroundService
    }

    override fun onBind(intent: Intent?): IBinder {
        return binder
    }

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        _isServiceRunningFlow.value = true
        createNotificationChannel()
        registerNetworkCallback()
        registerUsbBroadcastReceiver()
        val settingsPrefs = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
        val savedProfile = settingsPrefs.getString(
            SnowUiRepository.PREF_KEY_PERMISSION_PROFILE,
            settingsPrefs.getString("active_permission_profile", "full_control")
        ) ?: "full_control"
        capabilityDispatcher.activePermissionProfile = savedProfile
        org.snow.ui.SnowUiRepository.getInstance(applicationContext).bindService(this)
        attachInboundRequestDispatcher(client)
        val initialRepo = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
        if (initialRepo.savedDevices.value.any { it.isPhone } &&
            !getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE).getBoolean(PREF_USER_DISCONNECTED, false) &&
            !peerHostManager.isHostModeActive()
        ) {
            try {
                startPeerHost(preserveActivePairingCredentials = true)
            } catch (_: Throwable) {
            }
        }
        androidRemoteMcpController.startIfEnabled()
        if (!getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE).getBoolean(PREF_USER_DISCONNECTED, false)) {
            ensurePersistentRelaySupervisor()
        }
        adoptedNetObserverJob?.cancel()
        adoptedNetObserverJob = serviceScope.launch {
            val repo = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
            var initialized = false
            var lastNet = repo.adoptedNetworkId.value?.trim()?.uppercase()
            repo.adoptedNetworkId.collectLatest { updated ->
                val normNet = updated?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
                if (!initialized) {
                    initialized = true
                    lastNet = normNet
                    return@collectLatest
                }
                if (normNet == lastNet) return@collectLatest
                lastNet = normNet
                val relayPrefs = getSharedPreferences("snow_relay_security", Context.MODE_PRIVATE)
                relayPrefs.edit()
                    .apply {
                        if (normNet != null) putString(PREF_RELAY_NETWORK_ID, normNet)
                        else remove(PREF_RELAY_NETWORK_ID)
                    }
                    .remove(PREF_RELAY_HUB_TOKEN)
                    .remove(PREF_RELAY_HUB_TOKEN_EXPIRES_AT)
                    .apply()
                peerHostManager.setConfiguredNetworkId(normNet)
                val prefs = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
                val relayEnabled = prefs.getBoolean(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENABLED, true)
                if (relayEnabled && !userDisconnected &&
                    (relayClient != null || hasPinnedRelayPeerTarget() || isStandbyRelayPairingEligible())
                ) {
                    val endpoint = resolveEffectiveRelayEndpoint(prefs.getString(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENDPOINT, null))
                    startRelay(endpoint)
                }
            }
        }
        savedDevicesObserverJob?.cancel()
        savedDevicesObserverJob = serviceScope.launch {
            val repo = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
            var initialized = false
            var lastKeys = emptySet<String>()
            repo.savedDevices.collectLatest { list ->
                if (list.any { it.isPhone } && !peerHostManager.isHostModeActive() && !userDisconnected) {
                    try {
                        startPeerHost(preserveActivePairingCredentials = true)
                    } catch (_: Throwable) {
                    }
                }
                val keys = list.map { "${it.deviceId}|${it.snowId.orEmpty()}".lowercase(java.util.Locale.ROOT) }.toSet()
                if (!initialized) {
                    initialized = true
                    lastKeys = keys
                    return@collectLatest
                }
                if (keys == lastKeys) return@collectLatest
                lastKeys = keys
                if (isPersistentRelayEligible()) {
                    val existingRc = relayClient
                    if (existingRc == null || existingRc.reachabilityState.value != org.snow.network.ReachabilityState.ONLINE_RELAYED) {
                        ensurePersistentRelaySupervisor()
                    } else if (existingRc.needsRoutingRefresh(
                            repo.getAllEffectiveNetworkIds(),
                            repo.getAllPairedPeerSnowIds(),
                            repo.getLinkedFederatedNetworkIds()
                        )
                    ) {
                        val relaySettingsPrefs = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
                        val ep = resolveEffectiveRelayEndpoint(relaySettingsPrefs.getString(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENDPOINT, null))
                        if (ep.isNotBlank()) startRelay(ep)
                    }
                }
            }
        }
    }

    val androidRemoteMcpController: org.snow.mcp.AndroidRemoteMcpController by lazy {
        val repo = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
        org.snow.mcp.AndroidRemoteMcpController(
            appContext = applicationContext,
            capabilityDispatcher = capabilityDispatcher,
            settingsPrefsName = org.snow.ui.SnowUiRepository.PREFS_SETTINGS,
            deviceKeyProvider = { repo.getPermanentDeviceKeyIdentity() },
            hubHttpUrlProvider = { repo.getDefaultHubUrl(allowDevLoopback = false) },
            networkIdProvider = { repo.getEffectiveNetworkId() },
            peerDirectoryProvider = { buildMcpPeerDirectory(repo) },
            peerActionForwarder = { targetId, action, params, _ ->
                executePeerActionForward(repo, targetId, action, params)
            },
            onLocalApprovalsUpdated = {
                repo.syncMergedPendingApprovals()
            },
            localClipboardBufferHandler = { action, params ->
                repo.executeLocalClipboardBufferAction(action, params)
            },
            localFileTransferHandler = { params ->
                repo.executeLocalTransferFile(params)
            }
        )
    }

    private fun buildMcpPeerDirectory(repo: org.snow.ui.SnowUiRepository): List<org.snow.mcp.McpPeerDescriptor> {
        val saved = repo.savedDevices.value
        val authHostPeers = peerHostManager.listAuthenticatedPeers().toSet()
        val clientAuth = client.authState.value as? AuthState.Authenticated
        val activeClientPeer = if (client.connectionState.value == ConnectionState.CONNECTED && clientAuth != null) {
            clientAuth.peerDeviceId?.takeIf { it.isNotBlank() } ?: client.activeTargetDeviceId()
        } else {
            null
        }
        val relayOnline = relayClient?.reachabilityState?.value == org.snow.network.ReachabilityState.ONLINE_RELAYED
        val activeRelay = relayClient?.takeIf { relayOnline || it.isSessionAndTunnelVerified() }
        val descriptors = linkedMapOf<String, org.snow.mcp.McpPeerDescriptor>()

        for (dev in saved) {
            val matchedClient = activeClientPeer != null && (
                dev.deviceId.equals(activeClientPeer, ignoreCase = true) ||
                    dev.host.equals(client.currentTargetHost, ignoreCase = true)
                )
            val pooledClient = getConnectedPeerClient(dev.deviceId)
            val matchedPooledClient = pooledClient != null
            val matchedHostPeer = authHostPeers.any { it.equals(dev.deviceId, ignoreCase = true) }
            val hasPinnedPeerTrust = !dev.certFingerprint.isNullOrBlank() ||
                (activeRelay != null && !activeRelay.resolveExpectedPeerFingerprint(dev.deviceId).isNullOrBlank())
            val matchedRelay = activeRelay != null && (
                activeRelay.isPeerTunnelEstablished(dev.deviceId) ||
                    (relayOnline && (hasPinnedPeerTrust || activeRelay.targetPeerId.equals(dev.deviceId, ignoreCase = true)))
                )
            val isOnline = matchedClient || matchedPooledClient || matchedHostPeer || matchedRelay
            val transport = when {
                matchedClient -> org.snow.network.TransportClassifier.classifyRoute(host = client.currentTargetHost).wireName
                matchedPooledClient -> org.snow.network.TransportClassifier.classifyRoute(host = pooledClient!!.currentTargetHost).wireName
                matchedHostPeer -> "peer_host"
                matchedRelay -> "remote_relay"
                else -> "offline"
            }
            descriptors[dev.deviceId] = org.snow.mcp.McpPeerDescriptor(
                deviceId = dev.deviceId,
                snowId = dev.snowId ?: "",
                deviceName = dev.deviceName,
                deviceType = dev.deviceType,
                networkId = dev.networkId ?: "",
                isOnline = isOnline,
                transport = transport,
                isFederated = dev.relationship.equals("federated", ignoreCase = true)
            )
        }
        for ((pid, pWs) in peerClients) {
            if (pWs.connectionState.value == ConnectionState.CONNECTED &&
                pWs.authState.value is AuthState.Authenticated &&
                descriptors.keys.none { it.equals(pid, ignoreCase = true) }
            ) {
                val pAuth = pWs.authState.value as AuthState.Authenticated
                val effId = pAuth.peerDeviceId?.takeIf { it.isNotBlank() } ?: pid
                descriptors[effId] = org.snow.mcp.McpPeerDescriptor(
                    deviceId = effId,
                    snowId = pAuth.peerSnowId ?: "",
                    deviceName = pAuth.peerDeviceName ?: effId,
                    deviceType = pAuth.peerDeviceType ?: "android",
                    networkId = pAuth.peerNetworkId ?: (repo.getEffectiveNetworkId() ?: ""),
                    isOnline = true,
                    transport = org.snow.network.TransportClassifier.classifyRoute(host = pWs.currentTargetHost).wireName
                )
            }
        }
        for (pid in authHostPeers) {
            if (!descriptors.containsKey(pid)) {
                descriptors[pid] = org.snow.mcp.McpPeerDescriptor(
                    deviceId = pid,
                    deviceName = pid,
                    deviceType = "android",
                    networkId = repo.getEffectiveNetworkId() ?: "",
                    isOnline = true,
                    transport = "peer_host"
                )
            }
        }
        return descriptors.values.toList()
    }

    private suspend fun executePeerActionForward(
        repo: org.snow.ui.SnowUiRepository,
        targetId: String,
        action: String,
        params: Map<String, Any?>
    ): Pair<Map<String, Any?>?, String?> {
        val matchedSaved = repo.savedDevices.value.firstOrNull {
            it.deviceId.equals(targetId, ignoreCase = true) ||
                (!it.snowId.isNullOrBlank() && it.snowId.equals(targetId, ignoreCase = true))
        }
        val resolvedId = matchedSaved?.deviceId ?: targetId
        val localNet = repo.getEffectiveNetworkId()?.trim()?.uppercase().orEmpty()
        val targetNet = matchedSaved?.networkId?.trim()?.uppercase().orEmpty()
        if (localNet.isNotEmpty() && targetNet.isNotEmpty() && localNet != targetNet &&
            matchedSaved?.relationship?.equals("federated", ignoreCase = true) != true
        ) {
            return null to "PERMISSION_DENIED: Cross-network execution blocked between '$localNet' and '$targetNet'."
        }

        // 1. Direct authenticated incoming peer on Android Peer Host
        if (peerHostManager.listAuthenticatedPeers().any { it.equals(resolvedId, ignoreCase = true) }) {
            return peerHostManager.sendRequestToPeer(resolvedId, action, params)
        }

        // 2. Direct authenticated pooled outbound WebSocket client session
        getConnectedPeerClient(resolvedId)?.let { pooledWs ->
            val deferred = kotlinx.coroutines.CompletableDeferred<Pair<Map<String, Any?>?, String?>>()
            pooledWs.sendRequest(action = action, data = params) { msg ->
                deferred.complete(unwrapPeerReply(msg, unwrapRelayEnvelope = false))
            }
            return kotlinx.coroutines.withTimeoutOrNull(22_000L) { deferred.await() }
                ?: (null to "TIMEOUT: Peer '$resolvedId' timed out executing '$action'.")
        }

        // 3. Direct authenticated primary WebSocket client session to target
        val clientAuth = client.authState.value as? AuthState.Authenticated
        val activePrimaryId = clientAuth?.peerDeviceId ?: client.activeTargetDeviceId()
        val isPrimaryDirectTarget = client.connectionState.value == ConnectionState.CONNECTED && clientAuth != null && (
            activePrimaryId?.equals(resolvedId, ignoreCase = true) == true ||
                (matchedSaved != null && matchedSaved.host.equals(client.currentTargetHost, ignoreCase = true))
            )
        if (isPrimaryDirectTarget) {
            val deferred = kotlinx.coroutines.CompletableDeferred<Pair<Map<String, Any?>?, String?>>()
            client.sendRequest(action = action, data = params) { msg ->
                deferred.complete(unwrapPeerReply(msg, unwrapRelayEnvelope = false))
            }
            return kotlinx.coroutines.withTimeoutOrNull(22_000L) { deferred.await() }
                ?: (null to "TIMEOUT: Peer '$resolvedId' timed out executing '$action'.")
        }

        // 4. Verified end-to-end encrypted multiplexed Remote Relay tunnel
        val rc = relayClient
        if (rc != null && rc.reachabilityState.value == org.snow.network.ReachabilityState.ONLINE_RELAYED) {
            val isDirectPinnedTarget = rc.targetPeerId.equals(resolvedId, ignoreCase = true) ||
                rc.isPeerTunnelEstablished(resolvedId) ||
                !rc.resolveExpectedPeerFingerprint(resolvedId).isNullOrBlank()
            if (isDirectPinnedTarget) {
                val deferred = kotlinx.coroutines.CompletableDeferred<Pair<Map<String, Any?>?, String?>>()
                val sendOk = rc.sendRequest(targetPeerId = resolvedId, action = action, data = params) { msg ->
                    deferred.complete(unwrapPeerReply(msg, unwrapRelayEnvelope = false))
                }
                if (sendOk) {
                    return kotlinx.coroutines.withTimeoutOrNull(22_000L) { deferred.await() }
                        ?: (null to "TIMEOUT: Remote peer '$resolvedId' timed out executing '$action'.")
                }
            }
        }

        // 5. Fallback relay request via connected primary client or unpinned relay if available
        if (client.connectionState.value == ConnectionState.CONNECTED && clientAuth != null) {
            val deferred = kotlinx.coroutines.CompletableDeferred<Pair<Map<String, Any?>?, String?>>()
            client.sendRequest(
                action = "peer_relay_request",
                data = mapOf(
                    "target_device_id" to resolvedId,
                    "action" to action,
                    "data" to params,
                    "hop_limit" to 2
                )
            ) { msg ->
                deferred.complete(unwrapPeerReply(msg, unwrapRelayEnvelope = true))
            }
            return kotlinx.coroutines.withTimeoutOrNull(22_000L) { deferred.await() }
                ?: (null to "TIMEOUT: Peer '$resolvedId' timed out executing '$action'.")
        }

        if (rc != null && rc.reachabilityState.value == org.snow.network.ReachabilityState.ONLINE_RELAYED) {
            val deferred = kotlinx.coroutines.CompletableDeferred<Pair<Map<String, Any?>?, String?>>()
            val sendOk = rc.sendRequest(
                action = "peer_relay_request",
                data = mapOf(
                    "target_device_id" to resolvedId,
                    "action" to action,
                    "data" to params,
                    "hop_limit" to 2
                )
            ) { msg ->
                deferred.complete(unwrapPeerReply(msg, unwrapRelayEnvelope = true))
            }
            if (!sendOk) {
                return null to "DEVICE_OFFLINE: Failed dispatching via remote relay tunnel."
            }
            return kotlinx.coroutines.withTimeoutOrNull(22_000L) { deferred.await() }
                ?: (null to "TIMEOUT: Remote peer '$resolvedId' timed out executing '$action'.")
        }

        return null to "DEVICE_OFFLINE: Target device '$resolvedId' is unreachable on all transports."
    }

    private fun unwrapPeerReply(
        msg: org.snow.protocol.SnowMessage,
        unwrapRelayEnvelope: Boolean
    ): Pair<Map<String, Any?>?, String?> {
        if (!msg.isSuccess) {
            val errTxt = msg.error?.let { "${it.code}: ${it.message}" }
                ?: (msg.payload?.get("error")?.toString() ?: "Peer returned error.")
            return null to errTxt
        }
        val payload = msg.payload ?: emptyMap()
        if (!unwrapRelayEnvelope) {
            return payload to null
        }
        val status = (payload["status"] as? String)?.lowercase().orEmpty()
        if (status != "success" && status.isNotEmpty()) {
            val err = (payload["error"] as? String) ?: status.uppercase()
            return null to "$status: $err"
        }
        @Suppress("UNCHECKED_CAST")
        val inner = payload["data"] as? Map<String, Any?> ?: payload
        return inner to null
    }

    /**
     * Build live capability manifest reflecting current runtime/foreground state
     * and transmit over active authenticated WSS session.
     */
    fun updateManifest() {
        if (client.connectionState.value == org.snow.network.ConnectionState.CONNECTED &&
            client.authState.value is org.snow.network.AuthState.Authenticated) {
            val liveManifest = org.snow.network.DeviceNode.buildAndroidManifest(applicationContext)
            client.sendManifestUpdate(liveManifest)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_AUTO_CONNECT -> {
                _isServiceRunningFlow.value = true
                userDisconnected = false
                isUserDisconnected = false
                getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
                    .edit()
                    .putBoolean(PREF_USER_DISCONNECTED, false)
                    .apply()

                ServiceCompat.startForeground(
                    this,
                    NOTIFICATION_ID,
                    buildNotification("Auto-connecting to SNOW desktop..."),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
                )

                discoveryManager.startListening()
                startObservingState()
                startObservingDiscovery()
                startObservingAuth()
                ensurePersistentRelaySupervisor()
                executeAutoConnectCascade()
            }
            ACTION_CONNECT -> {
                _isServiceRunningFlow.value = true
                userDisconnected = false
                isUserDisconnected = false
                getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
                    .edit()
                    .putBoolean(PREF_USER_DISCONNECTED, false)
                    .apply()
                autoConnectJob?.cancel()
                val host = intent.getStringExtra(EXTRA_HOST) ?: "127.0.0.1"
                val port = intent.getIntExtra(EXTRA_PORT, Constants.DEFAULT_PORT)
                val targetDeviceId = intent.getStringExtra(EXTRA_DEVICE_ID)
                val handshakeModeName = intent.getStringExtra(EXTRA_HANDSHAKE_MODE)
                val handshakeMode = handshakeModeName?.let {
                    try {
                        org.snow.network.ConnectionHandshakeMode.valueOf(it)
                    } catch (_: Exception) {
                        null
                    }
                } ?: org.snow.network.ConnectionHandshakeMode.STANDARD_OR_AUTO

                // In Android 8.0+ (and strictly enforced in Android 14/16), any service
                // invoked via startForegroundService MUST call startForeground() synchronously
                // in onStartCommand() to satisfy the OS timeout contract.
                ServiceCompat.startForeground(
                    this,
                    NOTIFICATION_ID,
                    buildNotification("Connecting to $host:$port..."),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
                )

                discoveryManager.startListening()
                startObservingState()
                startObservingDiscovery()
                startObservingAuth()
                val activePrimaryId = (client.authState.value as? AuthState.Authenticated)
                    ?.peerDeviceId?.takeIf { it.isNotBlank() }
                    ?: client.activeTargetDeviceId()
                val primaryOccupiedByOther = !targetDeviceId.isNullOrBlank() &&
                    client.connectionState.value == ConnectionState.CONNECTED &&
                    client.authState.value is AuthState.Authenticated &&
                    !activePrimaryId.isNullOrBlank() &&
                    !activePrimaryId.equals(targetDeviceId, ignoreCase = true)
                if (primaryOccupiedByOther) {
                    connectPeerClient(host, port, targetDeviceId!!, handshakeMode)
                } else {
                    client.connect(host, port, targetDeviceId, handshakeMode)
                }
            }
            ACTION_START_SCREEN_SHARE -> {
                val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, android.app.Activity.RESULT_CANCELED)
                val resultData: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(EXTRA_RESULT_DATA, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(EXTRA_RESULT_DATA)
                }

                // 1. Elevate foreground service with FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION first
                ServiceCompat.startForeground(
                    this,
                    NOTIFICATION_ID,
                    buildScreenShareNotification(),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE or ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
                )

                // 2. Only after foreground elevation, obtain the MediaProjection
                val projectionManager = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as? android.media.projection.MediaProjectionManager
                val projection = if (resultCode == android.app.Activity.RESULT_OK && resultData != null) {
                    projectionManager?.getMediaProjection(resultCode, resultData)
                } else null

                if (projection != null) {
                    val targetIds = intent.getStringArrayListExtra(EXTRA_TARGET_IDS)?.toList().orEmpty()
                    val qualityProfile = org.snow.capabilities.ScreenQualityProfile.fromKey(
                        intent.getStringExtra(EXTRA_SCREEN_QUALITY)
                    )
                    liveScreenHandler.onRevoked = {
                        demoteScreenShareNotification()
                    }
                    val devIdentity = DeviceIdentity.getOrCreate(applicationContext)
                    val repo = SnowUiRepository.getInstance(applicationContext)
                    val screenTargets = repo.buildScreenTargetEndpoints(targetIds)
                    val senderModelName = android.os.Build.MODEL ?: devIdentity.deviceName
                    liveScreenHandler.relayMediaSenderForTarget = { endpoint, meta, jpegBytes ->
                        val rc = relayClient
                        if (endpoint.useRelay && rc != null && rc.reachabilityState.value == org.snow.network.ReachabilityState.ONLINE_RELAYED &&
                            endpoint.deviceId.isNotBlank()
                        ) {
                            if (!rc.isPeerTunnelEstablished(endpoint.deviceId)) {
                                serviceScope.launch(Dispatchers.IO) {
                                    rc.ensurePeerTunnel(endpoint.deviceId, timeoutMs = 8_000L)
                                }
                            }
                            rc.sendScreenFrame(endpoint.deviceId, meta, jpegBytes)
                        } else false
                    }
                    liveScreenHandler.relayMediaSender = { meta, jpegBytes ->
                        val rc = relayClient
                        if (rc != null && rc.reachabilityState.value == org.snow.network.ReachabilityState.ONLINE_RELAYED &&
                            (client.connectionState.value != ConnectionState.CONNECTED ||
                                DiscoveryManager.isRelayEndpoint(client.currentTargetHost))
                        ) {
                            var anySent = false
                            val targetsToFan = screenTargets.map { it.deviceId }.filter { it.isNotBlank() }
                                .ifEmpty { listOfNotNull(rc.targetPeerId.takeIf { it.isNotBlank() }) }
                            for (tid in targetsToFan) {
                                if (!rc.isPeerTunnelEstablished(tid)) {
                                    serviceScope.launch(Dispatchers.IO) {
                                        rc.ensurePeerTunnel(tid, timeoutMs = 8_000L)
                                    }
                                }
                                if (rc.sendScreenFrame(tid, meta, jpegBytes)) {
                                    anySent = true
                                }
                            }
                            anySent
                        } else false
                    }
                    val startPayload = mapOf(
                        "sender_name" to senderModelName,
                        "sender_platform" to "android",
                        "quality_profile" to qualityProfile.key,
                        "target_device_ids" to (screenTargets.map { it.deviceId }.filter { it.isNotBlank() }.ifEmpty { targetIds })
                    )
                    if (client.connectionState.value == ConnectionState.CONNECTED &&
                        client.authState.value is AuthState.Authenticated
                    ) {
                        client.sendRequest(
                            action = "screen_stream_start",
                            data = startPayload
                        ) {}
                    }
                    val inboundPeers = peerHostManager.listAuthenticatedPeers()
                    if (inboundPeers.isNotEmpty()) {
                        serviceScope.launch(Dispatchers.IO) {
                            for (pid in inboundPeers) {
                                if (targetIds.isEmpty() || targetIds.any { it.equals(pid, ignoreCase = true) }) {
                                    peerHostManager.sendRequestToPeer(pid, "screen_stream_start", startPayload)
                                }
                            }
                        }
                    }
                    if (screenTargets.isNotEmpty()) {
                        liveScreenHandler.startStreamingTargets(
                            projection = projection,
                            targets = screenTargets,
                            qualityProfile = qualityProfile,
                            senderDeviceId = devIdentity.deviceId,
                            senderName = senderModelName,
                            initialViewerCount = 1
                        )
                    } else {
                        val host = client.currentTargetHost.ifBlank { "127.0.0.1" }
                        liveScreenHandler.startStreaming(
                            projection = projection,
                            serverHost = host,
                            transferPort = repo.resolveActiveTransferPort(),
                            qualityProfile = qualityProfile,
                            targetIds = targetIds,
                            senderDeviceId = devIdentity.deviceId,
                            senderName = senderModelName,
                            initialViewerCount = 1
                        )
                    }
                } else {
                    org.snow.security.SafeLog.w("SnowForegroundService", "MediaProjection is null after elevation, cannot start screen share.")
                    demoteScreenShareNotification()
                }
            }
            ACTION_STOP_SCREEN_SHARE -> {
                val endpoints = liveScreenHandler.getActiveTargetEndpoints()
                if (endpoints.isNotEmpty()) {
                    endpoints.forEach { ep ->
                        liveScreenHandler.stopStreaming(ep.host, ep.transferPort)
                    }
                } else {
                    val host = client.currentTargetHost.takeIf { it.isNotBlank() }
                    val port = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
                        .resolveActiveTransferPort(client.activeTargetDeviceId())
                    liveScreenHandler.stopStreaming(host, port)
                }
                liveScreenHandler.stopStreaming()
                val stopPayload = mapOf("sender_device_id" to DeviceIdentity.getOrCreate(applicationContext).deviceId)
                if (client.connectionState.value == ConnectionState.CONNECTED && client.authState.value is AuthState.Authenticated) {
                    client.sendRequest("screen_stream_stop", stopPayload) {}
                }
                peerClients.values.forEach { pWs ->
                    if (pWs.connectionState.value == ConnectionState.CONNECTED && pWs.authState.value is AuthState.Authenticated) {
                        pWs.sendRequest("screen_stream_stop", stopPayload) {}
                    }
                }
                val inboundPeers = peerHostManager.listAuthenticatedPeers()
                if (inboundPeers.isNotEmpty()) {
                    serviceScope.launch(Dispatchers.IO) {
                        inboundPeers.forEach { pid ->
                            peerHostManager.sendRequestToPeer(pid, "screen_stream_stop", stopPayload)
                        }
                    }
                }
                relayClient?.let { rc ->
                    if (rc.isSessionAndTunnelVerified()) {
                        val fanTargets = (endpoints.map { it.deviceId } + listOfNotNull(rc.targetPeerId.takeIf { it.isNotBlank() }))
                            .filter { it.isNotBlank() }.distinct()
                        fanTargets.forEach { tid ->
                            if (rc.isPeerTunnelEstablished(tid)) {
                                rc.sendRequest(tid, "screen_stream_stop", stopPayload) {}
                            }
                        }
                    }
                }
                demoteScreenShareNotification()
            }
            ACTION_ONE_TIME_SCREEN_CAPTURE -> {
                val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, android.app.Activity.RESULT_CANCELED)
                val resultData: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(EXTRA_RESULT_DATA, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(EXTRA_RESULT_DATA)
                }

                // 1. Elevate foreground service with FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION first (Android 14+ prerequisite)
                ServiceCompat.startForeground(
                    this,
                    NOTIFICATION_ID,
                    buildScreenShareNotification(),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE or ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
                )

                // 2. Only after foreground elevation, obtain MediaProjection
                val projectionManager = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as? android.media.projection.MediaProjectionManager
                val projection = if (resultCode == android.app.Activity.RESULT_OK && resultData != null) {
                    projectionManager?.getMediaProjection(resultCode, resultData)
                } else null

                if (projection != null) {
                    org.snow.capabilities.ScreenCaptureHandler.activeMediaProjection = projection
                    org.snow.capabilities.ScreenCaptureHandler.isConsentGranted = true
                    org.snow.security.SafeLog.i("SnowForegroundService", "MediaProjection one-time consent active and service elevated.")

                    val host = client.currentTargetHost.ifBlank { "127.0.0.1" }
                    val handler = org.snow.capabilities.ScreenCaptureHandler(
                        context = applicationContext,
                        transferClientProvider = { transferClient }
                    ).apply {
                        relayClientProvider = { relayClient }
                    }
                    val useRelay = DiscoveryManager.isRelayEndpoint(host) ||
                        (client.connectionState.value != ConnectionState.CONNECTED && relayClient?.isSessionAndTunnelVerified() == true)
                    val relayPeer = org.snow.ui.SnowUiRepository.getInstance(applicationContext).resolveTargetPeerContext()?.deviceId ?: ""
                    val activePort = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
                        .resolveActiveTransferPort(relayPeer.takeIf { it.isNotBlank() } ?: client.activeTargetDeviceId())
                    serviceScope.launch {
                        try {
                            handler.captureScreen(host, activePort, relayMode = useRelay, targetPeerId = relayPeer)
                        } finally {
                            org.snow.capabilities.ScreenCaptureHandler.resetConsent()
                            demoteScreenShareNotification()
                        }
                    }
                } else {
                    org.snow.security.SafeLog.w("SnowForegroundService", "Failed obtaining MediaProjection for one-time capture.")
                    org.snow.capabilities.ScreenCaptureHandler.resetConsent()
                    demoteScreenShareNotification()
                }
            }
            ACTION_START_PEER_HOST -> {
                ServiceCompat.startForeground(
                    this,
                    NOTIFICATION_ID,
                    buildNotification("Direct Phone-to-Phone Host Mode Active"),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
                )
                startPeerHost()
            }
            ACTION_STOP_PEER_HOST -> {
                stopPeerHost()
            }
            ACTION_DISCONNECT -> {
                handleDisconnect()
            }
            else -> {
                if (intent == null && !isDisconnectedByUser(this)) {
                    // Sticky OS restart after process/memory reclaim: re-elevate foreground and resume auto-connect
                    ServiceCompat.startForeground(
                        this,
                        NOTIFICATION_ID,
                        buildNotification("Standing by for SNOW desktop..."),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
                    )
                    discoveryManager.startListening()
                    startObservingState()
                    startObservingDiscovery()
                    startObservingAuth()
                    executeAutoConnectCascade()
                } else {
                    // Defensive fallback: fulfill OS foreground contract immediately then cleanly stop.
                    ServiceCompat.startForeground(
                        this,
                        NOTIFICATION_ID,
                        buildNotification("SNOW Capability Bridge"),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
                    )
                    ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
        return if (isDisconnectedByUser(this) && !peerHostManager.isHostModeActive()) {
            START_NOT_STICKY
        } else {
            START_STICKY
        }
    }

    private fun startObservingState() {
        stateObserverJob?.cancel()
        stateObserverJob = serviceScope.launch {
            combine(client.connectionState, client.authState) { state, auth -> state to auth }
                .collectLatest { (state, auth) ->
                when (state) {
                    ConnectionState.DISCONNECTED -> {
                        if (!userDisconnected && client.autoReconnectEnabled) {
                            discoveryManager.startListening()
                        }
                        if (userDisconnected && !peerHostManager.isHostModeActive()) {
                            // Only remove the foreground notification when the user explicitly disconnected
                            ServiceCompat.stopForeground(this@SnowForegroundService, ServiceCompat.STOP_FOREGROUND_REMOVE)
                            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                            manager?.cancel(NOTIFICATION_ID)
                        } else {
                            val label = if (peerHostManager.isHostModeActive()) {
                                "Peer Host Active on Port ${peerHostManager.activePort}"
                            } else {
                                "Waiting for SNOW desktop..."
                            }
                            updateNotification(label)
                        }
                    }
                    ConnectionState.CONNECTING -> {
                        updateNotification("Connecting...")
                    }
                    ConnectionState.CONNECTED -> {
                        if (DiscoveryManager.shouldPauseDiscovery(state, auth, client.currentTargetHost)) {
                            discoveryManager.stopListening()
                            if (isPersistentRelayEligible()) {
                                ensurePersistentRelaySupervisor()
                            } else if (relayClient != null) {
                                SafeLog.i("SnowForegroundService", "Remote relay disabled; retiring redundant relay tunnel.")
                                stopRelay()
                            }
                            updateNotification("Connected to desktop")
                        } else if (auth is AuthState.ConnectedUnauthenticated) {
                            updateNotification("Connected — awaiting pairing...")
                        } else if (auth is AuthState.Authenticated) {
                            updateNotification("Connected via remote relay")
                        } else {
                            updateNotification("Authenticating...")
                        }
                    }
                    ConnectionState.RECONNECTING -> {
                        if (client.autoReconnectEnabled) {
                            discoveryManager.startListening()
                        }
                        updateNotification("Reconnecting...")
                    }
                }
            }
        }
    }

    internal fun getTargetConnectionMode(): String {
        return try {
            val targetId = client.activeTargetDeviceId() ?: ""
            val repo = org.snow.ui.SnowUiRepository.getInstance(applicationContext)
            if (targetId.isNotBlank()) {
                repo.savedDevices.value.find { it.deviceId.equals(targetId, ignoreCase = true) }?.connectionMode ?: "auto"
            } else {
                repo.savedDevices.value.firstOrNull {
                    it.host.equals(client.currentTargetHost, ignoreCase = true)
                }?.connectionMode ?: "auto"
            }
        } catch (_: Throwable) {
            "auto"
        }
    }

    private fun registerUsbBroadcastReceiver() {
        if (usbBroadcastReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                val act = intent?.action ?: return
                val isAttach = when (act) {
                    "android.hardware.usb.action.USB_STATE" -> {
                        intent.getBooleanExtra("connected", false) || intent.getBooleanExtra("configured", false)
                    }
                    Intent.ACTION_POWER_CONNECTED -> true
                    else -> false
                }
                if (isAttach) {
                    triggerFastUsbPromotionBurst()
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction("android.hardware.usb.action.USB_STATE")
            addAction(Intent.ACTION_POWER_CONNECTED)
            addAction(Intent.ACTION_POWER_DISCONNECTED)
        }
        ContextCompat.registerReceiver(this, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        usbBroadcastReceiver = receiver
    }

    internal fun triggerFastUsbPromotionBurst() {
        if (userDisconnected) return
        usbBurstJob?.cancel()
        usbBurstJob = serviceScope.launch {
            val delaysMs = longArrayOf(0L, 500L, 700L, 1000L, 1300L) // ~0ms, 500ms, 1200ms, 2200ms, 3500ms
            for (d in delaysMs) {
                if (d > 0L) delay(d)
                if (userDisconnected || isLoopbackHost(client.currentTargetHost)) break
                val promoted = try {
                    tryPromoteUsbIfReachable(force = true)
                } catch (_: Exception) {
                    false
                }
                if (promoted) break
            }
        }
    }

    internal suspend fun tryPromoteUsbIfReachable(force: Boolean = false): Boolean {
        val isConn = client.connectionState.value == ConnectionState.CONNECTED
        val isAuth = client.authState.value is AuthState.Authenticated
        val devKey = client.activeTargetDeviceId() ?: (client.authState.value as? AuthState.Authenticated)?.peerDeviceId ?: ""
        if (devKey.isNotBlank() && transportOrchestrator.hasActivePinnedTransfer(devKey)) {
            SafeLog.i("SnowForegroundService", "Skipping background USB promotion: large transfer pinned for [$devKey].")
            return false
        }
        val nowMs = clockMsProvider()
        val effectiveLastAttempt = if (force) Long.MIN_VALUE / 2 else lastUsbProbeAttemptMs
        if (!shouldProbeUsbPromotion(
                connectionMode = getTargetConnectionMode(),
                userDisconnected = userDisconnected,
                isConnected = isConn,
                isAuthenticated = isAuth,
                currentHost = client.currentTargetHost,
                nowMs = nowMs,
                lastAttemptMs = effectiveLastAttempt
            )
        ) {
            return false
        }
        lastUsbProbeAttemptMs = nowMs
        if (devKey.isNotBlank()) {
            transportOrchestrator.registerDiscovered(devKey, org.snow.network.TransportRoute.USB, "127.0.0.1", Constants.DEFAULT_PORT)
            transportOrchestrator.markProbing(devKey, org.snow.network.TransportRoute.USB)
        }
        if (!usbReachableProbe()) {
            if (devKey.isNotBlank()) {
                transportOrchestrator.markUnavailable(devKey, org.snow.network.TransportRoute.USB, "USB loopback tunnel unreachable.")
            }
            return false
        }
        // Preserve active Wi-Fi/Hotspot host before Make-Before-Break cutover to USB 127.0.0.1
        val currentHost = client.currentTargetHost.trim()
        val currentPort = client.currentTargetPort
        if (currentHost.isNotBlank() && !isLoopbackHost(currentHost) && !DiscoveryManager.isRelayEndpoint(currentHost)) {
            getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
                .edit()
                .putString(PREF_LAST_WIFI_HOST, currentHost)
                .putInt(PREF_LAST_WIFI_PORT, currentPort)
                .apply()
        }
        SafeLog.i("SnowForegroundService", "USB reverse tunnel detected on 127.0.0.1:${Constants.DEFAULT_PORT}; probing Make-Before-Break promotion...")
        if (devKey.isNotBlank()) {
            transportOrchestrator.setSwitching(devKey, true, "Probing USB • Zero Data")
        }
        val promo = client.probeAndPromoteEndpoint(
            newHost = "127.0.0.1",
            newPort = Constants.DEFAULT_PORT,
            targetDeviceId = client.activeTargetDeviceId(),
            timeoutMs = 2_500L,
            verifyPing = true
        )
        if (devKey.isNotBlank()) {
            if (promo.promoted) {
                transportOrchestrator.markVerified(
                    deviceId = devKey,
                    route = org.snow.network.TransportRoute.USB,
                    host = "127.0.0.1",
                    port = Constants.DEFAULT_PORT,
                    isActive = true
                )
            } else {
                transportOrchestrator.markUnavailable(
                    deviceId = devKey,
                    route = org.snow.network.TransportRoute.USB,
                    reason = promo.error ?: "USB standby verification failed."
                )
            }
            transportOrchestrator.setSwitching(devKey, false)
        }
        return promo.promoted
    }

    private fun startUsbPromotionLoop() {
        usbPromotionJob?.cancel()
        usbPromotionJob = serviceScope.launch {
            while (kotlinx.coroutines.currentCoroutineContext()[kotlinx.coroutines.Job]?.isActive == true && !userDisconnected) {
                delay(USB_PROBE_INTERVAL_MS)
                if (userDisconnected) break
                try {
                    tryPromoteUsbIfReachable(force = false)
                } catch (_: Exception) {
                }
            }
        }

        if (usbFallbackJob?.isActive != true) {
            usbFallbackJob = serviceScope.launch {
                var wasLoopbackConnected = isLoopbackHost(client.currentTargetHost) &&
                    client.connectionState.value != ConnectionState.DISCONNECTED
                client.connectionState.collectLatest { state ->
                    val currentHost = client.currentTargetHost
                    val loopbackDeadDuringReconnect = (state == ConnectionState.RECONNECTING) &&
                        wasLoopbackConnected &&
                        isLoopbackHost(currentHost) &&
                        !userDisconnected &&
                        !usbReachableProbe()
                    if (isLoopbackHost(currentHost) &&
                        (state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING)
                    ) {
                        wasLoopbackConnected = true
                    } else if ((state == ConnectionState.DISCONNECTED || loopbackDeadDuringReconnect) &&
                        wasLoopbackConnected && !userDisconnected
                    ) {
                        wasLoopbackConnected = false
                        val devKey = client.activeTargetDeviceId() ?: ""
                        if (devKey.isNotBlank()) {
                            transportOrchestrator.handleTransportLoss(
                                deviceId = devKey,
                                lostRoute = org.snow.network.TransportRoute.USB,
                                reason = "USB cable or ADB tunnel disconnected."
                            )
                        }
                        val effMode = org.snow.network.TransportMode.normalize(getTargetConnectionMode())
                            ?: org.snow.network.TransportMode.AUTO
                        if (effMode == org.snow.network.TransportMode.USB) {
                            SafeLog.w("SnowForegroundService", "USB disconnected while pinned to manual USB mode; failing closed.")
                            updateNotification("Manual USB route unavailable")
                        } else if (effMode != org.snow.network.TransportMode.REMOTE_ONLY &&
                            effMode != org.snow.network.TransportMode.REMOTE_RELAY
                        ) {
                            val prefs = getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
                            val discCandidate = discoveryManager.getCandidateForPairedDesktop()
                            val savedPair = resolveUsbFallbackTarget(
                                lastWifiHost = prefs.getString(PREF_LAST_WIFI_HOST, null),
                                lastWifiPort = prefs.getInt(PREF_LAST_WIFI_PORT, Constants.DEFAULT_PORT),
                                savedHost = prefs.getString(PREF_SAVED_HOST, null),
                                savedPort = prefs.getInt(PREF_SAVED_PORT, Constants.DEFAULT_PORT)
                            )
                            val fallback = when {
                                discCandidate != null && org.snow.network.TransportClassifier.isHotspotHostOrHint(discCandidate.ipAddress) ->
                                    discCandidate.ipAddress to discCandidate.port
                                savedPair != null && org.snow.network.TransportClassifier.isHotspotHostOrHint(savedPair.first) ->
                                    savedPair
                                discCandidate != null -> discCandidate.ipAddress to discCandidate.port
                                else -> savedPair
                            }
                            if (fallback != null && (
                                    !effMode.isSingleRouteOverride() ||
                                        effMode.targetRouteOrNull() == org.snow.network.TransportClassifier.classifyRoute(host = fallback.first)
                                    )
                            ) {
                                val fbBadge = org.snow.network.TransportClassifier.classifyTransportBadge(host = fallback.first)
                                SafeLog.i("SnowForegroundService", "USB disconnected; failing over to $fbBadge (${fallback.first}:${fallback.second}).")
                                prefs.edit()
                                    .putString(PREF_SAVED_HOST, fallback.first)
                                    .putInt(PREF_SAVED_PORT, fallback.second)
                                    .apply()
                                client.connect(fallback.first, fallback.second, client.activeTargetDeviceId())
                            } else {
                                executeAutoConnectCascade()
                            }
                        } else if (effMode == org.snow.network.TransportMode.REMOTE_ONLY ||
                            effMode == org.snow.network.TransportMode.REMOTE_RELAY
                        ) {
                            executeAutoConnectCascade()
                        }
                    }
                }
            }
        }
    }

    fun promoteLocalRouteFromDiscoveryIfAvailable(): Boolean {
        if (userDisconnected) return false
        val effMode = org.snow.network.TransportMode.normalize(getTargetConnectionMode())
            ?: org.snow.network.TransportMode.AUTO
        if (effMode == org.snow.network.TransportMode.REMOTE_ONLY ||
            effMode == org.snow.network.TransportMode.REMOTE_RELAY
        ) {
            return false
        }
        val devKey = client.activeTargetDeviceId() ?: ""
        if (devKey.isNotBlank() && transportOrchestrator.hasActivePinnedTransfer(devKey)) {
            return false
        }
        val currentHost = client.currentTargetHost.trim().lowercase()
        if (isLoopbackHost(currentHost)) {
            return false
        }
        // Kick off immediate USB loopback check alongside LAN/Hotspot discovery promotion
        if (effMode == org.snow.network.TransportMode.AUTO ||
            effMode == org.snow.network.TransportMode.LOCAL_ONLY ||
            effMode == org.snow.network.TransportMode.USB
        ) {
            serviceScope.launch {
                tryPromoteUsbIfReachable(force = true)
            }
        }
        val candidate = discoveryManager.getCandidateForPairedDesktop() ?: return false
        val candRoute = org.snow.network.TransportClassifier.classifyRoute(host = candidate.ipAddress)
        if (effMode.isSingleRouteOverride() && effMode.targetRouteOrNull() != candRoute) {
            return false
        }
        val curRoute = org.snow.network.TransportClassifier.classifyRoute(host = client.currentTargetHost)
        val isLocalAuth = client.connectionState.value == ConnectionState.CONNECTED &&
            client.authState.value is AuthState.Authenticated &&
            !DiscoveryManager.isRelayEndpoint(client.currentTargetHost) &&
            (curRoute.priority < candRoute.priority ||
                (client.currentTargetHost == candidate.ipAddress && client.currentTargetPort == candidate.port))
        if (isLocalAuth) {
            return false
        }
        val orchId = devKey.ifBlank { candidate.deviceId }
        transportOrchestrator.registerDiscovered(orchId, candRoute, candidate.ipAddress, candidate.port, candidate.transferPort)
        // Make-Before-Break: when already connected (e.g. Relay or lower-priority Wi-Fi), probe standby socket first!
        if (client.connectionState.value == ConnectionState.CONNECTED &&
            client.authState.value is AuthState.Authenticated
        ) {
            serviceScope.launch {
                transportOrchestrator.setSwitching(orchId, true, "Probing ${candRoute.badge}")
                val res = client.probeAndPromoteEndpoint(
                    newHost = candidate.ipAddress,
                    newPort = candidate.port,
                    targetDeviceId = candidate.deviceId,
                    timeoutMs = 2_500L,
                    verifyPing = true
                )
                if (res.promoted) {
                    transportOrchestrator.markVerified(orchId, candRoute, candidate.ipAddress, candidate.port, isActive = true)
                } else {
                    transportOrchestrator.markUnavailable(orchId, candRoute, res.error ?: "Standby verification failed.")
                }
                transportOrchestrator.setSwitching(orchId, false)
            }
        } else {
            client.connect(candidate.ipAddress, candidate.port, candidate.deviceId)
        }
        return true
    }

    private fun startObservingDiscovery() {
        discoveryObserverJob?.cancel()
        discoveryObserverJob = serviceScope.launch {
            discoveryManager.peers.collectLatest { _ ->
                if (!DiscoveryManager.shouldPauseDiscovery(
                        client.connectionState.value,
                        client.authState.value,
                        client.currentTargetHost
                    )
                ) {
                    promoteLocalRouteFromDiscoveryIfAvailable()
                }
            }
        }
    }

    private fun startObservingAuth() {
        authObserverJob?.cancel()
        authObserverJob = serviceScope.launch {
            client.authState.collectLatest { auth ->
                if (auth is AuthState.Authenticated) {
                    val host = client.currentTargetHost
                    val port = client.currentTargetPort
                    val devKey = auth.peerDeviceId?.takeIf { it.isNotBlank() } ?: client.activeTargetDeviceId() ?: ""
                    if (host.isNotBlank()) {
                        val prefs = getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
                        val editor = prefs.edit()
                        if (!isLoopbackHost(host)) {
                            editor.putString(PREF_SAVED_HOST, host)
                                .putInt(PREF_SAVED_PORT, port)
                            if (!DiscoveryManager.isRelayEndpoint(host)) {
                                editor.putString(PREF_LAST_WIFI_HOST, host)
                                    .putInt(PREF_LAST_WIFI_PORT, port)
                            }
                        }
                        editor.apply()
                        if (devKey.isNotBlank()) {
                            val activeRoute = org.snow.network.TransportClassifier.classifyRoute(host = host)
                            transportOrchestrator.markVerified(
                                deviceId = devKey,
                                route = activeRoute,
                                host = host,
                                port = port,
                                isActive = true
                            )
                        }
                    }
                    startUsbPromotionLoop()
                }
            }
        }
    }

    internal fun handleDisconnect() {
        userDisconnected = true
        isUserDisconnected = true
        _isServiceRunningFlow.value = false
        getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_USER_DISCONNECTED, true)
            .apply()
        autoConnectJob?.cancel()
        autoConnectJob = null
        usbPromotionJob?.cancel()
        usbPromotionJob = null
        usbFallbackJob?.cancel()
        usbFallbackJob = null

        // 0. Stop live screen sharing & discovery beacon if active
        val activePort = try {
            org.snow.ui.SnowUiRepository.getInstance(applicationContext)
                .resolveActiveTransferPort(client.activeTargetDeviceId())
        } catch (_: Exception) {
            8766
        }
        liveScreenHandler.stopStreaming(client.currentTargetHost, activePort)
        discoveryManager.stopPeerHostBeacon()

        // 1. Cancel observers first so that DISCONNECTED state does NOT trigger updateNotification()
        peerHostManager.disableHostMode()
        stateObserverJob?.cancel()
        stateObserverJob = null
        discoveryObserverJob?.cancel()
        discoveryObserverJob = null
        authObserverJob?.cancel()
        authObserverJob = null

        // 2. Stop discovery listener
        discoveryManager.stopListening()

        // 3. Disconnect the WebSocket client and persistent relay tunnel (sends clean 1000 close frame)
        stopRelay()
        client.disconnect()
        peerClientObserverJobs.values.forEach { it.cancel() }
        peerClientObserverJobs.clear()
        peerClients.values.forEach { pWs ->
            pWs.disconnect()
            pWs.teardown()
        }
        peerClients.clear()

        // 4. Remove foreground service status and remove the notification
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)

        // 5. Explicitly cancel the notification to ensure OEM notification managers clear it immediately
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        manager?.cancel(NOTIFICATION_ID)

        // 6. Stop the service
        stopSelf()
    }

    private fun executeAutoConnectCascade() {
        autoConnectJob?.cancel()
        autoConnectJob = serviceScope.launch {
            SafeLog.i("SnowForegroundService", "Starting auto-connect cascade...")

            val autoConnectEnabled = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
                .getBoolean(SnowUiRepository.PREF_KEY_AUTO_CONNECT_ENABLED, true)
            if (!autoConnectEnabled) {
                SafeLog.i("SnowForegroundService", "Auto-connect cascade suppressed: Auto-Connect Nearby is disabled.")
                return@launch
            }

            if (client.connectionState.value == ConnectionState.CONNECTED &&
                client.authState.value is AuthState.Authenticated
            ) {
                return@launch
            }

            val effMode = org.snow.network.TransportMode.normalize(getTargetConnectionMode())
                ?: org.snow.network.TransportMode.AUTO

            // Step 1: USB Loopback (127.0.0.1:8765) when allowed by mode
            if (effMode in setOf(
                    org.snow.network.TransportMode.AUTO,
                    org.snow.network.TransportMode.LOCAL_ONLY,
                    org.snow.network.TransportMode.USB
                )
            ) {
                SafeLog.i("SnowForegroundService", "AutoConnect Step 1: Probing USB loopback 127.0.0.1:8765...")
                client.connect("127.0.0.1", Constants.DEFAULT_PORT)
                val usbAuth = withTimeoutOrNull(1800) {
                    client.authState.first { it is AuthState.Authenticated }
                }
                if (usbAuth != null) {
                    SafeLog.i("SnowForegroundService", "Connected & authenticated via USB loopback.")
                    ensurePersistentRelaySupervisor()
                    return@launch
                }
                if (effMode == org.snow.network.TransportMode.USB) {
                    SafeLog.w("SnowForegroundService", "AutoConnect stopped: pinned to manual USB mode and loopback unavailable.")
                    return@launch
                }
            }

            if (userDisconnected) return@launch

            val prefs = getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
            val savedHost = prefs.getString(PREF_SAVED_HOST, null)
            val savedPort = prefs.getInt(PREF_SAVED_PORT, Constants.DEFAULT_PORT)
            val lastWifiHost = prefs.getString(PREF_LAST_WIFI_HOST, null)
            val lastWifiPort = prefs.getInt(PREF_LAST_WIFI_PORT, Constants.DEFAULT_PORT)

            // Step 2: Saved local Hotspot / Wi-Fi endpoint prioritized strictly (Hotspot before Wi-Fi LAN)
            if (effMode !in setOf(org.snow.network.TransportMode.REMOTE_ONLY, org.snow.network.TransportMode.REMOTE_RELAY)) {
                val localSaved = listOfNotNull(
                    lastWifiHost?.trim()?.takeIf { it.isNotBlank() && !isLoopbackHost(it) && !DiscoveryManager.isRelayEndpoint(it) }?.let { it to lastWifiPort },
                    savedHost?.trim()?.takeIf { it.isNotBlank() && !isLoopbackHost(it) && !DiscoveryManager.isRelayEndpoint(it) }?.let { it to savedPort }
                ).distinctBy { "${it.first}:${it.second}" }
                    .sortedBy { (h, _) -> org.snow.network.TransportClassifier.classifyRoutePriority(host = h) }
                    .filter { (h, _) ->
                        !effMode.isSingleRouteOverride() ||
                            effMode.targetRouteOrNull() == org.snow.network.TransportClassifier.classifyRoute(host = h)
                    }

                for ((candHost, candPort) in localSaved) {
                    if (userDisconnected) return@launch
                    val candBadge = org.snow.network.TransportClassifier.classifyTransportBadge(host = candHost)
                    SafeLog.i("SnowForegroundService", "AutoConnect Step 2: Connecting to $candBadge ($candHost:$candPort)...")
                    client.connect(candHost, candPort)
                    val localAuth = withTimeoutOrNull(2500) {
                        client.authState.first { it is AuthState.Authenticated }
                    }
                    if (localAuth != null) {
                        SafeLog.i("SnowForegroundService", "Connected & authenticated via $candBadge.")
                        ensurePersistentRelaySupervisor()
                        return@launch
                    }
                }
            }

            if (userDisconnected) return@launch

            // Step 3: Bounded UDP discovery burst (12s), preferring Hotspot over Wi-Fi LAN
            if (effMode !in setOf(org.snow.network.TransportMode.REMOTE_ONLY, org.snow.network.TransportMode.REMOTE_RELAY)) {
                SafeLog.i("SnowForegroundService", "AutoConnect Step 3: Starting bounded UDP discovery (12s)...")
                discoveryManager.startListening()
                val discoveryConnected = withTimeoutOrNull(12000) {
                    while (isActive) {
                        val candidate = discoveryManager.getCandidateForPairedDesktop()
                        if (candidate != null) {
                            val candRoute = org.snow.network.TransportClassifier.classifyRoute(host = candidate.ipAddress)
                            if (!effMode.isSingleRouteOverride() || effMode.targetRouteOrNull() == candRoute) {
                                SafeLog.i("SnowForegroundService", "AutoConnect: Discovered ${candRoute.badge} ${candidate.ipAddress}:${candidate.port}")
                                client.connect(candidate.ipAddress, candidate.port, candidate.deviceId)
                                val connected = withTimeoutOrNull(3000) {
                                    client.authState.first { it is AuthState.Authenticated }
                                }
                                if (connected != null) return@withTimeoutOrNull true
                            }
                        }
                        delay(1000)
                    }
                    false
                }
                if (discoveryConnected == true) {
                    SafeLog.i("SnowForegroundService", "Connected & authenticated via UDP discovery.")
                    ensurePersistentRelaySupervisor()
                    return@launch
                }
                discoveryManager.stopListening()
                if (effMode.isSingleRouteOverride() || effMode == org.snow.network.TransportMode.LOCAL_ONLY) {
                    SafeLog.w("SnowForegroundService", "AutoConnect stopped: mode=${effMode.wireName} forbids remote relay fallback.")
                    return@launch
                }
            }

            if (userDisconnected) return@launch

            // Step 4: Saved Remote Relay or Built-in Render Hub fallback (always-on default = true)
            val settingsPrefs = getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
            val relayEnabled = settingsPrefs.getBoolean(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENABLED, true)
            val relayEndpoint = resolveEffectiveRelayEndpoint(settingsPrefs.getString(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENDPOINT, null))

            if ((relayEnabled || effMode == org.snow.network.TransportMode.REMOTE_ONLY || effMode == org.snow.network.TransportMode.REMOTE_RELAY) &&
                relayEndpoint.isNotBlank()
            ) {
                SafeLog.i("SnowForegroundService", "AutoConnect Step 4: Ensuring Render Hub / Remote Relay connection at $relayEndpoint...")
                startRelay(relayEndpoint)
            } else {
                SafeLog.i("SnowForegroundService", "AutoConnect Step 4: Remote relay explicitly disabled or endpoint missing.")
            }

            // Passive NetworkCallback remains registered (via registerNetworkCallback in onCreate)
            SafeLog.i("SnowForegroundService", "AutoConnect cascade completed; passive network callback active.")
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "SNOW Connection Service",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows live connection status of the SNOW capability bridge"
            }
            val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            manager?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(statusText: String): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingOpenApp = PendingIntent.getActivity(
            this,
            0,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val disconnectIntent = Intent(this, SnowForegroundService::class.java).apply {
            action = ACTION_DISCONNECT
        }
        val pendingDisconnect = PendingIntent.getService(
            this,
            1,
            disconnectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val pushClipIntent = Intent(this, org.snow.ui.ClipSyncActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
        }
        val pendingPushClip = PendingIntent.getActivity(
            this,
            2,
            pushClipIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("SNOW Capability Bridge")
            .setContentText(statusText)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentIntent(pendingOpenApp)
            .addAction(android.R.drawable.ic_menu_send, "Push Clipboard", pendingPushClip)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Disconnect", pendingDisconnect)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    private fun updateNotification(statusText: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        manager.notify(NOTIFICATION_ID, buildNotification(statusText))
    }

    private fun buildScreenShareNotification(): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingOpenApp = PendingIntent.getActivity(
            this,
            0,
            openAppIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopShareIntent = Intent(this, SnowForegroundService::class.java).apply {
            action = ACTION_STOP_SCREEN_SHARE
        }
        val pendingStopShare = PendingIntent.getService(
            this,
            3,
            stopShareIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("SNOW Live Screen Sharing")
            .setContentText("Active live screen sharing to desktop")
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentIntent(pendingOpenApp)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Stop Sharing", pendingStopShare)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }

    override fun onDestroy() {
        if (activeInstance === this) {
            activeInstance = null
        }
        _isServiceRunningFlow.value = false
        super.onDestroy()
        unregisterNetworkCallback()
        try {
            usbBroadcastReceiver?.let { unregisterReceiver(it) }
        } catch (_: Exception) {
        }
        usbBroadcastReceiver = null
        usbBurstJob?.cancel()
        usbBurstJob = null
        liveScreenHandler.stopStreaming()
        androidRemoteMcpController.stop()
        org.snow.ui.SnowUiRepository.getInstance(applicationContext).unbindService()
        discoveryManager.stopPeerHostBeacon()
        peerHostManager.disableHostMode()
        stateObserverJob?.cancel()
        stateObserverJob = null
        discoveryObserverJob?.cancel()
        discoveryObserverJob = null
        authObserverJob?.cancel()
        authObserverJob = null
        relayConnectJob?.cancel()
        relayConnectJob = null
        adoptedNetObserverJob?.cancel()
        adoptedNetObserverJob = null
        savedDevicesObserverJob?.cancel()
        savedDevicesObserverJob = null
        stopRelay()
        usbPromotionJob?.cancel()
        usbPromotionJob = null
        usbFallbackJob?.cancel()
        usbFallbackJob = null
        discoveryManager.stopListening()
        client.disconnect()
        client.teardown()
        peerClientObserverJobs.values.forEach { it.cancel() }
        peerClientObserverJobs.clear()
        peerClients.values.forEach { pWs ->
            pWs.disconnect()
            pWs.teardown()
        }
        peerClients.clear()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        manager?.cancel(NOTIFICATION_ID)
        serviceScope.cancel()
    }

    fun demoteScreenShareNotification() {
        if (client.connectionState.value == ConnectionState.CONNECTED) {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                buildNotification("Connected to desktop"),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            )
        } else if (!userDisconnected || peerHostManager.isHostModeActive()) {
            val label = if (peerHostManager.isHostModeActive()) {
                "Peer Host Active on Port ${peerHostManager.activePort}"
            } else {
                "Waiting for SNOW desktop..."
            }
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                buildNotification(label),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            )
        }
    }

    data class RelayAuthMaterial(
        val ticket: String = "",
        val bootstrapToken: String = "",
        val hubToken: String = ""
    )

    companion object {
        const val PREFS_ENDPOINT = "snow_endpoint_prefs"
        const val PREF_SAVED_HOST = "saved_host"
        const val PREF_SAVED_PORT = "saved_port"
        const val PREF_LAST_WIFI_HOST = "last_wifi_host"
        const val PREF_LAST_WIFI_PORT = "last_wifi_port"
        const val PREF_USER_DISCONNECTED = "user_disconnected"

        const val PREF_RELAY_BOOTSTRAP_TOKEN = "relay_bootstrap_token"
        const val PREF_RELAY_HUB_TOKEN = "relay_hub_token"
        const val PREF_RELAY_HUB_TOKEN_EXPIRES_AT = "relay_hub_token_expires_at"
        const val PREF_RELAY_NETWORK_ID = "relay_network_id"

        @JvmStatic
        fun toHttpHubBaseUrl(endpoint: String?): String {
            val clean = endpoint?.trim().orEmpty()
            if (clean.isBlank()) return ""
            val httpUrl = when {
                clean.startsWith("wss://", ignoreCase = true) -> "https://" + clean.substring(6)
                clean.startsWith("ws://", ignoreCase = true) -> "http://" + clean.substring(5)
                else -> clean
            }
            return httpUrl
                .removeSuffix("/v1/tunnel")
                .removeSuffix("/v1/tunnel/")
                .trimEnd('/')
        }

        const val USB_PROMOTION_COOLDOWN_MS = 1500L
        const val USB_PROBE_INTERVAL_MS = 2500L

        @JvmStatic
        fun isLoopbackHost(host: String?): Boolean {
            val clean = host?.trim()?.lowercase() ?: return false
            return clean in setOf("127.0.0.1", "localhost", "::1")
        }

        @JvmStatic
        fun shouldProbeUsbPromotion(
            connectionMode: String?,
            userDisconnected: Boolean,
            isConnected: Boolean,
            isAuthenticated: Boolean,
            currentHost: String?,
            nowMs: Long,
            lastAttemptMs: Long,
            cooldownMs: Long = USB_PROMOTION_COOLDOWN_MS
        ): Boolean {
            if (userDisconnected) return false
            val normMode = connectionMode?.trim()?.lowercase() ?: "auto"
            if (normMode in setOf("remote_only", "remote_relay", "hotspot", "wifi_lan")) return false
            if (!isConnected || !isAuthenticated) return false
            if (isLoopbackHost(currentHost)) return false
            if (lastAttemptMs != Long.MIN_VALUE / 2 && (nowMs - lastAttemptMs) < cooldownMs) return false
            return true
        }

        @JvmStatic
        fun resolveUsbFallbackTarget(
            lastWifiHost: String?,
            lastWifiPort: Int,
            savedHost: String?,
            savedPort: Int
        ): Pair<String, Int>? {
            val cleanLastWifi = lastWifiHost?.trim()?.takeIf { it.isNotBlank() && !isLoopbackHost(it) }
            if (cleanLastWifi != null) {
                return cleanLastWifi to (if (lastWifiPort in 1..65535) lastWifiPort else Constants.DEFAULT_PORT)
            }
            val cleanSaved = savedHost?.trim()?.takeIf { it.isNotBlank() && !isLoopbackHost(it) }
            if (cleanSaved != null) {
                return cleanSaved to (if (savedPort in 1..65535) savedPort else Constants.DEFAULT_PORT)
            }
            return null
        }

        @JvmStatic
        fun resolveEffectiveRelayEndpoint(
            savedEndpoint: String?,
            defaultHubUrl: String = SnowUiRepository.DEFAULT_BUILTIN_HUB_URL
        ): String {
            val cleanSaved = savedEndpoint?.trim().orEmpty()
            if (cleanSaved.isNotBlank()) {
                return SnowUiRepository.normalizeRelayUrl(cleanSaved)
            }
            return SnowUiRepository.normalizeRelayUrl(defaultHubUrl)
        }

        @JvmStatic
        fun resolveEffectiveRelayAuth(
            ticket: String?,
            bootstrapToken: String?,
            hubToken: String?
        ): RelayAuthMaterial? {
            val cleanHub = hubToken?.trim().orEmpty()
            if (cleanHub.isNotBlank()) return RelayAuthMaterial(hubToken = cleanHub)
            val cleanBootstrap = bootstrapToken?.trim().orEmpty()
            if (cleanBootstrap.isNotBlank()) return RelayAuthMaterial(bootstrapToken = cleanBootstrap)
            val cleanTicket = ticket?.trim().orEmpty()
            if (cleanTicket.isNotBlank()) return RelayAuthMaterial(ticket = cleanTicket)
            return null
        }

        const val CHANNEL_ID = "snow_connection_channel"
        const val NOTIFICATION_ID = 1001

        const val ACTION_CONNECT = "org.snow.action.CONNECT"
        const val ACTION_AUTO_CONNECT = "org.snow.action.AUTO_CONNECT"
        const val ACTION_DISCONNECT = "org.snow.action.DISCONNECT"
        const val ACTION_START_SCREEN_SHARE = "org.snow.action.START_SCREEN_SHARE"
        const val ACTION_STOP_SCREEN_SHARE = "org.snow.action.STOP_SCREEN_SHARE"
        const val ACTION_ONE_TIME_SCREEN_CAPTURE = "org.snow.action.ONE_TIME_SCREEN_CAPTURE"
        const val ACTION_START_PEER_HOST = "org.snow.action.START_PEER_HOST"
        const val ACTION_STOP_PEER_HOST = "org.snow.action.STOP_PEER_HOST"
        const val EXTRA_HOST = "org.snow.extra.HOST"
        const val EXTRA_PORT = "org.snow.extra.PORT"
        const val EXTRA_DEVICE_ID = "org.snow.extra.DEVICE_ID"
        const val EXTRA_HANDSHAKE_MODE = "org.snow.extra.HANDSHAKE_MODE"
        const val EXTRA_RESULT_CODE = "org.snow.extra.RESULT_CODE"
        const val EXTRA_RESULT_DATA = "org.snow.extra.RESULT_DATA"
        const val EXTRA_TARGET_IDS = "org.snow.extra.TARGET_IDS"
        const val EXTRA_SCREEN_QUALITY = "org.snow.extra.SCREEN_QUALITY"

        @Volatile
        var isUserDisconnected: Boolean = false

        private val _isServiceRunningFlow = MutableStateFlow(false)

        @JvmStatic
        val isServiceRunningFlow: StateFlow<Boolean> = _isServiceRunningFlow.asStateFlow()

        @JvmStatic
        fun isServiceRunning(): Boolean = _isServiceRunningFlow.value

        internal fun setServiceRunningForTest(running: Boolean) {
            _isServiceRunningFlow.value = running
        }

        @Volatile
        private var activeInstance: SnowForegroundService? = null

        @JvmStatic
        fun getActiveInstance(): SnowForegroundService? = activeInstance

        @JvmStatic
        fun setDisconnectedByUser(context: Context, disconnected: Boolean) {
            isUserDisconnected = disconnected
            activeInstance?.let { instance ->
                instance.userDisconnected = disconnected
                if (disconnected) {
                    instance.autoConnectJob?.cancel()
                    instance.autoConnectJob = null
                }
            }
            context.getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(PREF_USER_DISCONNECTED, disconnected)
                .apply()
        }

        fun isDisconnectedByUser(context: Context): Boolean {
            val prefs = context.getSharedPreferences(PREFS_ENDPOINT, Context.MODE_PRIVATE)
            return isUserDisconnected || prefs.getBoolean(PREF_USER_DISCONNECTED, false)
        }

        fun startAutoConnect(context: Context) {
            val intent = Intent(context, SnowForegroundService::class.java).apply {
                action = ACTION_AUTO_CONNECT
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        @JvmOverloads
        fun startConnect(
            context: Context,
            host: String,
            port: Int,
            targetDeviceId: String? = null,
            handshakeMode: org.snow.network.ConnectionHandshakeMode = org.snow.network.ConnectionHandshakeMode.STANDARD_OR_AUTO
        ) {
            val intent = Intent(context, SnowForegroundService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_HOST, host)
                putExtra(EXTRA_PORT, port)
                if (!targetDeviceId.isNullOrBlank()) {
                    putExtra(EXTRA_DEVICE_ID, targetDeviceId)
                }
                putExtra(EXTRA_HANDSHAKE_MODE, handshakeMode.name)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, SnowForegroundService::class.java).apply {
                action = ACTION_DISCONNECT
            }
            context.startService(intent)
        }

        @JvmOverloads
        fun startScreenShare(
            context: Context,
            resultCode: Int,
            data: Intent,
            targetDeviceIds: List<String> = emptyList(),
            qualityProfileKey: String = "balanced"
        ) {
            val intent = Intent(context, SnowForegroundService::class.java).apply {
                action = ACTION_START_SCREEN_SHARE
                putExtra(EXTRA_RESULT_CODE, resultCode)
                putExtra(EXTRA_RESULT_DATA, data)
                putExtra(EXTRA_SCREEN_QUALITY, qualityProfileKey)
                if (targetDeviceIds.isNotEmpty()) {
                    putStringArrayListExtra(EXTRA_TARGET_IDS, ArrayList(targetDeviceIds))
                }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stopScreenShare(context: Context) {
            val intent = Intent(context, SnowForegroundService::class.java).apply {
                action = ACTION_STOP_SCREEN_SHARE
            }
            context.startService(intent)
        }

        fun startOneTimeScreenCapture(context: Context, resultCode: Int, data: Intent) {
            val intent = Intent(context, SnowForegroundService::class.java).apply {
                action = ACTION_ONE_TIME_SCREEN_CAPTURE
                putExtra(EXTRA_RESULT_CODE, resultCode)
                putExtra(EXTRA_RESULT_DATA, data)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        internal fun resolveRelayTargetFingerprint(
            certPinStorage: org.snow.security.CertPinStorage,
            targetPeerId: String
        ): String? {
            val cleanTarget = targetPeerId.trim()
            if (cleanTarget.isNotBlank()) {
                val perDevice = certPinStorage.getPinnedFingerprintForDevice(cleanTarget)
                    ?.replace(":", "")?.replace(" ", "")?.trim()?.takeIf { it.isNotBlank() }
                if (perDevice != null) return perDevice
            }
            return if (certPinStorage.listPinnedDeviceIds().isEmpty()) {
                certPinStorage.getPinnedFingerprint()
                    ?.replace(":", "")?.replace(" ", "")?.trim()?.takeIf { it.isNotBlank() }
            } else {
                null
            }
        }

        internal fun resolveRelayTransferPort(deviceType: String?): Int {
            val clean = deviceType?.trim()?.lowercase()
            return if (clean == "phone" || clean == "android") {
                org.snow.network.AndroidPeerHostManager.DEFAULT_MEDIA_PORT
            } else {
                8766
            }
        }
    }
}
