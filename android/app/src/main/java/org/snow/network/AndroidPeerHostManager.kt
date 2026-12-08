package org.snow.network

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.capabilities.ClipboardHandler
import org.snow.protocol.ErrorCode
import org.snow.protocol.SnowError
import org.snow.security.AndroidSelfSignedCertGenerator
import org.snow.security.DeviceIdentity
import org.snow.security.DeviceKeyIdentity
import org.snow.security.DeviceKeyManager
import org.snow.security.EncryptedFilePeerHostCertStorage
import org.snow.security.PeerHostCertStorage
import org.snow.security.SafeLog
import org.snow.security.SharedPreferencesTokenStorage
import org.snow.security.TokenStorage
import org.snow.transfer.FileTransferClient
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Raw network interface candidate inspected for local IPv4 ranking.
 */
data class NetworkInterfaceCandidate(
    val interfaceName: String,
    val displayName: String? = null,
    val ipv4Address: String,
    val isUp: Boolean = true,
    val isLoopback: Boolean = false,
    val isPointToPoint: Boolean = false,
    val isVirtual: Boolean = false
)

/**
 * Live reactive state of the Android Direct Peer-Host service.
 */
data class PeerHostState(
    val isActive: Boolean = false,
    val ipAddress: String = "--",
    val candidateIps: List<String> = emptyList(),
    val port: Int = AndroidPeerHostManager.DEFAULT_HOST_PORT,
    val mediaPort: Int = AndroidPeerHostManager.DEFAULT_MEDIA_PORT,
    val certFingerprint: String = "--",
    val peerCount: Int = 0,
    val pairingPin: String? = null,
    val pinExpiresInSeconds: Long = 0L,
    val isPairingLocked: Boolean = false,
    val lockoutRemainingSeconds: Long = 0L,
    val errorMessage: String? = null,
    val networkId: String? = null
)

/**
 * Manages the lifecycle, reachability state, and socket bounds for Android Foreground Peer Host Mode.
 *
 * Guarantees:
 * - Thread-safe state transitions.
 * - Persists TLS keypair & X.509 certificate across restarts via [PeerHostCertStorage] (fails closed on corruption).
 * - Supports unified 60s single-use 6-digit pairing PIN (with 3-attempt lockout) and single-use QR `handshake_token` + `network_id`.
 * - Ranks usable hotspot/Wi-Fi local IPv4 addresses while excluding cellular, VPN, loopback, and link-local interfaces.
 * - Shuts down server sockets cleanly upon app/service lifecycle transitions.
 */
class AndroidPeerHostManager(
    private val certStorage: PeerHostCertStorage? = null
) {
    constructor(context: Context) : this(EncryptedFilePeerHostCertStorage(context)) {
        appContext = context.applicationContext
    }

    internal fun attachAppContextForTest(context: Context) {
        appContext = context.applicationContext
    }

    companion object {
        private const val TAG = "AndroidPeerHostManager"
        const val DEFAULT_HOST_PORT = 8767
        const val DEFAULT_MEDIA_PORT = 8769
        const val PIN_VALIDITY_MS = 60_000L // 60 seconds unified TTL
        const val HANDSHAKE_TOKEN_VALIDITY_MS = 60_000L // 60 seconds unified TTL
        const val MAX_FAILED_PIN_ATTEMPTS = 3
        const val LOCKOUT_COOLDOWN_MS = 60_000L
        const val IS_QUARANTINED = false

        val CANONICAL_NETWORK_ID_REGEX = Regex("^SNW-NET-[A-Z0-9]{8}$")
        private const val CANONICAL_HEX_CHARS = "0123456789ABCDEF"
        private val networkIdRandom = java.security.SecureRandom()

        fun isValidCanonicalNetworkId(networkId: String?): Boolean {
            val clean = networkId?.trim()?.uppercase() ?: return false
            return CANONICAL_NETWORK_ID_REGEX.matches(clean)
        }

        fun generateCanonicalNetworkId(): String {
            val sb = StringBuilder("SNW-NET-")
            repeat(8) {
                sb.append(CANONICAL_HEX_CHARS[networkIdRandom.nextInt(CANONICAL_HEX_CHARS.length)])
            }
            return sb.toString()
        }

        private val CELLULAR_PREFIXES = listOf("rmnet", "ccmni", "pdp", "wwan", "seth_lte", "svnet", "epdg", "clat", "v4-rmnet")
        private val VPN_PREFIXES = listOf("tun", "tap", "ppp", "wg", "ipsec", "vti", "utun", "nordlynx", "tailscale")
        private val VPN_DISPLAY_TOKEN_REGEX = Regex("""\b(tun\d*|tap\d*|ppp\d*|wg\d*|wireguard|openvpn|ipsec|nordlynx|tailscale|vpn)\b""")
        private val HOTSPOT_PREFIXES = listOf("ap", "swlan", "softap", "wifi_ap", "uap", "sap")
        private val WIFI_PREFIXES = listOf("wlan", "wifi", "wlp", "wlx", "ath", "ra")
        private val WIRED_USB_PREFIXES = listOf("eth", "rndis", "usb", "ncm", "en")

        fun isValidRoutableLocalIpv4(ipRaw: String): Boolean {
            val clean = ipRaw.trim()
            val parts = clean.split('.')
            if (parts.size != 4) return false
            val octets = parts.map { it.toIntOrNull() ?: return false }
            if (octets.any { it !in 0..255 }) return false
            val b0 = octets[0]
            val b1 = octets[1]
            if (b0 == 0 || b0 == 127) return false // Unspecified / loopback
            if (b0 == 169 && b1 == 254) return false // Link-local
            if (b0 >= 224) return false // Multicast / reserved
            return true
        }

        private fun isPrivateRfc1918(ip: String): Boolean {
            val parts = ip.split('.').mapNotNull { it.toIntOrNull() }
            if (parts.size != 4) return false
            val (a, b, _, _) = parts
            return a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168)
        }

        private fun isLikelyHotspotSubnet(ip: String): Boolean {
            return ip.startsWith("192.168.43.") ||
                ip.startsWith("192.168.49.") ||
                ip.startsWith("192.168.137.") ||
                ip.startsWith("172.20.10.")
        }

        /**
         * Deterministically rank eligible local IPv4 addresses for peer reachability:
         * 1. Hotspot / AP interfaces (ap0, swlan0, softap*, or secondary hotspot subnets)
         * 2. Wi-Fi interfaces (wlan0, wlan*, wifi*)
         * 3. Wired / tethered local interfaces (eth*, rndis*, usb*, ncm*)
         * 4. Other eligible non-excluded UP private interfaces
         * Excludes loopback, link-local, cellular (rmnet*, ccmni*, etc.), VPN/tunnels (tun*, wg*, etc.).
         */
        fun rankLocalIpv4Candidates(candidates: List<NetworkInterfaceCandidate>): List<String> {
            data class Scored(val ip: String, val tier: Int, val privateScore: Int, val ifaceOrder: String)

            val bestByIp = LinkedHashMap<String, Scored>()
            for (cand in candidates) {
                if (!cand.isUp || cand.isLoopback || cand.isVirtual) continue
                val ip = cand.ipv4Address.trim()
                if (!isValidRoutableLocalIpv4(ip)) continue

                val ifName = cand.interfaceName.trim().lowercase()
                val dispName = cand.displayName?.trim()?.lowercase().orEmpty()
                if (ifName == "lo" || ifName.startsWith("lo")) continue
                val isHotspot = HOTSPOT_PREFIXES.any { ifName.startsWith(it) } ||
                    (ifName.startsWith("wlan") && ifName != "wlan0" && isLikelyHotspotSubnet(ip)) ||
                    isLikelyHotspotSubnet(ip)
                if (!isHotspot && CELLULAR_PREFIXES.any { ifName.startsWith(it) || dispName.contains(it) }) continue
                if (!isHotspot && (VPN_PREFIXES.any { ifName.startsWith(it) } || VPN_DISPLAY_TOKEN_REGEX.containsMatchIn(dispName))) continue

                val isWifi = WIFI_PREFIXES.any { ifName.startsWith(it) } || dispName.contains("wi-fi") || dispName.contains("wifi")
                val isWiredUsb = WIRED_USB_PREFIXES.any { ifName.startsWith(it) }

                if (cand.isPointToPoint && !isHotspot && !isWifi && !isWiredUsb) continue

                val tier = when {
                    isHotspot -> 0
                    isWifi -> 1
                    isWiredUsb -> 2
                    else -> 3
                }
                val privateScore = if (isPrivateRfc1918(ip)) 0 else 1
                val ifaceSort = "${if (ifName == "ap0" || ifName == "swlan0" || ifName == "wlan0") "0" else "1"}_$ifName"
                val scored = Scored(ip = ip, tier = tier, privateScore = privateScore, ifaceOrder = ifaceSort)
                val prev = bestByIp[ip]
                if (prev == null ||
                    scored.tier < prev.tier ||
                    (scored.tier == prev.tier && scored.privateScore < prev.privateScore) ||
                    (scored.tier == prev.tier && scored.privateScore == prev.privateScore && scored.ifaceOrder < prev.ifaceOrder)
                ) {
                    bestByIp[ip] = scored
                }
            }

            return bestByIp.values
                .sortedWith(compareBy<Scored>({ it.tier }, { it.privateScore }, { it.ifaceOrder }, { it.ip }))
                .map { it.ip }
        }
    }

    data class EphemeralPin(
        val pin: String,
        val expiresAtMillis: Long,
        var isConsumed: Boolean = false
    )

    data class EphemeralHandshakeToken(
        val token: String,
        val expiresAtMillis: Long,
        val networkId: String? = null,
        var isConsumed: Boolean = false
    )

    data class MergeProposalRecord(
        val txId: String,
        val sourceNetworkId: String,
        val targetNetworkId: String,
        val survivingNetworkId: String,
        val sourceOwnerDeviceId: String,
        val targetOwnerDeviceId: String,
        var sourceOwnerApproved: Boolean = false,
        var targetOwnerApproved: Boolean = false,
        var status: String = "PENDING"
    )

    private val hostModeSettingEnabled = AtomicBoolean(false)
    private val isRunning = AtomicBoolean(false)
    private var appContext: Context? = null
    private var server: AndroidPeerHostServer? = null
    private var mediaServer: AndroidPeerMediaServer? = null
    private var currentEphemeralPin: EphemeralPin? = null
    private var currentHandshakeToken: EphemeralHandshakeToken? = null
    private var configuredSnowId: String? = null
    private var configuredNetworkId: String? = null
    private var configuredLocalDeviceId: String = ""
    private var onHostNetworkUpdatedCallback: ((String?) -> Unit)? = null
    @Volatile
    var onRendezvousSlotOpened: (() -> Unit)? = null

    @Volatile
    var relayStandbyAwaiter: (suspend (timeoutMs: Long) -> Boolean)? = null

    @Volatile
    private var cachedDispatcherForRelayPair: AndroidCapabilityDispatcher? = null
    @Volatile
    private var cachedTokenStorageForRelayPair: TokenStorage? = null
    @Volatile
    private var cachedSecondaryTokenStorageForRelayPair: TokenStorage? = null
    @Volatile
    private var cachedManifestProviderForRelayPair: (() -> Map<String, Any?>)? = null
    @Volatile
    private var cachedPerDeviceProfileProviderForRelayPair: ((String) -> String)? = null
    private val mergeProposals = java.util.concurrent.ConcurrentHashMap<String, MergeProposalRecord>()
    private var failedPinAttempts: Int = 0
    private var lockoutUntilMillis: Long = 0L
    internal var clockMillis: () -> Long = { System.currentTimeMillis() }
    private val secureRandom = java.security.SecureRandom()
    private val managerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeRendezvousRegisterJob: Job? = null
    @Volatile
    private var lastRegisteredRendezvousId: String? = null
    @Volatile
    private var lastRegisteredHandshakeToken: String? = null
    private val hubHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(12, TimeUnit.SECONDS)
            .writeTimeout(12, TimeUnit.SECONDS)
            .build()
    }

    @Volatile
    var onPeerAuthenticated: ((PeerAuthEvent) -> Unit)? = null

    @Volatile
    var onPeerDisconnected: ((peerDeviceId: String) -> Unit)? = null

    @Volatile
    var hostNetworkMetaProvider: (() -> Map<String, Any?>)? = null

    @Volatile
    var onNetworkNegotiationOutcomeCallback: ((NetworkNegotiationOutcome) -> Unit)? = null

    @Volatile
    var networkControlHandler: ((action: String, callerDeviceId: String, data: Map<String, Any?>) -> Pair<Map<String, Any?>?, SnowError?>)? = null

    @Volatile
    var federatedNetworkIdsProvider: (() -> List<String>)? = null

    @Volatile
    var hubHttpUrlProvider: (() -> String?)? = null

    @Volatile
    var deviceKeyIdentityProvider: (() -> DeviceKeyIdentity?)? = null

    @Volatile
    var localDeviceIdProvider: (() -> String?)? = null

    @Volatile
    internal var localIpEnumeratorForTest: (() -> List<String>)? = null

    @Volatile
    var rendezvousRegistrar: ((pin: String, handshakeToken: String?, snowId: String?, networkId: String?, ttlSeconds: Long) -> Unit)? = null

    private val _hostState = MutableStateFlow(PeerHostState())
    val hostState: StateFlow<PeerHostState> = _hostState.asStateFlow()

    var activePort: Int = DEFAULT_HOST_PORT
        private set

    var activeMediaPort: Int = DEFAULT_MEDIA_PORT
        private set

    val activeConnectionCount: Int
        get() = server?.getActiveConnectionCount() ?: 0

    fun getMediaServer(): AndroidPeerMediaServer? = mediaServer

    /**
     * Enumerate all usable local IPv4 addresses ranked deterministically (Hotspot -> Wi-Fi -> Wired/USB -> Other).
     */
    fun enumerateLocalIpv4Candidates(): List<String> {
        localIpEnumeratorForTest?.invoke()?.let { return it }
        return try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return emptyList()
            val rawCandidates = mutableListOf<NetworkInterfaceCandidate>()
            for (iface in interfaces) {
                for (addr in iface.inetAddresses) {
                    if (addr is Inet4Address) {
                        val host = addr.hostAddress ?: continue
                        rawCandidates.add(
                            NetworkInterfaceCandidate(
                                interfaceName = iface.name ?: "",
                                displayName = iface.displayName,
                                ipv4Address = host,
                                isUp = iface.isUp,
                                isLoopback = iface.isLoopback,
                                isPointToPoint = iface.isPointToPoint,
                                isVirtual = iface.isVirtual
                            )
                        )
                    }
                }
            }
            rankLocalIpv4Candidates(rawCandidates)
        } catch (_: Exception) {
            emptyList()
        }
    }

    /**
     * Resolve the highest-priority local IPv4 address for Wi-Fi or Hotspot interfaces.
     */
    fun getLocalIpv4Address(): String? = enumerateLocalIpv4Candidates().firstOrNull()

    /**
     * User-controlled setting to opt into Direct Phone-to-Phone Host Mode.
     * Defaults to false (OFF). Must be explicitly enabled by user action.
     */
    @Volatile
    var clipboardBufferListProvider: ((limit: Int) -> List<Map<String, Any?>>)? = null
        set(value) {
            field = value
            server?.clipboardBufferListProvider = value
        }

    @Volatile
    var clipboardImageFileLookupProvider: ((itemId: String, sha256: String?) -> File?)? = null

    @Volatile
    var onInboundClipboardUpdate: ((callerDeviceId: String, action: String, data: Map<String, Any?>) -> Unit)? = null
        set(value) {
            field = value
            server?.onInboundClipboardUpdate = value
        }

    fun setHostModeSettingEnabled(enabled: Boolean) {
        hostModeSettingEnabled.set(enabled)
        if (!enabled) {
            disableHostMode()
        }
        SafeLog.i(TAG, "Direct Phone-to-Phone Host Mode setting set to: $enabled")
    }

    fun isHostModeSettingEnabled(): Boolean = hostModeSettingEnabled.get()

    @Synchronized
    fun isPinLockedOut(): Boolean {
        val now = clockMillis()
        if (lockoutUntilMillis > now) return true
        if (lockoutUntilMillis > 0L && now >= lockoutUntilMillis) {
            lockoutUntilMillis = 0L
            failedPinAttempts = 0
        }
        return false
    }

    @Synchronized
    fun getRemainingLockoutSeconds(): Long {
        val rem = lockoutUntilMillis - clockMillis()
        return if (rem > 0L) (rem + 999L) / 1000L else 0L
    }

    /**
     * Generate an ephemeral single-use 6-digit pairing PIN with a 60-second validity window.
     * Enforces lockout cooldown across repeated dialog re-opens.
     */
    @Synchronized
    fun generatePairingPin(): String {
        val now = clockMillis()
        if (isPinLockedOut()) {
            val remSec = getRemainingLockoutSeconds()
            _hostState.value = _hostState.value.copy(
                pairingPin = null,
                pinExpiresInSeconds = 0L,
                isPairingLocked = true,
                lockoutRemainingSeconds = remSec,
                errorMessage = "Pairing temporarily locked for ${remSec}s due to repeated invalid attempts."
            )
            return ""
        }
        val pinVal = String.format("%06d", secureRandom.nextInt(1_000_000))
        currentEphemeralPin = EphemeralPin(
            pin = pinVal,
            expiresAtMillis = now + PIN_VALIDITY_MS,
            isConsumed = false
        )
        _hostState.value = _hostState.value.copy(
            pairingPin = pinVal,
            pinExpiresInSeconds = PIN_VALIDITY_MS / 1000L,
            isPairingLocked = false,
            lockoutRemainingSeconds = 0L,
            errorMessage = null
        )
        SafeLog.i(TAG, "Generated ephemeral 6-digit pairing PIN (valid for ${PIN_VALIDITY_MS / 1000L}s)")
        val activeHandshakeTok = currentHandshakeToken?.takeIf { !it.isConsumed && now <= it.expiresAtMillis }?.token
        scheduleRendezvousSlotRegistration(pin = pinVal, handshakeToken = activeHandshakeTok)
        return pinVal
    }

    @Synchronized
    fun cancelPairingPin() {
        currentEphemeralPin = null
        currentHandshakeToken = null
        lastRegisteredRendezvousId = null
        lastRegisteredHandshakeToken = null
        activeRendezvousRegisterJob?.cancel()
        activeRendezvousRegisterJob = null
        _hostState.value = _hostState.value.copy(
            pairingPin = null,
            pinExpiresInSeconds = 0L,
            isPairingLocked = isPinLockedOut(),
            lockoutRemainingSeconds = getRemainingLockoutSeconds()
        )
        SafeLog.i(TAG, "Cancelled active pairing PIN and handshake token.")
    }

    @Synchronized
    fun registerActivePairingOnRenderHub(pin: String? = null, handshakeToken: String? = null) {
        val now = clockMillis()
        val effectivePin = pin?.trim()?.takeIf { it.length == 6 && it.all(Char::isDigit) }
            ?: currentEphemeralPin?.takeIf { !it.isConsumed && now <= it.expiresAtMillis }?.pin.orEmpty()
        val effectiveHandshake = handshakeToken?.trim()?.takeIf { it.isNotBlank() }
            ?: currentHandshakeToken?.takeIf { !it.isConsumed && now <= it.expiresAtMillis }?.token
        if (effectivePin.isBlank() && effectiveHandshake.isNullOrBlank()) return
        scheduleRendezvousSlotRegistration(pin = effectivePin, handshakeToken = effectiveHandshake)
    }

    @Synchronized
    fun hasActivePairingCredential(): Boolean {
        val now = clockMillis()
        val hasPin = getCurrentEphemeralPinInfo() != null
        val hasHtok = currentHandshakeToken?.let { !it.isConsumed && now <= it.expiresAtMillis } == true
        return hasPin || hasHtok
    }

    fun handleRelayedPairRequest(
        data: Map<String, Any?>,
        remoteSourceId: String? = null
    ): Pair<Map<String, Any?>?, SnowError?> {
        val srv = server ?: buildHeadlessRelayedPairServer() ?: return null to SnowError(
            ErrorCode.UNAUTHORIZED,
            "Android Peer Host is not active to process pairing requests."
        )
        return srv.handlePairRequestMap(data, remoteHost = remoteSourceId)
    }

    @Synchronized
    private fun buildHeadlessRelayedPairServer(): AndroidPeerHostServer? {
        val ctx = appContext
        val disp = cachedDispatcherForRelayPair ?: ctx?.let { AndroidCapabilityDispatcher(it) { null } } ?: return null
        val primaryTok = cachedTokenStorageForRelayPair
            ?: ctx?.let { SharedPreferencesTokenStorage(it, SharedPreferencesTokenStorage.PEER_HOST_PREFS_NAME) }
            ?: return null
        val secondaryTok = cachedSecondaryTokenStorageForRelayPair
            ?: ctx?.let { SharedPreferencesTokenStorage(it) }
        val devId = localDeviceIdProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }
            ?: configuredLocalDeviceId.trim().takeIf { it.isNotBlank() }
            ?: ctx?.let { runCatching { DeviceIdentity.getOrCreate(it).deviceId }.getOrNull() }
            ?: return null
        val snowIdVal = configuredSnowId?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
            ?: deviceKeyIdentityProvider?.invoke()?.snowId
            ?: ctx?.let { runCatching { DeviceKeyManager(it).getOrCreate().snowId }.getOrNull() }
        val headless = AndroidPeerHostServer(
            requestedPort = activePort,
            tokenStorage = primaryTok,
            dispatcher = disp,
            localDeviceId = devId,
            manifestProvider = cachedManifestProviderForRelayPair ?: { emptyMap() },
            pinVerifier = { verifyAndConsumePairingPin(it) },
            handshakeTokenVerifier = { tok, net -> verifyAndConsumeHandshakeToken(tok, net) },
            hostSnowId = snowIdVal,
            hostNetworkId = configuredNetworkId,
            defaultMediaPort = activeMediaPort,
            hostNetworkIdProvider = { configuredNetworkId },
            pinDetailedVerifier = { verifyAndConsumePairingPinDetailed(it) },
            onNetworkNegotiated = { outcome ->
                val effectiveNet = outcome.effectiveHostNetworkId?.trim()?.uppercase()
                if (effectiveNet != null && effectiveNet != configuredNetworkId) {
                    setConfiguredNetworkId(effectiveNet)
                    onHostNetworkUpdatedCallback?.invoke(effectiveNet)
                }
                if (outcome.networkConflict && !outcome.mergeTxId.isNullOrBlank() &&
                    effectiveNet != null && !outcome.peerNetworkId.isNullOrBlank()
                ) {
                    mergeProposals[outcome.mergeTxId] = MergeProposalRecord(
                        txId = outcome.mergeTxId,
                        sourceNetworkId = effectiveNet,
                        targetNetworkId = outcome.peerNetworkId,
                        survivingNetworkId = outcome.survivingNetworkId ?: effectiveNet,
                        sourceOwnerDeviceId = devId,
                        targetOwnerDeviceId = outcome.peerDeviceId,
                        sourceOwnerApproved = false,
                        targetOwnerApproved = outcome.networkAction == "MERGE_APPROVAL_REQUIRED",
                        status = "PENDING"
                    )
                }
                try {
                    onNetworkNegotiationOutcomeCallback?.invoke(outcome)
                } catch (e: Exception) {
                    SafeLog.w(TAG, "onNetworkNegotiationOutcomeCallback error: ${e.message}")
                }
            },
            mergeDecisionHandler = { txId, decision, actingDev ->
                resolveMergeDecision(txId, decision, actingDev)
            },
            perDeviceProfileProvider = cachedPerDeviceProfileProviderForRelayPair,
            secondaryTokenStorage = secondaryTok,
            hostNetworkMetaProvider = hostNetworkMetaProvider,
            networkControlHandler = networkControlHandler
        )
        headless.onPeerAuthenticated = { event ->
            try {
                onPeerAuthenticated?.invoke(event)
            } catch (e: Exception) {
                SafeLog.w(TAG, "AndroidPeerHostManager headless onPeerAuthenticated error: ${e.message}")
            }
        }
        return headless
    }

    @Synchronized
    private fun resolveRendezvousNetworkId(): String {
        val current = configuredNetworkId?.trim()?.uppercase(Locale.ROOT)
        return if (current != null && isValidCanonicalNetworkId(current)) {
            current
        } else {
            ""
        }
    }

    private fun scheduleRendezvousSlotRegistration(pin: String, handshakeToken: String?) {
        val cleanPin = pin.trim()
        val cleanHtok = handshakeToken?.trim()?.takeIf { it.isNotBlank() }
        if (cleanPin.isBlank() && cleanHtok == null) return

        try {
            onRendezvousSlotOpened?.invoke()
        } catch (e: Exception) {
            SafeLog.w(TAG, "onRendezvousSlotOpened callback error: ${e.message}")
        }

        activeRendezvousRegisterJob?.cancel()
        activeRendezvousRegisterJob = managerScope.launch {
            coroutineScope {
                val rdvJob = async {
                    registerRendezvousSlotSync(
                        pin = cleanPin,
                        handshakeToken = cleanHtok,
                        timeoutMs = 12_000L
                    )
                }
                val standbyJob = async {
                    try {
                        relayStandbyAwaiter?.invoke(3_500L)
                    } catch (e: Exception) {
                        SafeLog.w(TAG, "Standby relay awaiter error: ${e.message}")
                        false
                    }
                }
                rdvJob.await()
                standbyJob.await()
            }
        }
    }

    /**
     * Synchronously register a PIN and/or handshake_token rendezvous slot on Render Hub with 1 retry.
     * Returns the assigned `rendezvous_id` on success, or `null` if unavailable/failed.
     */
    @JvmOverloads
    fun registerRendezvousSlotSync(
        pin: String? = null,
        handshakeToken: String? = null,
        hubUrlOverride: String? = null,
        timeoutMs: Long = 12_000L
    ): String? {
        val cleanPin = pin?.trim().orEmpty()
        val cleanHtok = handshakeToken?.trim()?.takeIf { it.isNotBlank() }
            ?: getCurrentHandshakeTokenInfo()?.first
        if (cleanPin.isBlank() && cleanHtok == null) return null

        val customRegistrar = rendezvousRegistrar
        val hubUrl = (hubUrlOverride ?: hubHttpUrlProvider?.invoke())?.trim()?.trimEnd('/')
        if (customRegistrar == null && hubUrl.isNullOrBlank()) {
            return null
        }
        try {
            onRendezvousSlotOpened?.invoke()
        } catch (e: Exception) {
            SafeLog.w(TAG, "onRendezvousSlotOpened callback error: ${e.message}")
        }

        val netId = resolveRendezvousNetworkId()
        val devKey = try {
            deviceKeyIdentityProvider?.invoke()
                ?: appContext?.let { DeviceKeyManager(it).getOrCreate() }
        } catch (e: Exception) {
            SafeLog.w(TAG, "DeviceKeyManager unavailable for rendezvous slot registration: ${e.message}")
            null
        }
        val snowId = configuredSnowId?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotBlank() }
            ?: devKey?.snowId
        val devId = localDeviceIdProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }
            ?: configuredLocalDeviceId.trim().takeIf { it.isNotBlank() }
            ?: appContext?.let { runCatching { DeviceIdentity.getOrCreate(it).deviceId }.getOrNull() }
            ?: ""
        val certFp = _hostState.value.certFingerprint
            .replace(":", "")
            .replace(" ", "")
            .trim()
            .uppercase(Locale.ROOT)
            .takeIf { it.length == 64 && it.all { ch -> ch in '0'..'9' || ch in 'A'..'F' } }
        val ttlSec = (PIN_VALIDITY_MS / 1000L).coerceIn(10L, 120L)

        if (customRegistrar != null) {
            return try {
                customRegistrar.invoke(cleanPin, cleanHtok, snowId, netId, ttlSec)
                lastRegisteredRendezvousId
            } catch (e: Exception) {
                SafeLog.w(TAG, "Custom rendezvous registrar error: ${e.message}")
                null
            }
        }
        if (hubUrl.isNullOrBlank() || devKey == null || devId.isBlank()) {
            return null
        }

        val deadlineMs = clockMillis() + timeoutMs.coerceAtLeast(1_500L)
        for (attempt in 0..1) {
            val remaining = deadlineMs - clockMillis()
            if (attempt > 0 && remaining < 800L) break
            val rdvId = openRendezvousSlotOnHub(
                hubBase = hubUrl,
                devKey = devKey,
                deviceId = devId,
                networkId = netId,
                snowId = snowId ?: devKey.snowId,
                certFingerprintHex = certFp,
                pin = cleanPin,
                handshakeToken = cleanHtok,
                ttlSeconds = ttlSec,
                callTimeoutMs = remaining.coerceIn(1_500L, 12_000L)
            )
            if (!rdvId.isNullOrBlank()) {
                lastRegisteredRendezvousId = rdvId
                lastRegisteredHandshakeToken = cleanHtok
                return rdvId
            }
            if (attempt == 0) {
                val pauseMs = minOf(350L, (deadlineMs - clockMillis()).coerceAtLeast(0L) / 2L)
                if (pauseMs >= 50L) {
                    try {
                        Thread.sleep(pauseMs)
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            }
        }
        return null
    }

    private fun openRendezvousSlotOnHub(
        hubBase: String,
        devKey: DeviceKeyIdentity,
        deviceId: String,
        networkId: String,
        snowId: String,
        certFingerprintHex: String?,
        pin: String,
        handshakeToken: String?,
        ttlSeconds: Long,
        callTimeoutMs: Long = 10_000L
    ): String? {
        return try {
            val httpClient = hubHttpClient.newBuilder()
                .connectTimeout(callTimeoutMs.coerceIn(1_500L, 10_000L), TimeUnit.MILLISECONDS)
                .readTimeout(callTimeoutMs.coerceIn(1_500L, 12_000L), TimeUnit.MILLISECONDS)
                .writeTimeout(callTimeoutMs.coerceIn(1_500L, 12_000L), TimeUnit.MILLISECONDS)
                .callTimeout(callTimeoutMs.coerceIn(1_500L, 12_000L), TimeUnit.MILLISECONDS)
                .build()
            val mediaType = "application/json; charset=utf-8".toMediaType()
            val netMeta = hostNetworkMetaProvider?.invoke().orEmpty()
            val fedNets = federatedNetworkIdsProvider?.invoke().orEmpty()
                .map { it.trim().uppercase(Locale.ROOT) }
                .filter { isValidCanonicalNetworkId(it) && !it.equals(networkId, ignoreCase = true) }
                .distinct()
                .sorted()
            val headDev = (netMeta["head_device_id"] as? String)?.trim().orEmpty().ifBlank {
                if (networkId.isNotBlank()) deviceId else ""
            }
            val headSnow = (netMeta["head_snow_id"] as? String)?.trim()?.uppercase(Locale.ROOT).orEmpty().ifBlank {
                if (networkId.isNotBlank()) snowId else ""
            }
            val headName = (netMeta["head_device_name"] as? String)?.trim().orEmpty().ifBlank {
                if (networkId.isNotBlank()) (android.os.Build.MODEL ?: deviceId) else ""
            }
            val isLocalHead = headDev.isNotBlank() && headDev.equals(deviceId, ignoreCase = true)
            val challengeReqJson = JSONObject().apply {
                put("snow_id", devKey.snowId)
                put("public_key", devKey.publicKeyB64)
                put("device_id", deviceId)
                if (networkId.isNotBlank()) put("network_id", networkId)
                if (fedNets.isNotEmpty()) put("federated_network_ids", org.json.JSONArray(fedNets))
            }
            val challengeReq = Request.Builder()
                .url("$hubBase/v1/hub/challenge")
                .post(challengeReqJson.toString().toRequestBody(mediaType))
                .build()

            val chObj = httpClient.newCall(challengeReq).execute().use { resp ->
                if (!resp.isSuccessful) {
                    SafeLog.w(TAG, "Rendezvous hub challenge failed: HTTP ${resp.code}")
                    return null
                }
                JSONObject(resp.body?.string().orEmpty())
            }
            val challengeId = chObj.optString("challenge_id").trim()
            val nonce = chObj.optString("nonce").trim()
            val expiresAt = chObj.optLong("expires_at", 0L)
            val audience = chObj.optString("audience", "render-hub-tunnel").trim()
            if (challengeId.isEmpty() || nonce.isEmpty() || expiresAt <= 0L) {
                SafeLog.w(TAG, "Malformed /v1/hub/challenge response while opening PIN rendezvous.")
                return null
            }

            val signature = devKey.signDeviceHubChallenge(
                challengeId = challengeId,
                nonce = nonce,
                expiresAt = expiresAt,
                deviceId = deviceId,
                networkId = networkId,
                audience = audience,
                federatedNetworkIds = if (fedNets.isNotEmpty()) fedNets else null
            )
            val sessionReqJson = JSONObject().apply {
                put("challenge_id", challengeId)
                put("snow_id", devKey.snowId)
                put("public_key", devKey.publicKeyB64)
                put("signature", signature)
                put("device_id", deviceId)
                if (networkId.isNotBlank()) put("network_id", networkId)
                if (fedNets.isNotEmpty()) put("federated_network_ids", org.json.JSONArray(fedNets))
            }
            val sessionReq = Request.Builder()
                .url("$hubBase/v1/hub/session")
                .post(sessionReqJson.toString().toRequestBody(mediaType))
                .build()

            val hubToken = httpClient.newCall(sessionReq).execute().use { resp ->
                if (!resp.isSuccessful) {
                    SafeLog.w(TAG, "Rendezvous hub session exchange failed: HTTP ${resp.code}")
                    return null
                }
                JSONObject(resp.body?.string().orEmpty()).optString("token").trim()
            }
            if (hubToken.isEmpty()) return null

            val openJson = JSONObject().apply {
                if (networkId.isNotBlank()) put("network_id", networkId)
                put("host_device_id", deviceId)
                put("host_snow_id", snowId)
                if (!certFingerprintHex.isNullOrBlank()) put("cert_fingerprint", certFingerprintHex)
                if (headDev.isNotBlank()) put("head_device_id", headDev)
                if (headSnow.isNotBlank()) put("head_snow_id", headSnow)
                if (headName.isNotBlank()) put("head_device_name", headName)
                if (networkId.isNotBlank()) put("is_network_head", isLocalHead)
                put("mode", "pairing")
                put("ttl_seconds", ttlSeconds)
                if (pin.isNotBlank()) put("pin", pin)
                if (!handshakeToken.isNullOrBlank()) put("handshake_token", handshakeToken)
            }
            val openReq = Request.Builder()
                .url("$hubBase/v1/rendezvous/open")
                .addHeader("Authorization", "Bearer $hubToken")
                .post(openJson.toString().toRequestBody(mediaType))
                .build()
            httpClient.newCall(openReq).execute().use { resp ->
                if (resp.isSuccessful) {
                    val rdvId = JSONObject(resp.body?.string().orEmpty()).optString("rendezvous_id").trim()
                    SafeLog.i(TAG, "Registered /v1/rendezvous/open slot ($rdvId) for snow_id=$snowId")
                    rdvId.takeIf { it.isNotEmpty() }
                } else {
                    SafeLog.w(TAG, "Failed registering /v1/rendezvous/open slot: HTTP ${resp.code}")
                    null
                }
            }
        } catch (e: Exception) {
            SafeLog.w(TAG, "Rendezvous hub registration skipped/error: ${e.message}")
            null
        }
    }

    @Synchronized
    internal fun setHostStateForTesting(state: PeerHostState) {
        _hostState.value = state
        activePort = state.port
    }

    /**
     * Generate a cryptographically random, single-use QR handshake token valid for 60 seconds.
     */
    @Synchronized
    fun generateHandshakeToken(networkId: String? = configuredNetworkId): String {
        val now = clockMillis()
        val raw = ByteArray(24)
        secureRandom.nextBytes(raw)
        val tok = Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
        currentHandshakeToken = EphemeralHandshakeToken(
            token = tok,
            expiresAtMillis = now + HANDSHAKE_TOKEN_VALIDITY_MS,
            networkId = networkId?.trim()?.uppercase()?.takeIf { it.isNotBlank() },
            isConsumed = false
        )
        SafeLog.i(TAG, "Generated ephemeral single-use QR handshake token (valid for ${HANDSHAKE_TOKEN_VALIDITY_MS / 1000L}s)")
        return tok
    }

    @Synchronized
    fun getCurrentHandshakeTokenInfo(): Pair<String, Long>? {
        val now = clockMillis()
        val t = currentHandshakeToken ?: return null
        if (t.isConsumed || now > t.expiresAtMillis) {
            return null
        }
        return t.token to (t.expiresAtMillis - now)
    }

    /**
     * Verify and consume a single-use QR handshake token with optional network_id enforcement.
     */
    @Synchronized
    fun verifyAndConsumeHandshakeToken(inputToken: String?, networkId: String? = null): Boolean {
        val now = clockMillis()
        val presented = inputToken?.trim() ?: return false
        if (presented.length < 16) return false
        val tokObj = currentHandshakeToken ?: return false
        if (tokObj.isConsumed) {
            SafeLog.w(TAG, "QR handshake token has already been consumed.")
            return false
        }
        if (now > tokObj.expiresAtMillis) {
            SafeLog.w(TAG, "QR handshake token has expired.")
            currentHandshakeToken = null
            return false
        }
        val expectedNet = tokObj.networkId ?: configuredNetworkId
        val cleanPresentedNet = networkId?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        if (!expectedNet.isNullOrBlank()) {
            if (cleanPresentedNet != expectedNet) {
                SafeLog.w(TAG, "QR handshake network_id mismatch: expected=$expectedNet presented=$cleanPresentedNet")
                return false
            }
        }
        val matches = MessageDigest.isEqual(
            presented.toByteArray(Charsets.UTF_8),
            tokObj.token.toByteArray(Charsets.UTF_8)
        )
        if (matches) {
            tokObj.isConsumed = true
            SafeLog.i(TAG, "QR handshake token successfully verified and consumed.")
            return true
        }
        SafeLog.w(TAG, "QR handshake token mismatch.")
        return false
    }

    @Synchronized
    fun resetPersistedIdentity() {
        try {
            certStorage?.clear()
        } catch (_: Exception) {}
        failedPinAttempts = 0
        lockoutUntilMillis = 0L
    }

    /**
     * Generate QR pairing payload (v1 or v2) including all ranked local candidate IPs.
     *
     * When [includePin] is false and version == 2, generates a live zero-PIN QR payload
     * backed by a single-use cryptographic handshake token (only including any already-active PIN).
     */
    @Synchronized
    @JvmOverloads
    fun generatePairingQrJson(
        localDeviceId: String,
        snowId: String? = null,
        networkId: String? = null,
        version: Int = 1,
        hubUrl: String? = null,
        rdvId: String? = null,
        includePin: Boolean = true
    ): String? {
        val state = _hostState.value
        val cleanFp = state.certFingerprint.replace(":", "").replace(" ", "").trim().uppercase()
        if (cleanFp.isBlank() || cleanFp == "--") return null

        val rankedCandidates = LinkedHashSet<String>()
        if (state.candidateIps.isNotEmpty()) {
            rankedCandidates.addAll(state.candidateIps.filter { isValidRoutableLocalIpv4(it) })
        }
        if (state.ipAddress != "--" && state.ipAddress.isNotBlank() && isValidRoutableLocalIpv4(state.ipAddress)) {
            rankedCandidates.add(state.ipAddress)
        }
        val enumIps = localIpEnumeratorForTest?.invoke() ?: enumerateLocalIpv4Candidates()
        rankedCandidates.addAll(enumIps)
        val ipList = rankedCandidates.toList()

        val effectiveNetId = networkId?.trim()?.uppercase()?.takeIf { isValidCanonicalNetworkId(it) }
            ?: configuredNetworkId?.trim()?.uppercase()?.takeIf { isValidCanonicalNetworkId(it) }
            ?: state.networkId?.trim()?.uppercase()?.takeIf { isValidCanonicalNetworkId(it) }
        val activePin = if (includePin || version == 1) {
            getCurrentEphemeralPinInfo()?.first ?: generatePairingPin()
        } else {
            getCurrentEphemeralPinInfo()?.first.orEmpty()
        }
        if (activePin.isBlank() && version == 1) return null
        val activeHandshakeToken = getCurrentHandshakeTokenInfo()?.first ?: generateHandshakeToken(effectiveNetId)
        val effectiveHubUrl = hubUrl?.trim()?.takeIf { it.isNotBlank() }
        val effectiveRdvId = rdvId?.trim()?.takeIf { it.isNotBlank() }
            ?: lastRegisteredRendezvousId?.trim()?.takeIf {
                it.isNotBlank() && lastRegisteredHandshakeToken == activeHandshakeToken
            }
        val hasHubRendezvous = !effectiveHubUrl.isNullOrBlank() && !effectiveRdvId.isNullOrBlank()
        if (ipList.isEmpty() && !hasHubRendezvous) return null
        val effectiveSnowId = snowId?.trim()?.uppercase()?.takeIf { it.isNotBlank() } ?: configuredSnowId
        val expSec = (clockMillis() + HANDSHAKE_TOKEN_VALIDITY_MS) / 1000L

        val json = org.json.JSONObject().apply {
            if (version == 2) {
                put("v", 2)
                put("id", localDeviceId)
                put("device_id", localDeviceId)
                if (!effectiveSnowId.isNullOrBlank()) put("snow_id", effectiveSnowId)
                put("device_type", "android")
                put("network_id", effectiveNetId ?: org.json.JSONObject.NULL)
                put("fp", cleanFp)
                put("port", activePort)
                put("transfer_port", activeMediaPort)
                put("ips", org.json.JSONArray(ipList))
                if (activePin.isNotBlank()) put("pin", activePin)
                put("handshake_token", activeHandshakeToken)
                effectiveHubUrl?.let { put("hub_url", it) }
                effectiveRdvId?.let { put("rdv_id", it) }
                put("exp", expSec)
            } else {
                put("v", 1)
                put("id", localDeviceId)
                if (!effectiveSnowId.isNullOrBlank()) put("snow_id", effectiveSnowId)
                if (!effectiveNetId.isNullOrBlank()) put("network_id", effectiveNetId)
                put("ips", org.json.JSONArray(ipList))
                put("port", activePort)
                put("fp", cleanFp)
                put("pin", activePin)
                put("handshake_token", activeHandshakeToken)
                effectiveHubUrl?.let { put("hub_url", it) }
                effectiveRdvId?.let { put("rdv_id", it) }
            }
        }
        return json.toString()
    }

    @Synchronized
    fun getCurrentEphemeralPinInfo(): Pair<String, Long>? {
        val now = clockMillis()
        val p = currentEphemeralPin ?: return null
        if (p.isConsumed || now > p.expiresAtMillis) {
            return null
        }
        val remainingMs = p.expiresAtMillis - now
        return Pair(p.pin, remainingMs)
    }

    /**
     * Verify and consume an ephemeral pairing PIN with detailed failure status (expired / locked / remaining attempts).
     */
    @Synchronized
    fun verifyAndConsumePairingPinDetailed(inputPin: String): PinVerificationResult {
        val now = clockMillis()
        if (isPinLockedOut()) {
            val remSec = getRemainingLockoutSeconds()
            SafeLog.w(TAG, "Pairing PIN rejected: pairing is locked out.")
            return PinVerificationResult(
                status = PinVerificationStatus.LOCKED,
                lockoutSeconds = remSec,
                message = "Pairing temporarily locked for ${remSec}s due to repeated invalid PIN attempts."
            )
        }
        val pinObj = currentEphemeralPin ?: return PinVerificationResult(
            status = PinVerificationStatus.EXPIRED,
            message = "No active pairing PIN. Generate a fresh QR code or PIN."
        )
        if (pinObj.isConsumed) {
            SafeLog.w(TAG, "Pairing PIN has already been consumed.")
            return PinVerificationResult(
                status = PinVerificationStatus.EXPIRED,
                message = "Pairing PIN has already been used. Generate a fresh QR code or PIN."
            )
        }
        if (now > pinObj.expiresAtMillis) {
            SafeLog.w(TAG, "Pairing PIN has expired.")
            currentEphemeralPin = null
            _hostState.value = _hostState.value.copy(pairingPin = null, pinExpiresInSeconds = 0L)
            return PinVerificationResult(
                status = PinVerificationStatus.EXPIRED,
                message = "Pairing PIN expired after ${PIN_VALIDITY_MS / 1000L}s. Generate a fresh QR code or PIN."
            )
        }
        val submitted = inputPin.trim()
        val validSyntax = submitted.length == 6 && submitted.all { it.isDigit() }
        val match = validSyntax && MessageDigest.isEqual(
            pinObj.pin.toByteArray(Charsets.UTF_8),
            submitted.toByteArray(Charsets.UTF_8)
        )
        if (match) {
            pinObj.isConsumed = true
            failedPinAttempts = 0
            lockoutUntilMillis = 0L
            _hostState.value = _hostState.value.copy(
                pairingPin = null,
                pinExpiresInSeconds = 0L,
                isPairingLocked = false,
                lockoutRemainingSeconds = 0L
            )
            SafeLog.i(TAG, "Pairing PIN successfully verified and consumed.")
            return PinVerificationResult(
                status = PinVerificationStatus.SUCCESS,
                message = "PIN verified"
            )
        }
        failedPinAttempts++
        return if (failedPinAttempts >= MAX_FAILED_PIN_ATTEMPTS) {
            lockoutUntilMillis = now + LOCKOUT_COOLDOWN_MS
            currentEphemeralPin = null
            currentHandshakeToken = null
            val remSec = LOCKOUT_COOLDOWN_MS / 1000L
            _hostState.value = _hostState.value.copy(
                pairingPin = null,
                pinExpiresInSeconds = 0L,
                isPairingLocked = true,
                lockoutRemainingSeconds = remSec
            )
            SafeLog.w(TAG, "Pairing PIN locked for ${remSec}s after $failedPinAttempts failed attempts.")
            PinVerificationResult(
                status = PinVerificationStatus.LOCKED,
                lockoutSeconds = remSec,
                message = "Pairing locked for ${remSec}s after $MAX_FAILED_PIN_ATTEMPTS failed attempts."
            )
        } else {
            val remaining = (MAX_FAILED_PIN_ATTEMPTS - failedPinAttempts).coerceAtLeast(1)
            SafeLog.w(TAG, "Pairing PIN mismatch (attempt $failedPinAttempts/$MAX_FAILED_PIN_ATTEMPTS).")
            PinVerificationResult(
                status = PinVerificationStatus.INVALID_PIN,
                remainingAttempts = remaining,
                message = "Invalid pairing PIN ($remaining attempts remaining)."
            )
        }
    }

    /**
     * Verify and consume an ephemeral pairing PIN with single-use semantics and 3-attempt lockout.
     */
    @Synchronized
    fun verifyAndConsumePairingPin(inputPin: String): Boolean {
        return verifyAndConsumePairingPinDetailed(inputPin).status == PinVerificationStatus.SUCCESS
    }

    @Synchronized
    fun setConfiguredNetworkId(networkId: String?) {
        val clean = networkId?.trim()?.uppercase()?.takeIf { isValidCanonicalNetworkId(it) }
        configuredNetworkId = clean
        _hostState.value = _hostState.value.copy(networkId = clean)
    }

    @Synchronized
    fun resolveMergeDecision(txId: String, decision: String, actingDeviceId: String): NetworkMergeCommandResult {
        val prop = mergeProposals[txId]
            ?: return NetworkMergeCommandResult(
                success = false,
                errorCode = org.snow.protocol.ErrorCode.INVALID_PAYLOAD,
                errorMessage = "Merge transaction '$txId' not found."
            )
        val cleanDecision = decision.trim().lowercase()
        if (cleanDecision == "keep_separate" || cleanDecision == "reject") {
            prop.status = "REJECTED"
            return NetworkMergeCommandResult(
                success = true,
                committed = false,
                networkAction = "KEEP_SEPARATE",
                networkId = prop.sourceNetworkId,
                relationship = "external_network"
            )
        }
        val cleanActor = actingDeviceId.trim()
        if (cleanActor != prop.sourceOwnerDeviceId && cleanActor != prop.targetOwnerDeviceId) {
            return NetworkMergeCommandResult(
                success = false,
                errorCode = org.snow.protocol.ErrorCode.UNAUTHORIZED,
                errorMessage = "Only network owners can authorize a network merge."
            )
        }
        if (cleanActor == prop.sourceOwnerDeviceId) prop.sourceOwnerApproved = true
        if (cleanActor == prop.targetOwnerDeviceId) prop.targetOwnerApproved = true
        return if (prop.sourceOwnerApproved && prop.targetOwnerApproved) {
            prop.status = "COMMITTED"
            setConfiguredNetworkId(prop.survivingNetworkId)
            onHostNetworkUpdatedCallback?.invoke(prop.survivingNetworkId)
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

    /**
     * Enable foreground peer host mode, starting the listening server with mandatory persisted TLS.
     * Fails closed if persisted keystore material is corrupt.
     */
    @Synchronized
    @JvmOverloads
    fun enableHostMode(
        port: Int = DEFAULT_HOST_PORT,
        tokenStorage: TokenStorage,
        dispatcher: AndroidCapabilityDispatcher,
        localDeviceId: String,
        manifestProvider: () -> Map<String, Any?> = { emptyMap() },
        peerTokenValidator: ((String) -> Boolean)? = null,
        parentScope: CoroutineScope? = null,
        mediaPort: Int = 0,
        snowId: String? = null,
        networkId: String? = null,
        transferStorageDir: java.io.File? = null,
        perDeviceProfileProvider: ((String) -> String)? = null,
        freeSpaceProvider: ((java.io.File) -> Long)? = null,
        onHostNetworkUpdated: ((String?) -> Unit)? = null,
        secondaryTokenStorage: TokenStorage? = null,
        commitReceivedFileCallback: ((partFile: File, fileName: String) -> String?)? = null,
        preservePairingCredentials: Boolean = false
    ): Boolean {
        cachedDispatcherForRelayPair = dispatcher
        cachedTokenStorageForRelayPair = tokenStorage
        cachedSecondaryTokenStorageForRelayPair = secondaryTokenStorage
        cachedManifestProviderForRelayPair = manifestProvider
        cachedPerDeviceProfileProviderForRelayPair = perDeviceProfileProvider
        if (!hostModeSettingEnabled.get()) {
            SafeLog.w(
                TAG,
                "Direct Phone-to-Phone Host Mode is disabled by user setting. Refusing to start TCP server."
            )
            disableHostMode()
            return false
        }

        if (isRunning.get() && server != null && server!!.isListening()) {
            SafeLog.i(TAG, "Foreground host mode is already active on port $activePort")
            return true
        }

        val savedPin = if (preservePairingCredentials) currentEphemeralPin else null
        val savedHtok = if (preservePairingCredentials) currentHandshakeToken else null
        disableHostMode()
        if (preservePairingCredentials) {
            currentEphemeralPin = savedPin
            currentHandshakeToken = savedHtok
        }
        configuredSnowId = snowId?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        configuredNetworkId = networkId?.trim()?.uppercase()?.takeIf { isValidCanonicalNetworkId(it) }
        configuredLocalDeviceId = localDeviceId.trim()
        onHostNetworkUpdatedCallback = onHostNetworkUpdated

        val certResult = try {
            AndroidSelfSignedCertGenerator.loadOrCreate(
                storage = certStorage,
                regenerateOnCorruption = false
            )
        } catch (e: Exception) {
            SafeLog.e(TAG, "Peer Host TLS keystore load failed (failing closed): ${e.message}", e)
            _hostState.value = _hostState.value.copy(
                isActive = false,
                certFingerprint = "--",
                errorMessage = "Persisted TLS keystore error: ${e.message}"
            )
            return false
        }

        val newServer = AndroidPeerHostServer(
            requestedPort = port,
            tokenStorage = tokenStorage,
            dispatcher = dispatcher,
            localDeviceId = localDeviceId,
            manifestProvider = manifestProvider,
            peerTokenValidator = peerTokenValidator,
            pinVerifier = { verifyAndConsumePairingPin(it) },
            parentScope = parentScope,
            sslContext = certResult.sslContext,
            handshakeTokenVerifier = { tok, net -> verifyAndConsumeHandshakeToken(tok, net) },
            hostSnowId = configuredSnowId,
            hostNetworkId = configuredNetworkId,
            defaultMediaPort = if (mediaPort > 0) mediaPort else DEFAULT_MEDIA_PORT,
            hostNetworkIdProvider = { configuredNetworkId },
            pinDetailedVerifier = { verifyAndConsumePairingPinDetailed(it) },
            onNetworkNegotiated = { outcome ->
                val effectiveNet = outcome.effectiveHostNetworkId?.trim()?.uppercase()
                if (effectiveNet != null && effectiveNet != configuredNetworkId) {
                    setConfiguredNetworkId(effectiveNet)
                    onHostNetworkUpdatedCallback?.invoke(effectiveNet)
                }
                if (outcome.networkConflict && !outcome.mergeTxId.isNullOrBlank() &&
                    effectiveNet != null && !outcome.peerNetworkId.isNullOrBlank()
                ) {
                    mergeProposals[outcome.mergeTxId] = MergeProposalRecord(
                        txId = outcome.mergeTxId,
                        sourceNetworkId = effectiveNet,
                        targetNetworkId = outcome.peerNetworkId,
                        survivingNetworkId = outcome.survivingNetworkId ?: effectiveNet,
                        sourceOwnerDeviceId = configuredLocalDeviceId,
                        targetOwnerDeviceId = outcome.peerDeviceId,
                        sourceOwnerApproved = false,
                        targetOwnerApproved = outcome.networkAction == "MERGE_APPROVAL_REQUIRED",
                        status = "PENDING"
                    )
                }
                try {
                    onNetworkNegotiationOutcomeCallback?.invoke(outcome)
                } catch (e: Exception) {
                    SafeLog.w(TAG, "onNetworkNegotiationOutcomeCallback error: ${e.message}")
                }
            },
            mergeDecisionHandler = { txId, decision, actingDev ->
                resolveMergeDecision(txId, decision, actingDev)
            },
            perDeviceProfileProvider = perDeviceProfileProvider,
            secondaryTokenStorage = secondaryTokenStorage,
            hostNetworkMetaProvider = hostNetworkMetaProvider,
            networkControlHandler = networkControlHandler
        )

        val success = newServer.start()
        if (success) {
            server = newServer
            newServer.clipboardBufferListProvider = clipboardBufferListProvider
            newServer.onInboundClipboardUpdate = onInboundClipboardUpdate
            newServer.clipboardStageHandler = { peerId, reqData ->
                stageClipboardBufferItemForPeer(peerId, reqData, dispatcher)
            }
            newServer.onPeerAuthenticated = { event ->
                val count = (server ?: newServer).listAuthenticatedPeerDeviceIds().size
                _hostState.value = _hostState.value.copy(peerCount = count)
                try {
                    onPeerAuthenticated?.invoke(event)
                } catch (e: Exception) {
                    SafeLog.w(TAG, "AndroidPeerHostManager onPeerAuthenticated error: ${e.message}")
                }
            }
            newServer.onPeerDisconnected = { peerId ->
                val count = (server ?: newServer).listAuthenticatedPeerDeviceIds().size
                _hostState.value = _hostState.value.copy(peerCount = count)
                try {
                    onPeerDisconnected?.invoke(peerId)
                } catch (e: Exception) {
                    SafeLog.w(TAG, "AndroidPeerHostManager onPeerDisconnected error: ${e.message}")
                }
            }
            activePort = newServer.boundPort
            isRunning.set(true)
            activeMediaPort = if (mediaPort > 0) mediaPort else 0
            if (mediaPort > 0) {
                val ms = AndroidPeerMediaServer(
                    requestedPort = mediaPort,
                    sslContext = certResult.sslContext,
                    tokenStorage = tokenStorage,
                    peerTokenValidator = peerTokenValidator,
                    activeProfileProvider = { dispatcher.activePermissionProfile },
                    storageRootDir = transferStorageDir,
                    perDeviceProfileProvider = perDeviceProfileProvider,
                    freeSpaceProvider = freeSpaceProvider,
                    secondaryTokenStorage = secondaryTokenStorage,
                    commitReceivedFileCallback = commitReceivedFileCallback
                )
                if (ms.start()) {
                    mediaServer = ms
                    activeMediaPort = ms.boundPort
                    newServer.peerDownloadStager = { peerId, reqData ->
                        stageDownloadForPeer(ms, dispatcher, peerId, reqData)
                    }
                }
            }
            val rankedIps = enumerateLocalIpv4Candidates()
            val ip = rankedIps.firstOrNull() ?: "127.0.0.1"
            val pinRemainingSec = getCurrentEphemeralPinInfo()?.let { (_, rem) -> (rem + 999L) / 1000L } ?: 0L
            _hostState.value = PeerHostState(
                isActive = true,
                ipAddress = ip,
                candidateIps = rankedIps,
                port = activePort,
                mediaPort = activeMediaPort,
                certFingerprint = certResult.fingerprint,
                peerCount = newServer.listAuthenticatedPeerDeviceIds().size,
                pairingPin = currentEphemeralPin?.pin,
                pinExpiresInSeconds = pinRemainingSec,
                isPairingLocked = isPinLockedOut(),
                lockoutRemainingSeconds = getRemainingLockoutSeconds(),
                errorMessage = null,
                networkId = configuredNetworkId
            )
            SafeLog.i(TAG, "Foreground host mode enabled on $ip:$activePort (media=$activeMediaPort, candidates=${rankedIps.size})")
        } else {
            newServer.stop()
            server = null
            isRunning.set(false)
            _hostState.value = _hostState.value.copy(isActive = false, errorMessage = "Failed to bind port $port")
            SafeLog.e(TAG, "Failed to enable foreground host mode on port $port")
        }
        return success
    }

    /**
     * Disable foreground peer host mode and close listening sockets.
     */
    @Synchronized
    fun disableHostMode() {
        currentEphemeralPin = null
        currentHandshakeToken = null
        if (!isRunning.getAndSet(false) && server == null) {
            _hostState.value = PeerHostState(isActive = false, ipAddress = "--", port = activePort)
            return
        }
        SafeLog.i(TAG, "Disabling foreground peer host mode...")
        try {
            mediaServer?.stop()
        } catch (_: Exception) {}
        mediaServer = null
        try {
            server?.stop()
        } catch (e: Exception) {
            SafeLog.w(TAG, "Error stopping peer host server: ${e.message}")
        }
        server = null
        _hostState.value = PeerHostState(
            isActive = false,
            ipAddress = "--",
            port = activePort,
            certFingerprint = "--",
            peerCount = 0,
            pairingPin = null,
            pinExpiresInSeconds = 0L,
            errorMessage = null,
            networkId = configuredNetworkId
        )
        SafeLog.i(TAG, "Foreground peer host mode disabled.")
    }

    /**
     * Return True if foreground peer host mode is actively listening.
     */
    fun isHostModeActive(): Boolean {
        return isRunning.get() && server != null && server!!.isListening()
    }

    fun listAuthenticatedPeers(): List<String> = server?.listAuthenticatedPeerDeviceIds() ?: emptyList()

    fun listAuthenticatedPeerInfos(): List<PeerAuthEvent> = server?.listAuthenticatedPeerInfos() ?: emptyList()

    /**
     * Handle relayed peer control actions arriving via Render Hub E2E tunnel (staging downloads
     * and clipboard buffer queries) using the same logic as direct WSS Peer Host connections.
     */
    fun handleRelayedControlAction(
        sourceId: String,
        action: String,
        data: Map<String, Any?>,
        dispatcher: AndroidCapabilityDispatcher? = null
    ): Pair<Map<String, Any?>?, SnowError?> {
        val cleanSource = sourceId.trim().ifBlank { configuredLocalDeviceId }
        return when (action.trim().lowercase(Locale.ROOT)) {
            "desktop_file_stage_download", "file_stage_download" -> {
                val ms = mediaServer
                val isRelayMode = (data["relay_mode"] as? Boolean) == true
                if (ms == null && !isRelayMode) {
                    return null to SnowError(
                        ErrorCode.DEVICE_NOT_FOUND,
                        "Android Peer Media Server is not active to stage downloads."
                    )
                }
                val disp = dispatcher ?: appContext?.let { ctx ->
                    AndroidCapabilityDispatcher(ctx) { null }.apply {
                        val settings = ctx.getSharedPreferences("snow_settings", Context.MODE_PRIVATE)
                        activePermissionProfile = settings.getString(
                            "permission_profile",
                            settings.getString("active_permission_profile", "full_control")
                        ) ?: "full_control"
                    }
                } ?: return null to SnowError(ErrorCode.INTERNAL_ERROR, "Capability dispatcher unavailable.")
                if (ms != null) {
                    stageDownloadForPeer(ms, disp, cleanSource, data)
                } else {
                    stageRelayMetadataWithoutMediaServer(disp, data)
                }
            }
            "clipboard_buffer_list" -> {
                val limit = (data["limit"] as? Number)?.toInt()?.coerceIn(1, 100) ?: 25
                val items = clipboardBufferListProvider?.invoke(limit) ?: emptyList()
                mapOf("status" to "success", "action" to "clipboard_buffer_list", "items" to items) to null
            }
            "clipboard_buffer_get" -> {
                val reqId = (data["item_id"] as? String)?.trim().orEmpty()
                val items = clipboardBufferListProvider?.invoke(50) ?: emptyList()
                val found = items.firstOrNull { (it["item_id"] as? String)?.trim() == reqId }
                if (found != null) {
                    val textContent = (found["text_content"] as? String)
                        ?: (found["preview_text"] as? String)
                        ?: ""
                    mapOf(
                        "status" to "success",
                        "action" to "clipboard_buffer_get",
                        "item" to found,
                        "text_content" to textContent
                    ) to null
                } else {
                    null to SnowError(ErrorCode.FILE_NOT_FOUND, "Clipboard item '$reqId' not found.")
                }
            }
            "clipboard_buffer_apply" -> {
                stageClipboardBufferItemForPeer(cleanSource, data, dispatcher)
            }
            "network_roster_sync", "network_head_transfer", "network_link_revoke" -> {
                networkControlHandler?.invoke(action.trim().lowercase(Locale.ROOT), cleanSource, data)
                    ?: (mapOf("status" to "success", "action" to action.trim().lowercase(Locale.ROOT)) to null)
            }
            else -> null to SnowError(ErrorCode.UNSUPPORTED_ACTION, "Unsupported relayed control action '$action'.")
        }
    }

    private data class ResolvedStageFile(
        val file: File,
        val baseName: String,
        val isEphemeralCopy: Boolean
    )

    private fun resolveFileForStage(
        dispatcher: AndroidCapabilityDispatcher,
        data: Map<String, Any?>,
        stagingDir: File
    ): Pair<ResolvedStageFile?, SnowError?> {
        val rawPath = (data["path"] as? String)?.trim()?.replace('\\', '/')?.trim('/')
            ?: (data["file_name"] as? String)?.trim()?.replace('\\', '/')?.trim('/')
            ?: ""
        if (rawPath.isBlank() || rawPath.split('/').any { it == ".." }) {
            return null to SnowError(ErrorCode.INVALID_PAYLOAD, "Invalid or empty file path.")
        }
        val slashIdx = rawPath.lastIndexOf('/')
        val subpath = if (slashIdx > 0) rawPath.substring(0, slashIdx) else null
        val fileName = if (slashIdx >= 0) rawPath.substring(slashIdx + 1) else rawPath
        if (fileName.isBlank() || fileName == "." || fileName == "..") {
            return null to SnowError(ErrorCode.INVALID_PAYLOAD, "Invalid file name.")
        }
        val principal = (data["principal"] as? String)?.trim() ?: "OWNER_MANUAL"
        val scope = (data["scope"] as? String)?.trim()
        val fh = dispatcher.fileHandler

        var localFile: File? = if (fh.isAllFilesAccessGranted() && principal == "OWNER_MANUAL" && scope != "saf") {
            fh.resolveSharedStorageFile(subpath, fileName)?.takeIf { it.exists() && it.isFile && it.canRead() }
        } else {
            null
        }
        var isEphemeral = false
        if (localFile == null) {
            val safDoc = fh.resolveSafDocument(subpath, fileName)
            if (safDoc == null || !safDoc.exists() || !safDoc.isFile) {
                return null to SnowError(ErrorCode.FILE_NOT_FOUND, "File '$rawPath' not found on peer device.")
            }
            stagingDir.mkdirs()
            val staged = File(stagingDir, "staged_${UUID.randomUUID().toString().take(8)}_${File(fileName).name}")
            try {
                dispatcher.contextProviderForProfileCheck().contentResolver.openInputStream(safDoc.uri)?.use { input ->
                    staged.outputStream().use { out -> input.copyTo(out) }
                } ?: return null to SnowError(ErrorCode.INTERNAL_ERROR, "Unable to read SAF file stream.")
            } catch (e: Exception) {
                staged.delete()
                return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed staging SAF file: ${e.message}")
            }
            localFile = staged
            isEphemeral = true
        }
        return ResolvedStageFile(localFile, File(fileName).name, isEphemeral) to null
    }

    private fun stageRelayMetadataWithoutMediaServer(
        dispatcher: AndroidCapabilityDispatcher,
        data: Map<String, Any?>
    ): Pair<Map<String, Any?>?, SnowError?> {
        val stagingRoot = appContext?.cacheDir ?: File(System.getProperty("java.io.tmpdir"))
        val (resolved, err) = resolveFileForStage(dispatcher, data, File(stagingRoot, "snow_relay_stage_tmp"))
        if (err != null || resolved == null) {
            return null to (err ?: SnowError(ErrorCode.INTERNAL_ERROR, "Failed resolving file."))
        }
        return try {
            val sha256 = FileTransferClient.computeSha256(resolved.file)
            val fileSize = resolved.file.length()
            val txId = "relay_${UUID.randomUUID().toString().replace("-", "").take(12)}"
            mapOf(
                "status" to "success",
                "data" to mapOf(
                    "transfer_id" to txId,
                    "file_name" to resolved.baseName,
                    "file_size" to fileSize,
                    "sha256" to sha256,
                    "relay_staged" to false
                )
            ) to null
        } catch (e: Exception) {
            null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed computing digest: ${e.message}")
        } finally {
            if (resolved.isEphemeralCopy) {
                resolved.file.delete()
            }
        }
    }

    private fun findLocalClipboardImageFile(itemId: String, expectedSha256: String?): File? {
        clipboardImageFileLookupProvider?.invoke(itemId, expectedSha256)?.takeIf {
            it.exists() && it.isFile && it.length() > 0
        }?.let { return it }

        val ctx = appContext ?: return null
        val cacheDir = ClipboardHandler.getClipboardCacheDir(ctx)
        if (!cacheDir.exists() || !cacheDir.isDirectory) return null

        val safeId = itemId.replace(Regex("[^A-Za-z0-9_-]"), "_")
        if (safeId.isNotBlank()) {
            for (ext in listOf("png", "jpg", "jpeg", "webp")) {
                val exact = File(cacheDir, "clip_item_${safeId}.$ext")
                if (exact.exists() && exact.isFile && exact.length() > 0) return exact
            }
        }
        val shortPrefix = itemId.take(8)
        cacheDir.listFiles { f ->
            f.isFile && f.length() > 0 && (
                (safeId.isNotBlank() && f.name.contains(safeId)) ||
                    (shortPrefix.isNotBlank() && f.name.contains(shortPrefix))
                )
        }?.firstOrNull()?.let { return it }

        val cleanSha = expectedSha256?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotBlank() }
        if (cleanSha != null) {
            cacheDir.listFiles { f -> f.isFile && f.length() > 0 }?.firstOrNull { candidate ->
                try {
                    FileTransferClient.computeSha256(candidate).equals(cleanSha, ignoreCase = true)
                } catch (_: Exception) {
                    false
                }
            }?.let { return it }
        }
        return null
    }

    /**
     * Handle `clipboard_buffer_apply` from peers (including `stage_only = true` for cached image
     * thumbnails/attachments over LAN HTTPS `:8769` or E2E Relay metadata).
     */
    fun stageClipboardBufferItemForPeer(
        peerDeviceId: String,
        data: Map<String, Any?>,
        dispatcher: AndroidCapabilityDispatcher? = null
    ): Pair<Map<String, Any?>?, SnowError?> {
        val cleanSource = peerDeviceId.trim().ifBlank { configuredLocalDeviceId }
        val reqId = (data["item_id"] as? String)?.trim().orEmpty()
        val items = clipboardBufferListProvider?.invoke(50) ?: emptyList()
        val found = if (reqId.isNotBlank()) {
            items.firstOrNull { (it["item_id"] as? String)?.trim() == reqId }
        } else {
            null
        }
        if (found == null && reqId.isBlank()) {
            return null to SnowError(ErrorCode.INVALID_PAYLOAD, "Missing item_id for clipboard_buffer_apply.")
        }

        val itemType = (found?.get("type") as? String)?.trim()?.lowercase(Locale.ROOT)
            ?: (data["type"] as? String)?.trim()?.lowercase(Locale.ROOT)
            ?: "text"
        val stageOnly = (data["stage_only"] as? Boolean) == true
        val isRelayMode = (data["relay_mode"] as? Boolean) == true

        if (itemType != "image") {
            val textContent = (found?.get("text_content") as? String)
                ?: (found?.get("preview_text") as? String)
                ?: (data["text_content"] as? String)
            if (textContent == null) {
                return null to SnowError(ErrorCode.FILE_NOT_FOUND, "Clipboard item '$reqId' not found.")
            }
            return mapOf(
                "status" to "success",
                "action" to "clipboard_buffer_apply",
                "item_id" to reqId,
                "type" to itemType,
                "text_content" to textContent
            ) to null
        }

        val expectedSha = (found?.get("sha256") as? String)?.trim()
            ?: (data["sha256"] as? String)?.trim()
        val imgFile = findLocalClipboardImageFile(reqId, expectedSha)
            ?: return null to SnowError(ErrorCode.FILE_NOT_FOUND, "Clipboard image '$reqId' is not cached on peer.")

        val sha256 = try {
            FileTransferClient.computeSha256(imgFile)
        } catch (e: Exception) {
            return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed hashing clipboard image: ${e.message}")
        }
        val mimeType = when (imgFile.extension.lowercase(Locale.ROOT)) {
            "jpg", "jpeg" -> "image/jpeg"
            "webp" -> "image/webp"
            else -> "image/png"
        }

        val ms = mediaServer
        if (stageOnly && ms != null && !isRelayMode) {
            val record = try {
                ms.registerDownloadTransfer(
                    deviceId = cleanSource,
                    file = imgFile,
                    sha256 = sha256,
                    fileSize = imgFile.length()
                )
            } catch (e: Exception) {
                return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed staging clipboard image: ${e.message}")
            }
            return mapOf(
                "status" to "success",
                "action" to "clipboard_buffer_apply",
                "item_id" to reqId,
                "type" to "image",
                "staged" to true,
                "stage_only" to true,
                "transfer_id" to record.transferId,
                "file_name" to imgFile.name,
                "file_size" to record.fileSize,
                "size_bytes" to record.fileSize,
                "sha256" to record.sha256,
                "transfer_port" to ms.boundPort,
                "mime_type" to mimeType
            ) to null
        }

        return mapOf(
            "status" to "success",
            "action" to "clipboard_buffer_apply",
            "item_id" to reqId,
            "type" to "image",
            "staged" to false,
            "stage_only" to stageOnly,
            "relay_staged" to false,
            "file_name" to imgFile.name,
            "file_size" to imgFile.length(),
            "size_bytes" to imgFile.length(),
            "sha256" to sha256,
            "mime_type" to mimeType
        ) to null
    }

    private fun stageDownloadForPeer(
        ms: AndroidPeerMediaServer,
        dispatcher: AndroidCapabilityDispatcher,
        peerDeviceId: String,
        data: Map<String, Any?>
    ): Pair<Map<String, Any?>?, SnowError?> {
        val (resolved, err) = resolveFileForStage(dispatcher, data, ms.partsRoot)
        if (err != null || resolved == null) {
            return null to (err ?: SnowError(ErrorCode.INTERNAL_ERROR, "Failed resolving file."))
        }
        val localFile = resolved.file
        val sha256 = try {
            FileTransferClient.computeSha256(localFile)
        } catch (e: Exception) {
            return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed computing digest: ${e.message}")
        }
        val record = try {
            ms.registerDownloadTransfer(
                deviceId = peerDeviceId,
                file = localFile,
                sha256 = sha256,
                fileSize = localFile.length()
            )
        } catch (e: Exception) {
            return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed registering transfer: ${e.message}")
        }
        return mapOf(
            "status" to "success",
            "data" to mapOf(
                "transfer_id" to record.transferId,
                "file_name" to resolved.baseName,
                "file_size" to record.fileSize,
                "sha256" to record.sha256,
                "transfer_port" to ms.boundPort
            )
        ) to null
    }

    suspend fun sendRequestToPeer(
        targetDeviceId: String,
        action: String,
        data: Map<String, Any?> = emptyMap(),
        timeoutMs: Long = 20_000L
    ): Pair<Map<String, Any?>?, String?> {
        val srv = server ?: return null to "DEVICE_OFFLINE: Android Peer Host is not active."
        return srv.sendRequestToPeer(targetDeviceId, action, data, timeoutMs)
    }

    /**
     * Return the live reachability profile governed by host mode state.
     */
    fun getReachabilityProfile(): ReachabilityProfile {
        return if (isHostModeActive()) {
            ReachabilityProfile.FOREGROUND_HOST
        } else {
            ReachabilityProfile.ACTIVE_SESSION_PEER
        }
    }
}
