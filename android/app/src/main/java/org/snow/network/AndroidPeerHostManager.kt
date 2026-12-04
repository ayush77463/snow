package org.snow.network

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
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
import org.snow.protocol.ErrorCode
import org.snow.protocol.SnowError
import org.snow.security.AndroidSelfSignedCertGenerator
import org.snow.security.DeviceIdentity
import org.snow.security.DeviceKeyIdentity
import org.snow.security.DeviceKeyManager
import org.snow.security.EncryptedFilePeerHostCertStorage
import org.snow.security.PeerHostCertStorage
import org.snow.security.SafeLog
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
    var lastRendezvousId: String? = null
    private val mergeProposals = java.util.concurrent.ConcurrentHashMap<String, MergeProposalRecord>()
    private var consentEngine: NetworkConsentEngine? = null
    val federationBridgeManager = FederationBridgeManager(clockMillis = { clockMillis() })
    private val networkJoinCredentials = java.util.concurrent.ConcurrentHashMap<String, NetworkJoinCredential>()
    private val pendingNetworkJoinRequests = java.util.concurrent.ConcurrentHashMap<String, NetworkJoinRequestRecord>()
    internal var tokenStorageForJoin: TokenStorage? = null
    internal var certPinStorageForJoin: org.snow.security.CertPinStorage? = null
    private var failedPinAttempts: Int = 0
    private var lockoutUntilMillis: Long = 0L
    internal var clockMillis: () -> Long = { System.currentTimeMillis() }
    private val secureRandom = java.security.SecureRandom()
    private val managerScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var activeRendezvousRegisterJob: Job? = null
    private val hubHttpClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(6, TimeUnit.SECONDS)
            .readTimeout(8, TimeUnit.SECONDS)
            .writeTimeout(8, TimeUnit.SECONDS)
            .build()
    }
    @Volatile
    internal var hubHttpClientForTest: OkHttpClient? = null
    @Volatile
    private var activeDispatcher: AndroidCapabilityDispatcher? = null
    @Volatile
    private var activePerDeviceProfileProvider: ((String) -> String)? = null

    @Volatile
    var capabilityDispatcherProvider: (() -> AndroidCapabilityDispatcher?)? = null

    @Volatile
    var secondaryTokenStorage: TokenStorage? = null

    @Volatile
    var onPeerAuthenticated: ((PeerAuthEvent) -> Unit)? = null

    @Volatile
    var onPeerDisconnected: ((peerDeviceId: String) -> Unit)? = null

    @Volatile
    var onProposalEvent: ((eventName: String, proposalMap: Map<String, Any?>) -> Unit)? = null

    @Volatile
    var onTransportModeSync: ((fromDeviceId: String, targetDeviceId: String, mode: String, data: Map<String, Any?>) -> Unit)? = null

    @Volatile
    var onNetworkRosterSynced: ((senderId: String?, outcome: NetworkConsentEngine.NetworkMutationResult) -> Unit)? = null

    @Volatile
    var onNetworkJoinRequestReceived: ((NetworkJoinRequestRecord) -> Unit)? = null

    @Volatile
    var onNetworkJoinDecisionReceived: ((Map<String, Any?>) -> Unit)? = null

    @Volatile
    var onFederationGrantUpdated: ((action: String, data: Map<String, Any?>) -> Unit)? = null

    @Volatile
    var activeFederationBridgeActiveProvider: (() -> Boolean)? = null

    @Volatile
    var additionalOnlineDeviceIdsProvider: (() -> Set<String>)? = null

    @Volatile
    var hubHttpUrlProvider: (() -> String?)? = null

    @Volatile
    var deviceKeyIdentityProvider: (() -> DeviceKeyIdentity?)? = null

    @Volatile
    var localDeviceIdProvider: (() -> String?)? = null

    @Volatile
    var rendezvousRegistrar: ((pin: String, handshakeToken: String?, snowId: String?, networkId: String?, ttlSeconds: Long) -> Unit)? = null

    @Synchronized
    fun getOrInitConsentEngine(localId: String = configuredLocalDeviceId): NetworkConsentEngine {
        val cleanLocal = localId.trim().ifBlank {
            localDeviceIdProvider?.invoke()?.trim().orEmpty()
        }
        val existing = consentEngine
        if (existing != null) {
            return existing
        }
        val created = NetworkConsentEngine(
            localDeviceId = cleanLocal,
            clockMillis = clockMillis
        )
        configuredNetworkId?.let { net ->
            created.seedNetwork(net, ownerDeviceId = cleanLocal, memberDeviceIds = listOf(cleanLocal))
        }
        consentEngine = created
        return created
    }

    fun getOnlineConsentDeviceIds(): Set<String> {
        val out = linkedSetOf<String>()
        val localId = configuredLocalDeviceId.ifBlank { localDeviceIdProvider?.invoke()?.trim().orEmpty() }
        if (localId.isNotBlank()) out.add(localId)
        server?.listAuthenticatedPeerDeviceIds()?.forEach { id ->
            if (id.isNotBlank()) out.add(id.trim())
        }
        additionalOnlineDeviceIdsProvider?.invoke()?.forEach { id ->
            if (id.isNotBlank()) out.add(id.trim())
        }
        return out
    }

    fun seedConsentNetworks(networks: List<NetworkConsentEngine.AuthoritativeNetwork>) {
        getOrInitConsentEngine().replaceAllNetworks(networks)
    }

    @JvmOverloads
    fun seedConsentNetwork(
        networkId: String,
        ownerDeviceId: String,
        memberDeviceIds: Collection<String>,
        networkName: String = "SNOW Network",
        headDeviceId: String = ownerDeviceId,
        headSnowId: String = "",
        headDeviceName: String = "",
        joinPolicy: String = NetworkConsentEngine.JOIN_POLICY_HEAD_ONLY
    ) {
        getOrInitConsentEngine().seedNetwork(
            networkId = networkId,
            ownerDeviceId = ownerDeviceId,
            memberDeviceIds = memberDeviceIds,
            networkName = networkName,
            headDeviceId = headDeviceId,
            headSnowId = headSnowId,
            headDeviceName = headDeviceName,
            joinPolicy = joinPolicy
        )
    }

    fun listConsentNetworks(deviceId: String? = null): List<Map<String, Any?>> {
        return getOrInitConsentEngine().listNetworksForDevice(deviceId).map { it.toMap() }
    }

    fun listPendingConsentProposals(deviceId: String? = null): List<Map<String, Any?>> {
        return getOrInitConsentEngine().listPendingProposalsForDevice(deviceId).map { it.toMap() }
    }

    fun voteLocalProposal(proposalId: String, approve: Boolean): NetworkConsentEngine.VoteOutcome {
        val engine = getOrInitConsentEngine()
        val localId = configuredLocalDeviceId.ifBlank { localDeviceIdProvider?.invoke()?.trim().orEmpty() }
        val res = engine.castVote(
            proposalId = proposalId,
            voterDeviceId = localId,
            decisionRaw = if (approve) "approve" else "reject",
            onlineDeviceIds = getOnlineConsentDeviceIds()
        )
        if (res.success && res.proposal != null) {
            server?.broadcastProposalEvent(res.eventName, res.proposal)
            val resulting = res.proposal.resultingNetworkId
            if ((res.proposal.status == "APPROVED_FULL" || res.proposal.status == "APPROVED_SUBSET") &&
                !resulting.isNullOrBlank() &&
                localId in (engine.getNetwork(resulting)?.memberDeviceIds ?: emptySet())
            ) {
                setConfiguredNetworkId(resulting)
                onHostNetworkUpdatedCallback?.invoke(resulting)
            }
            onProposalEvent?.invoke(res.eventName, res.proposal.toMap())
        }
        return res
    }

    fun revokePeerMediaAccess(deviceId: String) {
        mediaServer?.revokeDevice(deviceId)
    }

    fun disconnectPeerSession(peerId: String, reason: String = "Switched to E2E Relay") {
        server?.disconnectPeerSession(peerId, reason)
    }

    fun broadcastProposalEvent(eventName: String, prop: NetworkConsentEngine.ConsentProposal) {
        server?.broadcastProposalEvent(eventName, prop)
    }

    fun broadcastControlActionToPeers(
        targetDeviceIds: Collection<String>?,
        action: String,
        data: Map<String, Any?>
    ) {
        server?.broadcastControlActionToPeers(targetDeviceIds, action, data)
    }

    fun handleRelayedControlAction(
        sourceDeviceId: String,
        action: String,
        data: Map<String, Any?>?
    ): Pair<Map<String, Any?>?, SnowError?>? {
        return processControlAction(
            sourceDeviceId = sourceDeviceId,
            action = action,
            data = data,
            sessionAuthenticated = true
        )
    }

    internal fun effectiveLocalDeviceId(): String =
        configuredLocalDeviceId.ifBlank { localDeviceIdProvider?.invoke()?.trim().orEmpty() }

    private fun resolvePeerCertFingerprintForHost(): String {
        val fromState = _hostState.value.certFingerprint
            .replace(":", "").replace(" ", "").trim().uppercase(Locale.ROOT)
        if (fromState.length == 64 && fromState.all { it in '0'..'9' || it in 'A'..'F' }) return fromState
        return runCatching {
            AndroidSelfSignedCertGenerator.loadOrCreate(certStorage, regenerateOnCorruption = false)
                .fingerprint.replace(":", "").replace(" ", "").trim().uppercase(Locale.ROOT)
        }.getOrNull()?.takeIf { it.length == 64 } ?: ""
    }

    fun listPendingJoinRequests(networkId: String? = null): List<NetworkJoinRequestRecord> {
        val cleanNet = networkId?.trim()?.uppercase(Locale.ROOT)
        return pendingNetworkJoinRequests.values
            .filter { it.status == "PENDING" && (cleanNet.isNullOrBlank() || it.networkId == cleanNet) }
            .sortedByDescending { it.createdAtMs }
    }

    fun getNetworkJoinRequest(requestId: String): NetworkJoinRequestRecord? =
        pendingNetworkJoinRequests[requestId.trim()]

    fun markNetworkJoinRequestResolved(requestId: String, approved: Boolean): NetworkJoinRequestRecord? {
        val rec = pendingNetworkJoinRequests[requestId.trim()] ?: return null
        rec.status = if (approved) "APPROVED" else "DENIED"
        return rec
    }

    @Synchronized
    fun generateNetworkJoinPinAndQr(
        networkId: String,
        networkName: String,
        headDeviceId: String,
        headSnowId: String,
        hubUrl: String? = null,
        rdvId: String? = null,
        ttlMs: Long = 120_000L
    ): Triple<NetworkJoinCredential, String, String?>? {
        val cleanNet = networkId.trim().uppercase(Locale.ROOT)
        if (!isValidCanonicalNetworkId(cleanNet)) return null
        val now = clockMillis()
        val pinVal = String.format("%06d", secureRandom.nextInt(1_000_000))
        val tokBytes = ByteArray(24)
        secureRandom.nextBytes(tokBytes)
        val htok = Base64.getUrlEncoder().withoutPadding().encodeToString(tokBytes)
        val cred = NetworkJoinCredential(
            networkId = cleanNet,
            networkName = networkName.trim().ifBlank { "SNOW Network" },
            pin = pinVal,
            handshakeToken = htok,
            createdAtMs = now,
            expiresAtMs = now + ttlMs.coerceIn(10_000L, 120_000L)
        )
        networkJoinCredentials[cleanNet] = cred
        try {
            onRendezvousSlotOpened?.invoke()
        } catch (_: Exception) {}

        val rankedIps = enumerateLocalIpv4Candidates()
        val cleanFp = resolvePeerCertFingerprintForHost()
        val expSec = cred.expiresAtMs / 1000L
        val effectiveHub = hubUrl?.trim()?.takeIf { it.isNotBlank() }
            ?: hubHttpUrlProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }
        val json = JSONObject().apply {
            put("v", 2)
            put("kind", "network_join")
            put("network_id", cleanNet)
            put("network_name", cred.networkName)
            put("head_device_id", headDeviceId)
            if (headSnowId.isNotBlank()) put("head_snow_id", headSnowId.trim().uppercase(Locale.ROOT))
            if (cleanFp.isNotBlank()) put("fp", cleanFp)
            put("ips", org.json.JSONArray(rankedIps))
            put("port", activePort)
            put("transfer_port", activeMediaPort)
            put("pin", pinVal)
            put("handshake_token", htok)
            effectiveHub?.let { put("hub_url", it) }
            rdvId?.trim()?.takeIf { it.isNotBlank() }?.let { put("rdv_id", it) }
            put("exp", expSec)
        }
        return Triple(cred, json.toString(), rdvId)
    }

    @Synchronized
    fun verifyNetworkJoinCredential(
        networkId: String,
        pin: String?,
        handshakeToken: String?
    ): PinVerificationResult {
        val cleanNet = networkId.trim().uppercase(Locale.ROOT)
        val cred = networkJoinCredentials[cleanNet]
            ?: return PinVerificationResult(PinVerificationStatus.EXPIRED, message = "No active Network Join PIN or QR.")
        val now = clockMillis()
        if (cred.isCancelled || now > cred.expiresAtMs) {
            networkJoinCredentials.remove(cleanNet)
            return PinVerificationResult(PinVerificationStatus.EXPIRED, message = "Network Join PIN/QR expired.")
        }
        if (cred.failedAttempts >= MAX_FAILED_PIN_ATTEMPTS) {
            return PinVerificationResult(PinVerificationStatus.LOCKED, lockoutSeconds = 60L, message = "Network Join PIN locked due to repeated invalid attempts.")
        }
        val cleanTok = handshakeToken?.trim()?.takeIf { it.isNotBlank() }
        if (cleanTok != null) {
            val matchTok = cleanTok.length >= 16 && MessageDigest.isEqual(
                cleanTok.toByteArray(Charsets.UTF_8),
                cred.handshakeToken.toByteArray(Charsets.UTF_8)
            )
            if (matchTok) {
                return PinVerificationResult(PinVerificationStatus.SUCCESS, message = "Network Join QR verified.")
            }
            cred.failedAttempts += 1
            return if (cred.failedAttempts >= MAX_FAILED_PIN_ATTEMPTS) {
                cred.isCancelled = true
                PinVerificationResult(PinVerificationStatus.LOCKED, lockoutSeconds = 60L, message = "Network Join locked after repeated invalid attempts.")
            } else {
                val rem = (MAX_FAILED_PIN_ATTEMPTS - cred.failedAttempts).coerceAtLeast(1)
                PinVerificationResult(PinVerificationStatus.INVALID_PIN, remainingAttempts = rem, message = "Invalid Network Join token ($rem attempts remaining).")
            }
        }
        val cleanPin = pin?.trim().orEmpty()
        val syntaxOk = cleanPin.length == 6 && cleanPin.all { it.isDigit() }
        val matchPin = syntaxOk && MessageDigest.isEqual(
            cleanPin.toByteArray(Charsets.UTF_8),
            cred.pin.toByteArray(Charsets.UTF_8)
        )
        if (matchPin) {
            return PinVerificationResult(PinVerificationStatus.SUCCESS, message = "Network Join PIN verified.")
        }
        cred.failedAttempts += 1
        return if (cred.failedAttempts >= MAX_FAILED_PIN_ATTEMPTS) {
            cred.isCancelled = true
            PinVerificationResult(PinVerificationStatus.LOCKED, lockoutSeconds = 60L, message = "Network Join PIN locked after $MAX_FAILED_PIN_ATTEMPTS failed attempts.")
        } else {
            val rem = (MAX_FAILED_PIN_ATTEMPTS - cred.failedAttempts).coerceAtLeast(1)
            PinVerificationResult(PinVerificationStatus.INVALID_PIN, remainingAttempts = rem, message = "Invalid Network Join PIN ($rem attempts remaining).")
        }
    }

    fun getActiveNetworkJoinCredential(networkId: String): NetworkJoinCredential? {
        val cred = networkJoinCredentials[networkId.trim().uppercase(Locale.ROOT)] ?: return null
        return if (cred.isValidAt(clockMillis())) cred else null
    }

    fun processControlAction(
        sourceDeviceId: String,
        action: String,
        data: Map<String, Any?>?,
        sessionAuthenticated: Boolean = true,
        callerNetworkId: String? = null
    ): Pair<Map<String, Any?>?, SnowError?>? {
        val cleanSource = sourceDeviceId.trim()
        val payload = data ?: emptyMap()
        val eng = getOrInitConsentEngine()
        val localId = effectiveLocalDeviceId()
        configuredNetworkId?.let { net ->
            eng.seedNetwork(net, ownerDeviceId = localId, memberDeviceIds = listOf(localId))
        }
        val principal = (payload["principal"] as? String) ?: (payload["execution_principal"] as? String)
        val networkAdminActions = setOf(
            "network_roster_sync",
            "network_head_transfer",
            "network_member_remove",
            "network_join_request",
            "network_join_decision",
            "federation_bridge_handshake",
            "federation_tier_update",
            "federation_grant_update",
            "federation_revoke",
            "federation_kill_switch"
        )
        if (action in networkAdminActions && FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            return null to SnowError(
                ErrorCode.UNAUTHORIZED,
                "${FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is strictly forbidden from network or federation mutations."
            )
        }

        // Enforce 5-tier device ∩ grant & non-transitivity if caller is a federated external peer
        val localActiveNets = eng.listNetworksForDevice(localId)
        val isLocalMember = localActiveNets.any { net ->
            cleanSource.isNotEmpty() && cleanSource in net.memberDeviceIds
        }
        if (!isLocalMember && action !in networkAdminActions && action != "networks_list" && action != "transport_mode_sync") {
            val fedGrant = federationBridgeManager.findActiveGrantForCaller(cleanSource, callerNetworkId)
            if (fedGrant != null) {
                val deviceProf = activePerDeviceProfileProvider?.invoke(cleanSource)
                    ?: activeDispatcher?.activePermissionProfile
                    ?: "files_and_clipboard"
                val transitHops = (payload["transit_hops"] as? Number)?.toInt() ?: 0
                val viaNet = (payload["via_network_id"] as? String)
                val srcNet = (payload["source_network_id"] as? String) ?: fedGrant.peerNetworkId
                val tgtNet = (payload["target_network_id"] as? String) ?: fedGrant.localNetworkId
                val (allowed, denyMsg) = FederationBridgePolicy.evaluateFederatedRequest(
                    deviceProfile = deviceProf,
                    grantTier = fedGrant.tier,
                    action = action,
                    transitHops = transitHops,
                    viaNetworkId = viaNet,
                    sourceNetworkId = srcNet,
                    targetNetworkId = tgtNet
                )
                if (!allowed) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, denyMsg ?: "PERMISSION_DENIED over federation bridge.")
                }
            }
        }

        return when (action) {
            "network_roster_sync" -> {
                if (!sessionAuthenticated) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, "Session authentication required for network_roster_sync.")
                }
                val res = eng.applyRosterSync(cleanSource.ifBlank { null }, payload, principal ?: "OWNER_MANUAL")
                if (!res.success) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, res.errorMessage ?: "Roster sync rejected.")
                }
                if (res.dissolved || res.removedLocal) {
                    if (configuredNetworkId.equals(res.networkId, ignoreCase = true)) {
                        setConfiguredNetworkId(null)
                        onHostNetworkUpdatedCallback?.invoke(null)
                    }
                } else if (res.network != null && localId in res.network.memberDeviceIds) {
                    setConfiguredNetworkId(res.network.networkId)
                    onHostNetworkUpdatedCallback?.invoke(res.network.networkId)
                }
                onNetworkRosterSynced?.invoke(cleanSource.ifBlank { null }, res)
                mapOf(
                    "status" to "success",
                    "action" to "network_roster_sync",
                    "data" to (res.network?.toMap() ?: mapOf(
                        "network_id" to res.networkId,
                        "dissolved" to res.dissolved,
                        "removed_local" to res.removedLocal
                    ))
                ) to null
            }
            "network_head_transfer" -> {
                if (!sessionAuthenticated) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, "Session authentication required for network_head_transfer.")
                }
                val netId = (payload["network_id"] as? String)?.trim()?.uppercase(Locale.ROOT).orEmpty()
                val targetId = ((payload["target_device_id"] as? String) ?: (payload["new_head_device_id"] as? String))?.trim().orEmpty()
                val targetSnow = (payload["target_snow_id"] as? String).orEmpty()
                val targetName = (payload["target_device_name"] as? String).orEmpty()
                val res = eng.transferHead(
                    networkId = netId,
                    actingDeviceId = cleanSource,
                    targetDeviceId = targetId,
                    targetSnowId = targetSnow,
                    targetDeviceName = targetName,
                    principal = principal ?: "OWNER_MANUAL"
                )
                if (!res.success || res.network == null) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, res.errorMessage ?: "Head transfer rejected.")
                }
                onNetworkRosterSynced?.invoke(cleanSource, res)
                mapOf("status" to "success", "action" to "network_head_transfer", "data" to res.network.toMap()) to null
            }
            "network_member_remove" -> {
                if (!sessionAuthenticated) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, "Session authentication required for network_member_remove.")
                }
                val netId = (payload["network_id"] as? String)?.trim()?.uppercase(Locale.ROOT).orEmpty()
                val targetId = ((payload["member_id"] as? String)
                    ?: (payload["target_device_id"] as? String)
                    ?: (payload["device_id"] as? String))?.trim()?.ifBlank { cleanSource } ?: cleanSource
                val res = eng.removeOrLeaveMember(
                    networkId = netId,
                    actingDeviceId = cleanSource,
                    targetDeviceId = targetId,
                    principal = principal ?: "OWNER_MANUAL"
                )
                if (!res.success) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, res.errorMessage ?: "Member removal rejected.")
                }
                if (res.dissolved || res.removedLocal) {
                    if (configuredNetworkId.equals(res.networkId, ignoreCase = true)) {
                        setConfiguredNetworkId(null)
                        onHostNetworkUpdatedCallback?.invoke(null)
                    }
                }
                onNetworkRosterSynced?.invoke(cleanSource, res)
                mapOf(
                    "status" to "success",
                    "action" to "network_member_remove",
                    "data" to (res.network?.toMap() ?: mapOf(
                        "network_id" to res.networkId,
                        "dissolved" to true,
                        "removed_device_id" to targetId
                    ))
                ) to null
            }
            "network_join_request" -> {
                val netId = (payload["network_id"] as? String)?.trim()?.uppercase(Locale.ROOT).orEmpty()
                val net = eng.getNetwork(netId)
                    ?: return null to SnowError(ErrorCode.INVALID_PAYLOAD, "NETWORK_NOT_FOUND: Network '$netId' not found on this device.")
                if (net.effectiveHeadId() != localId) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, "${NetworkConsentEngine.ERR_HEAD_AUTHORITY_REQUIRED}: Only Network Head can approve join requests.")
                }
                val reqDevId = (payload["device_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: cleanSource
                if (reqDevId.isBlank()) {
                    return null to SnowError(ErrorCode.INVALID_PAYLOAD, "Missing requester device_id.")
                }
                val reqSnowId = (payload["snow_id"] as? String)?.trim()?.uppercase(Locale.ROOT).orEmpty()
                val reqName = (payload["device_name"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: reqDevId
                val reqType = (payload["device_type"] as? String)?.trim()?.lowercase(Locale.ROOT)?.ifBlank { "android" } ?: "android"
                val reqPin = (payload["pin"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                val reqHtok = (payload["handshake_token"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                val reqFp = (payload["cert_fingerprint"] as? String)?.replace(":", "")?.replace(" ", "")?.trim()?.uppercase(Locale.ROOT)

                if (reqPin != null || reqHtok != null) {
                    val vRes = verifyNetworkJoinCredential(netId, reqPin, reqHtok)
                    if (vRes.status != PinVerificationStatus.SUCCESS) {
                        val errCode = when (vRes.status) {
                            PinVerificationStatus.EXPIRED -> ErrorCode.PIN_EXPIRED
                            PinVerificationStatus.LOCKED -> ErrorCode.PAIRING_LOCKED
                            PinVerificationStatus.INVALID_PIN -> ErrorCode.INVALID_PIN
                            PinVerificationStatus.SUCCESS -> ErrorCode.UNAUTHORIZED
                        }
                        return null to SnowError(errCode, vRes.message)
                    }
                    val admitRes = eng.admitMember(
                        networkId = netId,
                        memberDeviceId = reqDevId,
                        memberSnowId = reqSnowId,
                        memberName = reqName,
                        memberType = reqType
                    )
                    if (!admitRes.success || admitRes.network == null) {
                        return null to SnowError(ErrorCode.INTERNAL_ERROR, admitRes.errorMessage ?: "Failed admitting member.")
                    }
                    val issuedToken = UUID.randomUUID().toString().replace("-", "") + UUID.randomUUID().toString().replace("-", "")
                    tokenStorageForJoin?.saveTokenForDevice(reqDevId, issuedToken)
                    secondaryTokenStorage?.saveTokenForDevice(reqDevId, issuedToken)
                    if (!reqFp.isNullOrBlank() && reqFp.length == 64) {
                        certPinStorageForJoin?.let { cps ->
                            if (cps.getPinnedFingerprintForDevice(reqDevId) == null) {
                                cps.pinFingerprintForDevice(reqDevId, reqFp)
                            }
                        }
                    }
                    onNetworkRosterSynced?.invoke(localId, admitRes)
                    val rosterMap = admitRes.network.toMap()
                    return mapOf(
                        "status" to "JOINED",
                        "action" to "network_join_request",
                        "network_id" to netId,
                        "network_name" to admitRes.network.networkName,
                        "auth_token" to issuedToken,
                        "head_device_id" to admitRes.network.effectiveHeadId(),
                        "head_snow_id" to admitRes.network.headSnowId,
                        "head_device_name" to admitRes.network.headDeviceName,
                        "head_cert_fingerprint" to resolvePeerCertFingerprintForHost(),
                        "roster" to rosterMap,
                        "data" to mapOf(
                            "status" to "JOINED",
                            "network_id" to netId,
                            "network_name" to admitRes.network.networkName,
                            "auth_token" to issuedToken,
                            "roster" to rosterMap
                        )
                    ) to null
                }

                // Path B (without PIN): requires already-authenticated paired session
                if (!sessionAuthenticated) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, "Authentication or Network Join PIN/QR required.")
                }
                val existingPending = pendingNetworkJoinRequests.values.firstOrNull {
                    it.status == "PENDING" && it.networkId == netId && it.requesterDeviceId.equals(reqDevId, ignoreCase = true)
                }
                val record = existingPending ?: NetworkJoinRequestRecord(
                    requestId = "jreq-${UUID.randomUUID().toString().replace("-", "").take(10)}",
                    networkId = netId,
                    requesterDeviceId = reqDevId,
                    requesterSnowId = reqSnowId,
                    requesterName = reqName,
                    requesterType = reqType,
                    createdAtMs = clockMillis()
                ).also { pendingNetworkJoinRequests[it.requestId] = it }
                onNetworkJoinRequestReceived?.invoke(record)
                return mapOf(
                    "status" to "PENDING_HEAD_APPROVAL",
                    "action" to "network_join_request",
                    "request_id" to record.requestId,
                    "network_id" to netId,
                    "head_device_id" to net.effectiveHeadId(),
                    "head_device_name" to net.headDeviceName,
                    "message" to "Waiting for Network Head approval...",
                    "data" to mapOf(
                        "status" to "PENDING_HEAD_APPROVAL",
                        "request_id" to record.requestId,
                        "network_id" to netId,
                        "message" to "Waiting for Network Head approval..."
                    )
                ) to null
            }
            "network_join_decision" -> {
                if (!sessionAuthenticated) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, "Session authentication required for network_join_decision.")
                }
                val netId = (payload["network_id"] as? String)?.trim()?.uppercase(Locale.ROOT).orEmpty()
                val existing = eng.getNetwork(netId)
                if (existing != null && cleanSource.isNotBlank() && existing.effectiveHeadId().isNotBlank() &&
                    !cleanSource.equals(existing.effectiveHeadId(), ignoreCase = true)
                ) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, "${NetworkConsentEngine.ERR_HEAD_AUTHORITY_REQUIRED}: Only Network Head can issue join decisions.")
                }
                @Suppress("UNCHECKED_CAST")
                val rosterMap = (payload["roster"] as? Map<String, Any?>)
                val status = (payload["status"] as? String)?.trim()?.uppercase(Locale.ROOT).orEmpty()
                if ((status == "JOINED" || status == "APPROVED") && rosterMap != null) {
                    val syncRes = eng.applyRosterSync(cleanSource.ifBlank { null }, rosterMap, "OWNER_MANUAL")
                    if (syncRes.success && syncRes.network != null && localId in syncRes.network.memberDeviceIds) {
                        setConfiguredNetworkId(syncRes.network.networkId)
                        onHostNetworkUpdatedCallback?.invoke(syncRes.network.networkId)
                        onNetworkRosterSynced?.invoke(cleanSource, syncRes)
                    }
                }
                onNetworkJoinDecisionReceived?.invoke(payload)
                return mapOf("status" to "success", "action" to "network_join_decision") to null
            }
            "federation_bridge_handshake" -> {
                val activeCode = federationBridgeManager.getActiveBridgeCode()
                val targetNet = (payload["target_network_id"] as? String)?.trim()?.uppercase(Locale.ROOT)
                    ?: activeCode?.networkId.orEmpty()
                val activeNet = eng.getNetwork(targetNet)
                val isLocalHead = activeNet != null && activeNet.effectiveHeadId() == localId
                if (activeNet == null || !isLocalHead) {
                    return null to SnowError(
                        ErrorCode.UNAUTHORIZED,
                        "${FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can accept federation bridge handshakes."
                    )
                }
                val presentedCode = ((payload["code"] as? String) ?: (payload["federation_code"] as? String)).orEmpty()
                val srcNetId = (payload["source_network_id"] as? String).orEmpty()
                val srcNetName = (payload["source_network_name"] as? String).orEmpty()
                val peerHeadId = ((payload["head_device_id"] as? String) ?: cleanSource).trim()
                val peerHeadSnow = (payload["head_snow_id"] as? String).orEmpty()
                val peerFp = (payload["cert_fingerprint"] as? String).orEmpty()
                val reqTier = (payload["tier"] as? String)?.takeIf { it.isNotBlank() } ?: "files_and_clipboard"
                val rawRoster = (payload["roster_devices"] as? List<*>) ?: emptyList<Any>()
                val rDevIds = linkedSetOf<String>().apply { if (peerHeadId.isNotEmpty()) add(peerHeadId) }
                val rSnowIds = linkedSetOf<String>().apply { if (peerHeadSnow.isNotBlank()) add(peerHeadSnow.trim().uppercase(Locale.ROOT)) }
                rawRoster.forEach { item ->
                    val m = item as? Map<*, *> ?: return@forEach
                    (m["device_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() }?.let { rDevIds.add(it) }
                    (m["snow_id"] as? String)?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }?.let { rSnowIds.add(it) }
                }
                val hsRes = federationBridgeManager.validateAndConsumeBridgeHandshake(
                    presentedCode = presentedCode,
                    sourceNetworkId = srcNetId,
                    sourceNetworkName = srcNetName,
                    targetNetworkId = targetNet,
                    peerHeadDeviceId = peerHeadId,
                    peerHeadSnowId = peerHeadSnow,
                    peerCertFingerprint = peerFp,
                    requestedTier = reqTier,
                    rosterDeviceIds = rDevIds,
                    rosterSnowIds = rSnowIds,
                    principal = principal ?: "OWNER_MANUAL"
                )
                if (!hsRes.success || hsRes.grant == null) {
                    return null to SnowError(hsRes.errorCode ?: ErrorCode.UNAUTHORIZED, hsRes.errorMessage ?: "Federation handshake rejected.")
                }
                val grant = hsRes.grant
                certPinStorageForJoin?.let { cps ->
                    if (peerHeadId.isNotBlank() && grant.peerCertFingerprint.length == 64 && cps.getPinnedFingerprintForDevice(peerHeadId) == null) {
                        cps.pinFingerprintForDevice(peerHeadId, grant.peerCertFingerprint)
                    }
                }
                val localRosterMap = activeNet.toMap()
                @Suppress("UNCHECKED_CAST")
                val localMembers = localRosterMap["members"] as? List<Map<String, Any?>> ?: emptyList()
                val respData = mapOf(
                    "status" to "BRIDGED",
                    "grant_id" to grant.grantId,
                    "network_id" to activeNet.networkId,
                    "network_name" to activeNet.networkName,
                    "head_device_id" to activeNet.effectiveHeadId(),
                    "head_snow_id" to (activeNet.headSnowId.ifBlank { configuredSnowId ?: "" }),
                    "head_device_name" to activeNet.headDeviceName,
                    "cert_fingerprint" to resolvePeerCertFingerprintForHost(),
                    "tier" to grant.tier,
                    "roster_devices" to localMembers,
                    "transit_routing_forbidden" to true,
                    "forbidden_capabilities" to FederationBridgePolicy.FORBIDDEN_FEDERATED_CAPABILITIES.toList()
                )
                onFederationGrantUpdated?.invoke("federation_grant_created", grant.toMap())
                return mapOf(
                    "status" to "success",
                    "action" to "federation_bridge_handshake",
                    "data" to respData
                ) to null
            }
            "federation_tier_update", "federation_grant_update", "federation_revoke", "federation_kill_switch" -> {
                if (!sessionAuthenticated) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, "Session authentication required.")
                }
                val peerNetId = ((payload["source_network_id"] as? String) ?: (payload["network_id"] as? String))
                    ?.trim()?.uppercase(Locale.ROOT).orEmpty()
                val grant = federationBridgeManager.findActiveGrantForCaller(cleanSource, peerNetId)
                if (grant != null && grant.peerHeadDeviceId.isNotBlank() &&
                    !grant.peerHeadDeviceId.equals(cleanSource, ignoreCase = true)
                ) {
                    return null to SnowError(
                        ErrorCode.UNAUTHORIZED,
                        "${FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED}: Only the peer Network Head can modify or revoke this bridge."
                    )
                }
                if (action == "federation_revoke" || action == "federation_kill_switch") {
                    val gid = (payload["grant_id"] as? String)?.trim().orEmpty()
                    val reason = (payload["reason"] as? String)?.trim().orEmpty().ifBlank { "Revoked by peer Network Head" }
                    if (gid.isNotEmpty()) {
                        federationBridgeManager.revokeGrant(gid, isLocalHead = true, reason = reason)
                    } else if (peerNetId.isNotEmpty()) {
                        federationBridgeManager.revokePeerNetworkGrants(peerNetId, reason)
                    }
                } else {
                    val gid = (payload["grant_id"] as? String)?.trim().orEmpty()
                    val tier = (payload["tier"] as? String)?.trim().orEmpty()
                    if (gid.isNotEmpty() && tier.isNotEmpty()) {
                        federationBridgeManager.updateGrantTier(gid, tier, isLocalHead = true)
                    }
                }
                onFederationGrantUpdated?.invoke(action, payload)
                return mapOf("status" to "success", "action" to action) to null
            }
            "networks_list" -> {
                val nets = eng.listNetworksForDevice().map { it.toMap() }
                mapOf("status" to "success", "action" to "networks_list", "data" to mapOf("networks" to nets, "count" to nets.size)) to null
            }
            "network_proposals_list" -> {
                val props = eng.listPendingProposalsForDevice(cleanSource).map { it.toMap() }
                mapOf("status" to "success", "action" to "network_proposals_list", "data" to mapOf("proposals" to props, "count" to props.size)) to null
            }
            "network_proposal_create", "network_membership_proposal" -> {
                val localId = configuredLocalDeviceId.ifBlank { localDeviceIdProvider?.invoke()?.trim().orEmpty() }
                val targetNetId = ((payload["target_network_id"] as? String) ?: (payload["network_id"] as? String))
                    ?.trim()?.uppercase()?.takeIf { isValidCanonicalNetworkId(it) }
                val sourceNetId = (payload["source_network_id"] as? String)
                    ?.trim()?.uppercase()?.takeIf { isValidCanonicalNetworkId(it) }
                val candidateId = ((payload["candidate_device_id"] as? String) ?: (payload["target_device_id"] as? String))
                    ?.trim().orEmpty()
                if (candidateId.isBlank()) {
                    return null to SnowError(ErrorCode.INVALID_PAYLOAD, "Missing candidate_device_id.")
                }
                val rawType = ((payload["proposal_type"] as? String) ?: (payload["action_type"] as? String))?.trim()?.lowercase()
                val proposalType = when {
                    rawType == "merge_network" || rawType == "merge_networks" -> "merge_network"
                    rawType in listOf("form_network", "join_network", "invite_peers") -> rawType!!
                    sourceNetId != null && targetNetId != null -> "merge_network"
                    targetNetId != null -> "join_network"
                    else -> "form_network"
                }
                if (proposalType != "form_network" && targetNetId != null) {
                    val net = eng.getNetwork(targetNetId)
                    if (net != null && cleanSource !in net.memberDeviceIds && cleanSource != candidateId && cleanSource != localId) {
                        return null to SnowError(ErrorCode.UNAUTHORIZED, "Caller '$cleanSource' is not authorized.")
                    }
                }
                val candName = ((payload["candidate_name"] as? String) ?: (payload["candidate_device_name"] as? String))
                    ?.trim()?.takeIf { it.isNotBlank() } ?: candidateId
                val prop = eng.createOrReuseProposal(
                    proposalType = proposalType,
                    targetNetworkId = targetNetId,
                    sourceNetworkId = sourceNetId,
                    candidateDeviceId = candidateId,
                    candidateName = candName,
                    candidateSnowId = (payload["candidate_snow_id"] as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() },
                    sponsorDeviceId = cleanSource,
                    sponsorName = cleanSource
                )
                server?.broadcastProposalEvent("proposal_created", prop)
                onProposalEvent?.invoke("proposal_created", prop.toMap())
                mapOf("status" to "success", "action" to action, "data" to prop.toMap()) to null
            }
            "network_proposal_vote", "network_membership_vote" -> {
                val propId = (payload["proposal_id"] as? String)?.trim().orEmpty()
                val rawDecision = (payload["decision"] as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: when (val av = payload["approve"]) {
                        is Boolean -> if (av) "approve" else "reject"
                        else -> ""
                    }
                if (propId.isBlank() || rawDecision.isBlank()) {
                    return null to SnowError(ErrorCode.INVALID_PAYLOAD, "Requires proposal_id and decision.")
                }
                val outcome = eng.castVote(
                    proposalId = propId,
                    voterDeviceId = cleanSource,
                    decisionRaw = rawDecision,
                    onlineDeviceIds = getOnlineConsentDeviceIds()
                )
                if (!outcome.success || outcome.proposal == null) {
                    return null to SnowError(outcome.errorCode ?: ErrorCode.INVALID_PAYLOAD, outcome.errorMessage ?: "Vote rejected.")
                }
                server?.broadcastProposalEvent(outcome.eventName, outcome.proposal)
                onProposalEvent?.invoke(outcome.eventName, outcome.proposal.toMap())
                mapOf("status" to "success", "action" to action, "data" to outcome.proposal.toMap()) to null
            }
            "network_proposal_event" -> {
                val eventName = (payload["event"] as? String)?.trim().orEmpty().ifBlank { "proposal_created" }
                @Suppress("UNCHECKED_CAST")
                val propMap = (payload["proposal"] as? Map<String, Any?>) ?: payload
                onProposalEvent?.invoke(eventName, propMap)
                mapOf("status" to "success", "action" to "network_proposal_event") to null
            }
            "transport_mode_sync" -> {
                val reqTargetId = (payload["target_device_id"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: cleanSource
                val rawMode = (payload["mode"] as? String)?.trim()?.lowercase() ?: "auto"
                val normMode = when (rawMode) {
                    "remote", "remote_relay", "remote_only" -> "remote"
                    "wifi", "wifi_lan" -> "wifi"
                    "usb", "usb_adb" -> "usb"
                    "hotspot" -> "hotspot"
                    "local_only" -> "auto"
                    else -> "auto"
                }
                onTransportModeSync?.invoke(cleanSource, reqTargetId, normMode, payload)
                mapOf("status" to "success", "action" to "transport_mode_sync", "data" to mapOf("mode" to normMode)) to null
            }
            "desktop_file_stage_download", "file_stage_download" -> {
                val disp = activeDispatcher ?: capabilityDispatcherProvider?.invoke()
                    ?: return null to SnowError(ErrorCode.INTERNAL_ERROR, "Capability dispatcher unavailable for file staging.")
                val peerProfile = cleanSource.takeIf { it.isNotBlank() }?.let { activePerDeviceProfileProvider?.invoke(it) }
                    ?: disp.activePermissionProfile
                val profileAllowed = try {
                    val temp = AndroidCapabilityDispatcher(
                        context = disp.contextProviderForProfileCheck(),
                        transferClientProvider = { null }
                    )
                    temp.activePermissionProfile = peerProfile
                    temp.isActionAllowedByProfile("file_list")
                } catch (_: Exception) {
                    false
                }
                if (!profileAllowed) {
                    return null to SnowError(ErrorCode.UNAUTHORIZED, "PERMISSION_DENIED: File staging blocked by profile '$peerProfile'.")
                }
                resolveAndStageDownloadForPeer(
                    ms = mediaServer,
                    dispatcher = disp,
                    peerDeviceId = cleanSource.ifBlank { configuredLocalDeviceId.ifBlank { "relay-peer" } },
                    data = payload,
                    defaultPrincipal = "AI_MCP"
                )
            }
            else -> null
        }
    }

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
        val hasJoin = networkJoinCredentials.values.any { it.isValidAt(now) }
        val hasBridge = federationBridgeManager.getActiveBridgeCode() != null ||
            activeFederationBridgeActiveProvider?.invoke() == true
        return hasPin || hasHtok || hasJoin || hasBridge
    }

    fun handleRelayedPairRequest(
        data: Map<String, Any?>,
        remoteSourceId: String? = null
    ): Pair<Map<String, Any?>?, SnowError?> {
        val srv = server ?: return null to SnowError(
            ErrorCode.UNAUTHORIZED,
            "Android Peer Host is not active to process pairing requests."
        )
        return srv.handlePairRequestMap(data, remoteHost = remoteSourceId)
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

        val customRegistrar = rendezvousRegistrar
        val hubUrl = hubHttpUrlProvider?.invoke()?.trim()?.trimEnd('/')
        if (customRegistrar == null && hubUrl.isNullOrBlank()) {
            return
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

        activeRendezvousRegisterJob?.cancel()
        activeRendezvousRegisterJob = managerScope.launch {
            if (customRegistrar != null) {
                try {
                    customRegistrar.invoke(cleanPin, cleanHtok, snowId, netId, ttlSec)
                } catch (e: Exception) {
                    SafeLog.w(TAG, "Custom rendezvous registrar error: ${e.message}")
                }
                return@launch
            }
            if (hubUrl.isNullOrBlank() || devKey == null || devId.isBlank()) {
                return@launch
            }
            openRendezvousSlotOnHub(
                hubBase = hubUrl,
                devKey = devKey,
                deviceId = devId,
                networkId = netId,
                snowId = snowId ?: devKey.snowId,
                certFingerprintHex = certFp,
                pin = cleanPin,
                handshakeToken = cleanHtok,
                ttlSeconds = ttlSec
            )
        }
    }

    /**
     * Synchronously (with bounded timeout on IO dispatcher) open a `/v1/rendezvous/open` slot
     * so QR v2 on cellular/remote networks includes a live `rdv_id` immediately.
     */
    fun registerRendezvousSlotSync(
        pin: String = "",
        handshakeToken: String? = null,
        timeoutMs: Long = 12_000L
    ): String? {
        val now = clockMillis()
        val effectivePin = pin.trim().takeIf { it.length == 6 && it.all(Char::isDigit) }
            ?: currentEphemeralPin?.takeIf { !it.isConsumed && now <= it.expiresAtMillis }?.pin.orEmpty()
        val effectiveHandshake = handshakeToken?.trim()?.takeIf { it.isNotBlank() }
            ?: currentHandshakeToken?.takeIf { !it.isConsumed && now <= it.expiresAtMillis }?.token
        if (effectivePin.isBlank() && effectiveHandshake.isNullOrBlank()) return lastRendezvousId

        val hubUrl = hubHttpUrlProvider?.invoke()?.trim()?.trimEnd('/')
        if (hubUrl.isNullOrBlank()) return lastRendezvousId

        val devKey = try {
            deviceKeyIdentityProvider?.invoke()
                ?: appContext?.let { DeviceKeyManager(it).getOrCreate() }
        } catch (_: Exception) {
            null
        } ?: return lastRendezvousId

        val netId = resolveRendezvousNetworkId()
        val snowId = configuredSnowId?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotBlank() } ?: devKey.snowId
        val devId = localDeviceIdProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }
            ?: configuredLocalDeviceId.trim().takeIf { it.isNotBlank() }
            ?: appContext?.let { runCatching { DeviceIdentity.getOrCreate(it).deviceId }.getOrNull() }
            ?: ""
        if (devId.isBlank()) return lastRendezvousId

        val certFp = _hostState.value.certFingerprint
            .replace(":", "")
            .replace(" ", "")
            .trim()
            .uppercase(Locale.ROOT)
            .takeIf { it.length == 64 && it.all { ch -> ch in '0'..'9' || ch in 'A'..'F' } }
        val ttlSec = (PIN_VALIDITY_MS / 1000L).coerceIn(10L, 120L)

        try {
            onRendezvousSlotOpened?.invoke()
        } catch (_: Exception) {}

        val customRegistrar = rendezvousRegistrar
        if (customRegistrar != null) {
            try {
                customRegistrar.invoke(effectivePin, effectiveHandshake, snowId, netId, ttlSec)
            } catch (_: Exception) {}
            return lastRendezvousId
        }

        val latch = java.util.concurrent.CountDownLatch(1)
        var resolvedRdvId: String? = null
        managerScope.launch {
            try {
                resolvedRdvId = openRendezvousSlotOnHub(
                    hubBase = hubUrl,
                    devKey = devKey,
                    deviceId = devId,
                    networkId = netId,
                    snowId = snowId,
                    certFingerprintHex = certFp,
                    pin = effectivePin,
                    handshakeToken = effectiveHandshake,
                    ttlSeconds = ttlSec
                )
            } finally {
                latch.countDown()
            }
        }
        latch.await(timeoutMs.coerceIn(500L, 20_000L), TimeUnit.MILLISECONDS)
        return resolvedRdvId ?: lastRendezvousId
    }

    private fun executeHubCallWithTransientRetry(
        client: OkHttpClient,
        request: Request
    ): okhttp3.Response {
        var lastException: Exception? = null
        for (attempt in 0..1) {
            try {
                val resp = client.newCall(request).execute()
                if ((resp.code == 502 || resp.code == 503) && attempt == 0) {
                    SafeLog.w(TAG, "Rendezvous Hub returned HTTP ${resp.code}; retrying once...")
                    try { resp.close() } catch (_: Exception) {}
                    try { Thread.sleep(250L) } catch (_: InterruptedException) {}
                    continue
                }
                return resp
            } catch (e: java.io.IOException) {
                lastException = e
                if (attempt == 0) {
                    SafeLog.w(TAG, "Rendezvous Hub transient I/O error (${e.message}); retrying once...")
                    try { Thread.sleep(250L) } catch (_: InterruptedException) {}
                    continue
                }
                throw e
            }
        }
        throw lastException ?: java.io.IOException("Hub request failed")
    }

    private fun acquireHubSessionTokenForHost(
        hubBase: String,
        devKey: DeviceKeyIdentity,
        deviceId: String,
        networkId: String
    ): String? {
        val httpClient = hubHttpClientForTest ?: hubHttpClient
        val mediaType = "application/json; charset=utf-8".toMediaType()
        val challengeReqJson = JSONObject().apply {
            put("snow_id", devKey.snowId)
            put("public_key", devKey.publicKeyB64)
            put("device_id", deviceId)
            if (networkId.isNotBlank()) put("network_id", networkId)
        }
        val challengeReq = Request.Builder()
            .url("$hubBase/v1/hub/challenge")
            .post(challengeReqJson.toString().toRequestBody(mediaType))
            .build()

        val chObj = executeHubCallWithTransientRetry(httpClient, challengeReq).use { resp ->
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
            SafeLog.w(TAG, "Malformed /v1/hub/challenge response while opening rendezvous.")
            return null
        }

        val signature = devKey.signDeviceHubChallenge(
            challengeId = challengeId,
            nonce = nonce,
            expiresAt = expiresAt,
            deviceId = deviceId,
            networkId = networkId,
            audience = audience
        )
        val sessionReqJson = JSONObject().apply {
            put("challenge_id", challengeId)
            put("snow_id", devKey.snowId)
            put("public_key", devKey.publicKeyB64)
            put("signature", signature)
            put("device_id", deviceId)
            if (networkId.isNotBlank()) put("network_id", networkId)
        }
        val sessionReq = Request.Builder()
            .url("$hubBase/v1/hub/session")
            .post(sessionReqJson.toString().toRequestBody(mediaType))
            .build()

        return executeHubCallWithTransientRetry(httpClient, sessionReq).use { resp ->
            if (!resp.isSuccessful) {
                SafeLog.w(TAG, "Rendezvous hub session exchange failed: HTTP ${resp.code}")
                null
            } else {
                JSONObject(resp.body?.string().orEmpty()).optString("token").trim().takeIf { it.isNotEmpty() }
            }
        }
    }

    private fun openCustomRendezvousSlotOnHub(
        hubBase: String,
        devKey: DeviceKeyIdentity,
        deviceId: String,
        networkId: String,
        snowId: String,
        certFingerprintHex: String?,
        mode: String,
        ttlSeconds: Long,
        pin: String = "",
        handshakeToken: String? = null,
        federationCode: String? = null,
        maxUses: Int? = null
    ): String? {
        try {
            val httpClient = hubHttpClientForTest ?: hubHttpClient
            val mediaType = "application/json; charset=utf-8".toMediaType()
            val hubToken = acquireHubSessionTokenForHost(hubBase, devKey, deviceId, networkId) ?: return null
            val openJson = JSONObject().apply {
                if (networkId.isNotBlank()) put("network_id", networkId)
                put("host_device_id", deviceId)
                put("host_snow_id", snowId)
                if (!certFingerprintHex.isNullOrBlank()) put("cert_fingerprint", certFingerprintHex)
                put("mode", mode)
                put("ttl_seconds", ttlSeconds)
                if (maxUses != null && maxUses > 0) put("max_uses", maxUses)
                if (pin.isNotBlank()) put("pin", pin)
                if (!handshakeToken.isNullOrBlank()) put("handshake_token", handshakeToken)
                if (!federationCode.isNullOrBlank()) put("federation_code", federationCode)
            }
            val openReq = Request.Builder()
                .url("$hubBase/v1/rendezvous/open")
                .addHeader("Authorization", "Bearer $hubToken")
                .post(openJson.toString().toRequestBody(mediaType))
                .build()
            return executeHubCallWithTransientRetry(httpClient, openReq).use { resp ->
                if (resp.isSuccessful) {
                    val rdvId = JSONObject(resp.body?.string().orEmpty()).optString("rendezvous_id").trim()
                        .takeIf { it.isNotEmpty() }
                    if (rdvId != null) {
                        lastRendezvousId = rdvId
                    }
                    SafeLog.i(TAG, "Registered /v1/rendezvous/open ($mode) slot ($rdvId) for snow_id=$snowId")
                    rdvId
                } else {
                    SafeLog.w(TAG, "Failed registering /v1/rendezvous/open ($mode) slot: HTTP ${resp.code}")
                    null
                }
            }
        } catch (e: Exception) {
            SafeLog.w(TAG, "Rendezvous hub registration ($mode) skipped/error: ${e.message}")
            return null
        }
    }

    fun openRendezvousSlotForNetworkJoinSync(
        networkId: String,
        pin: String,
        handshakeToken: String?,
        ttlSeconds: Long = 120L,
        timeoutMs: Long = 10_000L
    ): String? {
        val hubUrl = hubHttpUrlProvider?.invoke()?.trim()?.trimEnd('/') ?: return null
        if (hubUrl.isBlank()) return null
        val devKey = runCatching {
            deviceKeyIdentityProvider?.invoke() ?: appContext?.let { DeviceKeyManager(it).getOrCreate() }
        }.getOrNull() ?: return null
        val devId = effectiveLocalDeviceId().ifBlank { return null }
        val snowId = configuredSnowId?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotBlank() } ?: devKey.snowId
        val certFp = resolvePeerCertFingerprintForHost().takeIf { it.length == 64 }
        try {
            onRendezvousSlotOpened?.invoke()
        } catch (_: Exception) {}
        val latch = java.util.concurrent.CountDownLatch(1)
        var resolvedId: String? = null
        managerScope.launch {
            try {
                resolvedId = openCustomRendezvousSlotOnHub(
                    hubBase = hubUrl,
                    devKey = devKey,
                    deviceId = devId,
                    networkId = networkId.trim().uppercase(Locale.ROOT),
                    snowId = snowId,
                    certFingerprintHex = certFp,
                    mode = "pairing",
                    ttlSeconds = ttlSeconds.coerceIn(10L, 120L),
                    pin = pin,
                    handshakeToken = handshakeToken
                )
            } finally {
                latch.countDown()
            }
        }
        latch.await(timeoutMs.coerceIn(500L, 20_000L), TimeUnit.MILLISECONDS)
        networkJoinCredentials[networkId.trim().uppercase(Locale.ROOT)]?.rendezvousId = resolvedId
        return resolvedId
    }

    fun openFederationRendezvousSlotSync(
        bridgeCode: FederationBridgeCode,
        timeoutMs: Long = 10_000L
    ): String? {
        val hubUrl = hubHttpUrlProvider?.invoke()?.trim()?.trimEnd('/') ?: return null
        if (hubUrl.isBlank()) return null
        val devKey = runCatching {
            deviceKeyIdentityProvider?.invoke() ?: appContext?.let { DeviceKeyManager(it).getOrCreate() }
        }.getOrNull() ?: return null
        val devId = effectiveLocalDeviceId().ifBlank { return null }
        val snowId = configuredSnowId?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotBlank() } ?: devKey.snowId
        val certFp = resolvePeerCertFingerprintForHost().takeIf { it.length == 64 }
        try {
            onRendezvousSlotOpened?.invoke()
        } catch (_: Exception) {}
        val latch = java.util.concurrent.CountDownLatch(1)
        var resolvedId: String? = null
        managerScope.launch {
            try {
                resolvedId = openCustomRendezvousSlotOnHub(
                    hubBase = hubUrl,
                    devKey = devKey,
                    deviceId = devId,
                    networkId = bridgeCode.networkId,
                    snowId = snowId,
                    certFingerprintHex = certFp,
                    mode = "federation",
                    ttlSeconds = FederationBridgePolicy.BRIDGE_CODE_TTL_SECONDS,
                    federationCode = bridgeCode.rawDigits,
                    maxUses = bridgeCode.maxUses
                )
            } finally {
                latch.countDown()
            }
        }
        latch.await(timeoutMs.coerceIn(500L, 20_000L), TimeUnit.MILLISECONDS)
        if (!resolvedId.isNullOrBlank()) {
            bridgeCode.rendezvousId = resolvedId
        }
        return resolvedId
    }

    fun cancelRendezvousSlotAsync(rendezvousId: String?, networkId: String = "") {
        val cleanRdv = rendezvousId?.trim()?.takeIf { it.isNotEmpty() } ?: return
        val hubUrl = hubHttpUrlProvider?.invoke()?.trim()?.trimEnd('/') ?: return
        if (hubUrl.isBlank()) return
        val devKey = runCatching {
            deviceKeyIdentityProvider?.invoke() ?: appContext?.let { DeviceKeyManager(it).getOrCreate() }
        }.getOrNull() ?: return
        val devId = effectiveLocalDeviceId().ifBlank { return }
        managerScope.launch {
            try {
                val httpClient = hubHttpClientForTest ?: hubHttpClient
                val mediaType = "application/json; charset=utf-8".toMediaType()
                val hubToken = acquireHubSessionTokenForHost(hubUrl, devKey, devId, networkId.trim().uppercase(Locale.ROOT))
                    ?: return@launch
                val cancelBody = JSONObject().put("rendezvous_id", cleanRdv).toString().toRequestBody(mediaType)
                val req = Request.Builder()
                    .url("$hubUrl/v1/rendezvous/cancel")
                    .addHeader("Authorization", "Bearer $hubToken")
                    .post(cancelBody)
                    .build()
                executeHubCallWithTransientRetry(httpClient, req).close()
            } catch (_: Exception) {}
        }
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
        ttlSeconds: Long
    ): String? = openCustomRendezvousSlotOnHub(
        hubBase = hubBase,
        devKey = devKey,
        deviceId = deviceId,
        networkId = networkId,
        snowId = snowId,
        certFingerprintHex = certFingerprintHex,
        mode = "pairing",
        ttlSeconds = ttlSeconds,
        pin = pin,
        handshakeToken = handshakeToken
    )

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
        rankedCandidates.addAll(enumerateLocalIpv4Candidates())
        val ipList = rankedCandidates.toList()
        val effectiveHubUrl = hubUrl?.trim()?.takeIf { it.isNotBlank() }
            ?: hubHttpUrlProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }
        val effectiveRdvId = rdvId?.trim()?.takeIf { it.isNotBlank() }
            ?: lastRendezvousId?.trim()?.takeIf { it.isNotBlank() }
        if (ipList.isEmpty() && (version != 2 || (effectiveHubUrl.isNullOrBlank() && effectiveRdvId.isNullOrBlank()))) {
            return null
        }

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
        val engineProp = consentEngine?.getProposal(txId)
        if (engineProp != null) {
            val res = consentEngine!!.castVote(
                proposalId = txId,
                voterDeviceId = actingDeviceId,
                decisionRaw = decision,
                onlineDeviceIds = getOnlineConsentDeviceIds()
            )
            if (!res.success || res.proposal == null) {
                return NetworkMergeCommandResult(
                    success = false,
                    errorCode = res.errorCode ?: org.snow.protocol.ErrorCode.INVALID_PAYLOAD,
                    errorMessage = res.errorMessage ?: "Merge decision failed."
                )
            }
            val p = res.proposal
            server?.broadcastProposalEvent(res.eventName, p)
            onProposalEvent?.invoke(res.eventName, p.toMap())
            return when (p.status) {
                "APPROVED_FULL" -> {
                    val resNet = p.resultingNetworkId ?: p.targetNetworkId
                    if (resNet != null) {
                        setConfiguredNetworkId(resNet)
                        onHostNetworkUpdatedCallback?.invoke(resNet)
                    }
                    NetworkMergeCommandResult(
                        success = true,
                        committed = true,
                        networkAction = "MERGED",
                        networkId = resNet,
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
        onHostNetworkUpdated: ((String?) -> Unit)? = null
    ): Boolean {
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

        disableHostMode()
        activeDispatcher = dispatcher
        activePerDeviceProfileProvider = perDeviceProfileProvider
        tokenStorageForJoin = tokenStorage
        configuredSnowId = snowId?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
        configuredNetworkId = networkId?.trim()?.uppercase()?.takeIf { isValidCanonicalNetworkId(it) }
        configuredLocalDeviceId = localDeviceId.trim()
        onHostNetworkUpdatedCallback = onHostNetworkUpdated
        val activeEngine = getOrInitConsentEngine(configuredLocalDeviceId)
        configuredNetworkId?.let { netId ->
            activeEngine.seedNetwork(netId, ownerDeviceId = configuredLocalDeviceId, memberDeviceIds = listOf(configuredLocalDeviceId))
        }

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
            },
            mergeDecisionHandler = { txId, decision, actingDev ->
                resolveMergeDecision(txId, decision, actingDev)
            },
            perDeviceProfileProvider = perDeviceProfileProvider,
            secondaryTokenStorage = secondaryTokenStorage,
            consentEngine = activeEngine,
            onlineDeviceIdsProvider = { getOnlineConsentDeviceIds() }
        )

        val success = newServer.start()
        if (success) {
            server = newServer
            newServer.controlActionHandler = { sourceId, act, dataMap, isAuth, callerNetId ->
                processControlAction(
                    sourceDeviceId = sourceId,
                    action = act,
                    data = dataMap,
                    sessionAuthenticated = isAuth,
                    callerNetworkId = callerNetId
                )
            }
            newServer.federationManager = federationBridgeManager
            newServer.clipboardBufferListProvider = clipboardBufferListProvider
            newServer.onInboundClipboardUpdate = onInboundClipboardUpdate
            newServer.onProposalEvent = { eventName, propMap ->
                val resNet = (propMap["resulting_network_id"] as? String)?.trim()?.uppercase()
                val status = (propMap["status"] as? String)?.trim()?.uppercase()
                if ((status == "APPROVED_FULL" || status == "APPROVED_SUBSET") && !resNet.isNullOrBlank()) {
                    val netMembers = activeEngine.getNetwork(resNet)?.memberDeviceIds ?: emptySet()
                    if (configuredLocalDeviceId in netMembers && configuredNetworkId == null) {
                        setConfiguredNetworkId(resNet)
                        onHostNetworkUpdatedCallback?.invoke(resNet)
                    }
                }
                try {
                    onProposalEvent?.invoke(eventName, propMap)
                } catch (e: Exception) {
                    SafeLog.w(TAG, "onProposalEvent callback error: ${e.message}")
                }
            }
            newServer.onTransportModeSync = onTransportModeSync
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
                    context = appContext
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

    private fun stageDownloadForPeer(
        ms: AndroidPeerMediaServer,
        dispatcher: AndroidCapabilityDispatcher,
        peerDeviceId: String,
        data: Map<String, Any?>
    ): Pair<Map<String, Any?>?, SnowError?> = resolveAndStageDownloadForPeer(
        ms = ms,
        dispatcher = dispatcher,
        peerDeviceId = peerDeviceId,
        data = data,
        defaultPrincipal = "OWNER_MANUAL"
    )

    private fun resolveSafNodeFile(
        fh: org.snow.capabilities.AndroidFileHandler,
        subpath: String?,
        fileName: String
    ): org.snow.capabilities.AndroidFileHandler.SafNode? {
        var cur = fh.safNodeProviderOverride?.invoke() ?: return null
        if (!cur.exists || !cur.isDirectory) return null
        val cleanSub = subpath?.trim()?.trim('/')
        if (!cleanSub.isNullOrEmpty()) {
            for (seg in cleanSub.split('/')) {
                if (seg.isBlank() || seg == ".") continue
                if (seg == "..") return null
                cur = cur.findChild(seg) ?: return null
                if (!cur.isDirectory) return null
            }
        }
        val target = cur.findChild(fileName) ?: return null
        return if (target.exists && target.isFile) target else null
    }

    private fun resolveAndStageDownloadForPeer(
        ms: AndroidPeerMediaServer?,
        dispatcher: AndroidCapabilityDispatcher,
        peerDeviceId: String,
        data: Map<String, Any?>,
        defaultPrincipal: String
    ): Pair<Map<String, Any?>?, SnowError?> {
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
        val principal = (data["principal"] as? String)?.trim()?.takeIf { it.isNotBlank() } ?: defaultPrincipal
        val scope = (data["scope"] as? String)?.trim()
        val relayMode = (data["relay_mode"] as? Boolean) == true || ms == null
        val fh = dispatcher.fileHandler

        val localFile: File? = if (fh.isAllFilesAccessGranted() && principal == "OWNER_MANUAL" && scope != "saf") {
            fh.resolveSharedStorageFile(subpath, fileName)?.takeIf { it.exists() && it.isFile && it.canRead() }
        } else {
            null
        }

        if (localFile != null) {
            val sha256 = try {
                FileTransferClient.computeSha256(localFile)
            } catch (e: Exception) {
                return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed computing digest: ${e.message}")
            }
            val fileSize = localFile.length()
            val transferId = if (!relayMode && ms != null) {
                try {
                    ms.registerDownloadTransfer(
                        deviceId = peerDeviceId,
                        file = localFile,
                        sha256 = sha256,
                        fileSize = fileSize
                    ).transferId
                } catch (e: Exception) {
                    return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed registering transfer: ${e.message}")
                }
            } else {
                "stage_${UUID.randomUUID().toString().replace("-", "").take(12)}"
            }
            return mapOf(
                "status" to "success",
                "data" to buildMap<String, Any?> {
                    put("transfer_id", transferId)
                    put("file_name", File(fileName).name)
                    put("file_size", fileSize)
                    put("sha256", sha256)
                    put("relay_staged", false)
                    if (ms != null) put("transfer_port", ms.boundPort)
                }
            ) to null
        }

        val safDoc = fh.resolveSafDocument(subpath, fileName)
        val safNode = if (safDoc == null) resolveSafNodeFile(fh, subpath, fileName) else null
        if ((safDoc == null || !safDoc.exists() || !safDoc.isFile) && safNode == null) {
            return null to SnowError(ErrorCode.FILE_NOT_FOUND, "File '$rawPath' not found on peer device.")
        }

        val openSafStream: () -> java.io.InputStream? = {
            if (safDoc != null) {
                dispatcher.contextProviderForProfileCheck().contentResolver.openInputStream(safDoc.uri)
            } else {
                safNode?.openInputStream()
            }
        }
        val declaredSafLength = safDoc?.length() ?: safNode?.length ?: 0L

        if (!relayMode && ms != null) {
            val staged = File(ms.partsRoot, "staged_${UUID.randomUUID().toString().take(8)}_${File(fileName).name}")
            try {
                openSafStream()?.use { input ->
                    staged.outputStream().use { out -> input.copyTo(out) }
                } ?: return null to SnowError(ErrorCode.INTERNAL_ERROR, "Unable to read SAF file stream.")
            } catch (e: Exception) {
                staged.delete()
                return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed staging SAF file: ${e.message}")
            }
            val sha256 = try {
                FileTransferClient.computeSha256(staged)
            } catch (e: Exception) {
                staged.delete()
                return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed computing digest: ${e.message}")
            }
            val record = try {
                ms.registerDownloadTransfer(
                    deviceId = peerDeviceId,
                    file = staged,
                    sha256 = sha256,
                    fileSize = staged.length()
                )
            } catch (e: Exception) {
                staged.delete()
                return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed registering transfer: ${e.message}")
            }
            return mapOf(
                "status" to "success",
                "data" to mapOf(
                    "transfer_id" to record.transferId,
                    "file_name" to File(fileName).name,
                    "file_size" to record.fileSize,
                    "sha256" to record.sha256,
                    "transfer_port" to ms.boundPort,
                    "relay_staged" to false
                )
            ) to null
        }

        val (sha256, computedBytes) = try {
            val digest = java.security.MessageDigest.getInstance("SHA-256")
            var total = 0L
            val buf = ByteArray(64 * 1024)
            openSafStream()?.use { input ->
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    digest.update(buf, 0, n)
                    total += n
                }
            } ?: return null to SnowError(ErrorCode.INTERNAL_ERROR, "Unable to read SAF file stream.")
            digest.digest().joinToString("") { "%02x".format(it) } to total
        } catch (e: Exception) {
            return null to SnowError(ErrorCode.INTERNAL_ERROR, "Failed computing SAF digest: ${e.message}")
        }
        val transferId = "stage_${UUID.randomUUID().toString().replace("-", "").take(12)}"
        return mapOf(
            "status" to "success",
            "data" to buildMap<String, Any?> {
                put("transfer_id", transferId)
                put("file_name", File(fileName).name)
                put("file_size", if (declaredSafLength > 0L) declaredSafLength else computedBytes)
                put("sha256", sha256)
                put("relay_staged", false)
                if (ms != null) put("transfer_port", ms.boundPort)
            }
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
