package org.snow.network

import org.json.JSONArray
import org.json.JSONObject
import org.snow.protocol.ErrorCode
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Policy & enforcement helpers for Cross-Network Federation Bridges (`Network A <-> Network B`).
 *
 * Security Invariants:
 * - Renewable, time-boxed (10-min TTL = 600_000L ms), bounded-use (max_uses <= 10), rate-limited codes.
 * - Head-only authority (`HEAD_AUTHORITY_REQUIRED`) and `AI_MCP` blocked (`FORBIDDEN_FOR_AI_MCP`).
 * - Strict 5-tier capability intersection (`device ∩ grant`).
 * - Non-transitive (`TRANSIT_ROUTING_FORBIDDEN`): Network A cannot transit through B to C.
 * - Centralized destructive/admin denylist (`FORBIDDEN_FEDERATED_CAPABILITIES`).
 */
object FederationBridgePolicy {
    const val BRIDGE_CODE_TTL_MS = 600_000L // 10 minutes
    const val BRIDGE_CODE_TTL_SECONDS = 600L
    const val MAX_BRIDGE_CODE_USES = 10
    const val MAX_FAILED_ATTEMPTS = 3

    const val ERR_FORBIDDEN_FOR_AI_MCP = "FORBIDDEN_FOR_AI_MCP"
    const val ERR_HEAD_AUTHORITY_REQUIRED = "HEAD_AUTHORITY_REQUIRED"
    const val ERR_TRANSIT_ROUTING_FORBIDDEN = "TRANSIT_ROUTING_FORBIDDEN"
    const val ERR_FORBIDDEN_FEDERATED_CAPABILITY = "FORBIDDEN_FEDERATED_CAPABILITY"

    val CANONICAL_TIERS = listOf(
        "full_control",
        "files_and_clipboard",
        "files_only",
        "clipboard_only",
        "not_allowed"
    )

    val FORBIDDEN_FEDERATED_CAPABILITIES: Set<String> = setOf(
        "desktop.exec",
        "desktop.terminal.exec",
        "snow_windows_terminal_exec",
        "windows_terminal_exec",
        "terminal_exec",
        "exec",
        "desktop.file.write",
        "snow_windows_file_write",
        "windows_file_write",
        "file_write",
        "windows_power_action",
        "snow_windows_power_action",
        "device.revoke",
        "devices.revoke",
        "snow_devices_revoke",
        "approval.resolve",
        "approvals.resolve",
        "snow_approvals_resolve",
        "network.federation.invite",
        "network.federation.accept",
        "network.federation.revoke",
        "network.federation.kill_switch",
        "network.federation.outbound",
        "network.federation.grants",
        "network_head_transfer",
        "network_member_remove",
        "network_join_request",
        "network_join_decision",
        "network_roster_sync",
        "kill_switch"
    )

    val FORBIDDEN_FEDERATED_PREFIXES = listOf(
        "network.federation.",
        "federation.",
        "snow_federation_"
    )

    private val TELEMETRY_ACTIONS = setOf(
        "battery_status", "android_battery", "android_battery_status", "snow_android_battery",
        "android_device_info", "snow_android_device_info",
        "android_audio_status", "snow_android_audio_status",
        "list_devices", "snow_list_devices",
        "mesh_topology", "snow_mesh_topology",
        "connection_diagnostics", "snow_connection_diagnostics",
        "device_storage_summary", "snow_device_storage_summary",
        "android.status", "desktop.system.info", "desktop_status", "windows_system_info", "windows_battery"
    )

    private val CLIPBOARD_ACTIONS = setOf(
        "clipboard_pull", "clipboard_push", "android_clipboard_pull",
        "android_clipboard_push", "android_clipboard_get", "snow_android_clipboard_get",
        "android_clipboard_set", "snow_android_clipboard_set",
        "clipboard_buffer_updated", "clipboard_buffer_list", "snow_clipboard_buffer_list",
        "clipboard_buffer_get", "snow_clipboard_buffer_get",
        "clipboard_buffer_add", "snow_clipboard_buffer_add",
        "clipboard_buffer_pin", "snow_clipboard_buffer_pin",
        "clipboard_buffer_clear", "snow_clipboard_buffer_clear",
        "clipboard_buffer_apply", "snow_clipboard_buffer_apply",
        "clipboard_search", "snow_clipboard_search", "clipboard_ack",
        "sync_clipboard", "snow_sync_clipboard",
        "desktop.clipboard.read", "desktop.clipboard.write",
        "desktop_clipboard_get", "desktop_clipboard_set",
        "windows_clipboard_get", "windows_clipboard_set"
    )

    private val FILES_ACTIONS = setOf(
        "file_list", "android_file_list", "file_send_request",
        "file_receive_request", "android_file_receive", "relay_file_pull",
        "desktop_file_stage_download", "file_stage_download", "desktop_file_list",
        "desktop.file.list", "desktop.file.read", "desktop.file.transfer",
        "windows_file_list", "android_file_send",
        "ring_phone", "android_ring",
        "transfer_cancel", "file_transfer_cancel",
        "android_file_read", "snow_android_file_read",
        "android_file_search", "snow_android_file_search",
        "smart_files", "snow_smart_files",
        "transfer_file", "snow_transfer_file"
    )

    fun normalizeTier(raw: String?, defaultTier: String = "files_and_clipboard"): String {
        val clean = raw?.trim()?.lowercase(Locale.ROOT) ?: return defaultTier
        return when (clean) {
            "full", "full_control" -> "full_control"
            "files_and_clipboard", "files_clipboard" -> "files_and_clipboard"
            "files", "files_only" -> "files_only"
            "clipboard", "clipboard_only", "read_only" -> "clipboard_only"
            "not_allowed", "none", "blocked" -> "not_allowed"
            else -> defaultTier
        }
    }

    fun isAiMcpPrincipal(principal: String?): Boolean {
        val clean = principal?.trim()?.uppercase(Locale.ROOT).orEmpty()
        return clean == "MCP" || clean == "AI_MCP" || clean.startsWith("AI_MCP")
    }

    fun isCapabilityForbiddenForFederation(capability: String): Boolean {
        val cap = capability.trim().lowercase(Locale.ROOT)
        if (cap.isEmpty() || cap == "*" || cap.contains("*")) return true
        if (cap in FORBIDDEN_FEDERATED_CAPABILITIES) return true
        if (FORBIDDEN_FEDERATED_PREFIXES.any { cap.startsWith(it) }) return true
        return false
    }

    fun isActionAllowedByTier(tier: String, action: String): Boolean {
        val normTier = normalizeTier(tier, defaultTier = "not_allowed")
        val cleanAction = action.trim().lowercase(Locale.ROOT)
        if (isCapabilityForbiddenForFederation(cleanAction)) return false
        return when (normTier) {
            "not_allowed" -> false
            "clipboard_only" -> cleanAction in TELEMETRY_ACTIONS || cleanAction in CLIPBOARD_ACTIONS
            "files_only" -> cleanAction in TELEMETRY_ACTIONS || cleanAction in FILES_ACTIONS
            "files_and_clipboard" -> cleanAction in TELEMETRY_ACTIONS || cleanAction in CLIPBOARD_ACTIONS || cleanAction in FILES_ACTIONS
            "full_control" -> true
            else -> false
        }
    }

    /**
     * Intersect two canonical 5-tier presets based on capability sets.
     */
    fun intersectTiers(tierA: String, tierB: String): String {
        val a = normalizeTier(tierA, "not_allowed")
        val b = normalizeTier(tierB, "not_allowed")
        if (a == "not_allowed" || b == "not_allowed") return "not_allowed"
        if (a == b) return a
        if (a == "full_control") return b
        if (b == "full_control") return a
        val setA = setOf(a)
        val setB = setOf(b)
        val combined = setA + setB
        return when {
            "files_and_clipboard" in combined && "files_only" in combined -> "files_only"
            "files_and_clipboard" in combined && "clipboard_only" in combined -> "clipboard_only"
            else -> "not_allowed" // files_only ∩ clipboard_only has no shared media/data capability
        }
    }

    fun evaluateFederatedRequest(
        deviceProfile: String,
        grantTier: String,
        action: String,
        transitHops: Int = 0,
        viaNetworkId: String? = null,
        sourceNetworkId: String? = null,
        targetNetworkId: String? = null
    ): Pair<Boolean, String?> {
        if (transitHops > 0) {
            return false to "$ERR_TRANSIT_ROUTING_FORBIDDEN: Multi-hop cross-network transit is forbidden."
        }
        val cleanVia = viaNetworkId?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
        val cleanSrc = sourceNetworkId?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
        val cleanTgt = targetNetworkId?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
        if (cleanVia != null && cleanSrc != null && cleanVia != cleanSrc && cleanVia != cleanTgt) {
            return false to "$ERR_TRANSIT_ROUTING_FORBIDDEN: Routing from '$cleanSrc' through '$cleanVia' to '$cleanTgt' is forbidden."
        }
        if (isCapabilityForbiddenForFederation(action)) {
            return false to "$ERR_FORBIDDEN_FEDERATED_CAPABILITY: Action '$action' is forbidden over cross-network federation."
        }
        val effectiveTier = intersectTiers(deviceProfile, grantTier)
        if (!isActionAllowedByTier(effectiveTier, action)) {
            return false to "PERMISSION_DENIED: Action '$action' blocked by device∩grant intersection ('$deviceProfile' ∩ '$grantTier' = '$effectiveTier')."
        }
        return true to null
    }
}

data class FederationBridgeCode(
    val code: String,
    val rawDigits: String,
    val networkId: String,
    val networkName: String,
    val tier: String,
    val createdAtMs: Long,
    val expiresAtMs: Long,
    val maxUses: Int = FederationBridgePolicy.MAX_BRIDGE_CODE_USES,
    var usesRemaining: Int = FederationBridgePolicy.MAX_BRIDGE_CODE_USES,
    var failedAttempts: Int = 0,
    var rendezvousId: String? = null,
    var isCancelled: Boolean = false
) {
    fun isUsableAt(nowMs: Long): Boolean =
        !isCancelled &&
            nowMs <= expiresAtMs &&
            usesRemaining > 0 &&
            failedAttempts < FederationBridgePolicy.MAX_FAILED_ATTEMPTS

    fun toMap(): Map<String, Any?> = mapOf(
        "code" to code,
        "invite_code" to code,
        "network_id" to networkId,
        "network_name" to networkName,
        "tier" to tier,
        "created_at_ms" to createdAtMs,
        "expires_at_ms" to expiresAtMs,
        "ttl_seconds" to ((expiresAtMs - createdAtMs).coerceAtLeast(0L) / 1000L),
        "max_uses" to maxUses,
        "uses_remaining" to usesRemaining,
        "rendezvous_id" to rendezvousId
    )
}

data class FederationBridgeGrant(
    val grantId: String,
    val localNetworkId: String,
    val peerNetworkId: String,
    val peerNetworkName: String,
    val peerHeadDeviceId: String,
    val peerHeadSnowId: String = "",
    val peerCertFingerprint: String = "",
    var tier: String = "files_and_clipboard",
    var status: String = "ACTIVE", // ACTIVE | REVOKED
    val rosterDeviceIds: MutableSet<String> = linkedSetOf(),
    val rosterSnowIds: MutableSet<String> = linkedSetOf(),
    val createdAtMs: Long = System.currentTimeMillis(),
    var revokedReason: String? = null
) {
    fun isActive(): Boolean = status.equals("ACTIVE", ignoreCase = true)

    fun toMap(): Map<String, Any?> = mapOf(
        "grant_id" to grantId,
        "local_network_id" to localNetworkId,
        "network_id" to peerNetworkId,
        "peer_network_id" to peerNetworkId,
        "network_name" to peerNetworkName,
        "peer_network_name" to peerNetworkName,
        "peer_head_device_id" to peerHeadDeviceId,
        "peer_head_snow_id" to peerHeadSnowId,
        "peer_cert_fingerprint" to peerCertFingerprint,
        "tier" to tier,
        "permission_tier" to tier,
        "status" to status,
        "roster_device_ids" to rosterDeviceIds.toList(),
        "roster_snow_ids" to rosterSnowIds.toList(),
        "created_at_ms" to createdAtMs,
        "transit_routing_forbidden" to true
    )

    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("grant_id", grantId)
        put("local_network_id", localNetworkId)
        put("peer_network_id", peerNetworkId)
        put("peer_network_name", peerNetworkName)
        put("peer_head_device_id", peerHeadDeviceId)
        put("peer_head_snow_id", peerHeadSnowId)
        put("peer_cert_fingerprint", peerCertFingerprint)
        put("tier", tier)
        put("status", status)
        put("roster_device_ids", JSONArray(rosterDeviceIds.toList()))
        put("roster_snow_ids", JSONArray(rosterSnowIds.toList()))
        put("created_at_ms", createdAtMs)
        revokedReason?.let { put("revoked_reason", it) }
    }

    companion object {
        fun fromJsonObject(obj: JSONObject): FederationBridgeGrant? {
            val gid = obj.optString("grant_id").trim().takeIf { it.isNotEmpty() } ?: return null
            val localNet = obj.optString("local_network_id").trim().uppercase(Locale.ROOT)
            val peerNet = obj.optString("peer_network_id").trim().uppercase(Locale.ROOT)
            if (peerNet.isEmpty()) return null
            val rDev = linkedSetOf<String>()
            obj.optJSONArray("roster_device_ids")?.let { arr ->
                for (i in 0 until arr.length()) {
                    arr.optString(i).trim().takeIf { it.isNotEmpty() }?.let { rDev.add(it) }
                }
            }
            val rSnow = linkedSetOf<String>()
            obj.optJSONArray("roster_snow_ids")?.let { arr ->
                for (i in 0 until arr.length()) {
                    arr.optString(i).trim().uppercase(Locale.ROOT).takeIf { it.isNotEmpty() }?.let { rSnow.add(it) }
                }
            }
            return FederationBridgeGrant(
                grantId = gid,
                localNetworkId = localNet,
                peerNetworkId = peerNet,
                peerNetworkName = obj.optString("peer_network_name", peerNet).ifBlank { peerNet },
                peerHeadDeviceId = obj.optString("peer_head_device_id"),
                peerHeadSnowId = obj.optString("peer_head_snow_id").trim().uppercase(Locale.ROOT),
                peerCertFingerprint = obj.optString("peer_cert_fingerprint").trim().uppercase(Locale.ROOT),
                tier = FederationBridgePolicy.normalizeTier(obj.optString("tier"), "files_and_clipboard"),
                status = obj.optString("status", "ACTIVE").trim().uppercase(Locale.ROOT),
                rosterDeviceIds = rDev,
                rosterSnowIds = rSnow,
                createdAtMs = obj.optLong("created_at_ms", System.currentTimeMillis()),
                revokedReason = obj.optString("revoked_reason").takeIf { it.isNotBlank() }
            )
        }
    }
}

data class NetworkJoinRequestRecord(
    val requestId: String,
    val networkId: String,
    val requesterDeviceId: String,
    val requesterSnowId: String = "",
    val requesterName: String = requesterDeviceId,
    val requesterType: String = "android",
    var status: String = "PENDING", // PENDING | APPROVED | DENIED
    val createdAtMs: Long = System.currentTimeMillis()
) {
    fun toMap(): Map<String, Any?> = mapOf(
        "request_id" to requestId,
        "network_id" to networkId,
        "requester_device_id" to requesterDeviceId,
        "requester_snow_id" to requesterSnowId,
        "requester_name" to requesterName,
        "requester_type" to requesterType,
        "status" to status,
        "created_at_ms" to createdAtMs
    )
}

data class NetworkJoinCredential(
    val networkId: String,
    val networkName: String,
    val pin: String,
    val handshakeToken: String,
    val createdAtMs: Long,
    val expiresAtMs: Long,
    var failedAttempts: Int = 0,
    var rendezvousId: String? = null,
    var isCancelled: Boolean = false
) {
    fun isValidAt(nowMs: Long): Boolean =
        !isCancelled && nowMs <= expiresAtMs && failedAttempts < 3
}

data class BridgeCodeResult(
    val success: Boolean,
    val bridgeCode: FederationBridgeCode? = null,
    val errorCode: String? = null,
    val errorMessage: String? = null
)

data class BridgeGrantResult(
    val success: Boolean,
    val grant: FederationBridgeGrant? = null,
    val errorCode: String? = null,
    val errorMessage: String? = null
)

/**
 * Thread-safe manager for renewable 10-min Cross-Network Federation Bridge codes and active grants.
 */
class FederationBridgeManager(
    internal var clockMillis: () -> Long = { System.currentTimeMillis() }
) {
    private val secureRandom = SecureRandom()
    private val grants = ConcurrentHashMap<String, FederationBridgeGrant>()

    @Volatile
    private var activeBridgeCode: FederationBridgeCode? = null

    @Synchronized
    fun getActiveBridgeCode(): FederationBridgeCode? {
        val cur = activeBridgeCode ?: return null
        if (!cur.isUsableAt(clockMillis())) {
            activeBridgeCode = null
            return null
        }
        return cur
    }

    @Synchronized
    fun createBridgeCode(
        networkId: String,
        networkName: String,
        isLocalHead: Boolean,
        tier: String = "files_and_clipboard",
        principal: String = "OWNER_MANUAL",
        maxUses: Int = FederationBridgePolicy.MAX_BRIDGE_CODE_USES
    ): BridgeCodeResult {
        if (FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            return BridgeCodeResult(
                success = false,
                errorCode = FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP,
                errorMessage = "AI_MCP is strictly forbidden from creating Cross-Network Federation Bridge codes."
            )
        }
        if (!isLocalHead) {
            return BridgeCodeResult(
                success = false,
                errorCode = FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED,
                errorMessage = "${FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can create a Federation Bridge code."
            )
        }
        val cleanNet = networkId.trim().uppercase(Locale.ROOT)
        if (!AndroidPeerHostManager.isValidCanonicalNetworkId(cleanNet)) {
            return BridgeCodeResult(
                success = false,
                errorCode = ErrorCode.INVALID_PAYLOAD,
                errorMessage = "Valid active SNOW network ID is required to create a bridge code."
            )
        }
        val normTier = FederationBridgePolicy.normalizeTier(tier, defaultTier = "invalid")
        if (normTier == "invalid" || normTier == "not_allowed") {
            return BridgeCodeResult(
                success = false,
                errorCode = ErrorCode.INVALID_PAYLOAD,
                errorMessage = "Bridge code tier must be one of full_control, files_and_clipboard, files_only, or clipboard_only."
            )
        }
        val boundedUses = maxUses.coerceIn(1, FederationBridgePolicy.MAX_BRIDGE_CODE_USES)
        val rawDigits = buildString(9) {
            repeat(9) { append(secureRandom.nextInt(10)) }
        }
        val formatted = "${rawDigits.substring(0, 3)}-${rawDigits.substring(3, 6)}-${rawDigits.substring(6, 9)}"
        val now = clockMillis()
        val created = FederationBridgeCode(
            code = formatted,
            rawDigits = rawDigits,
            networkId = cleanNet,
            networkName = networkName.trim().ifBlank { cleanNet },
            tier = normTier,
            createdAtMs = now,
            expiresAtMs = now + FederationBridgePolicy.BRIDGE_CODE_TTL_MS,
            maxUses = boundedUses,
            usesRemaining = boundedUses
        )
        activeBridgeCode?.isCancelled = true
        activeBridgeCode = created
        return BridgeCodeResult(success = true, bridgeCode = created)
    }

    @Synchronized
    fun cancelActiveBridgeCode(
        isLocalHead: Boolean = true,
        principal: String = "OWNER_MANUAL"
    ): String? {
        if (FederationBridgePolicy.isAiMcpPrincipal(principal)) return null
        if (!isLocalHead) return null
        val prev = activeBridgeCode
        prev?.isCancelled = true
        activeBridgeCode = null
        return prev?.rendezvousId
    }

    @Synchronized
    fun validateAndConsumeBridgeHandshake(
        presentedCode: String,
        sourceNetworkId: String,
        sourceNetworkName: String,
        targetNetworkId: String,
        peerHeadDeviceId: String,
        peerHeadSnowId: String,
        peerCertFingerprint: String,
        requestedTier: String,
        rosterDeviceIds: Collection<String>,
        rosterSnowIds: Collection<String>,
        principal: String = "OWNER_MANUAL"
    ): BridgeGrantResult {
        if (FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            return BridgeGrantResult(
                success = false,
                errorCode = FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP,
                errorMessage = "AI_MCP is forbidden from federation handshakes."
            )
        }
        val active = activeBridgeCode
        val now = clockMillis()
        if (active == null || active.isCancelled) {
            return BridgeGrantResult(
                success = false,
                errorCode = ErrorCode.UNAUTHORIZED,
                errorMessage = "No active Cross-Network Federation Bridge code."
            )
        }
        if (now > active.expiresAtMs) {
            active.isCancelled = true
            activeBridgeCode = null
            return BridgeGrantResult(
                success = false,
                errorCode = ErrorCode.PIN_EXPIRED,
                errorMessage = "Federation bridge code has expired (10-minute TTL). Refresh code on Network Head."
            )
        }
        if (active.failedAttempts >= FederationBridgePolicy.MAX_FAILED_ATTEMPTS) {
            active.isCancelled = true
            activeBridgeCode = null
            return BridgeGrantResult(
                success = false,
                errorCode = ErrorCode.PAIRING_LOCKED,
                errorMessage = "Federation bridge code locked due to repeated invalid attempts."
            )
        }
        if (active.usesRemaining <= 0) {
            active.isCancelled = true
            activeBridgeCode = null
            return BridgeGrantResult(
                success = false,
                errorCode = ErrorCode.UNAUTHORIZED,
                errorMessage = "Federation bridge code usage limit reached."
            )
        }

        val cleanDigits = presentedCode.filter(Char::isDigit)
        val matches = cleanDigits.length == 9 && MessageDigest.isEqual(
            cleanDigits.toByteArray(Charsets.UTF_8),
            active.rawDigits.toByteArray(Charsets.UTF_8)
        )
        if (!matches) {
            active.failedAttempts += 1
            if (active.failedAttempts >= FederationBridgePolicy.MAX_FAILED_ATTEMPTS) {
                active.isCancelled = true
                activeBridgeCode = null
                return BridgeGrantResult(
                    success = false,
                    errorCode = ErrorCode.PAIRING_LOCKED,
                    errorMessage = "Federation bridge code locked after ${FederationBridgePolicy.MAX_FAILED_ATTEMPTS} invalid attempts."
                )
            }
            val rem = (FederationBridgePolicy.MAX_FAILED_ATTEMPTS - active.failedAttempts).coerceAtLeast(1)
            return BridgeGrantResult(
                success = false,
                errorCode = ErrorCode.INVALID_PIN,
                errorMessage = "Invalid federation bridge code ($rem attempts remaining)."
            )
        }

        val cleanSourceNet = sourceNetworkId.trim().uppercase(Locale.ROOT)
        val cleanTargetNet = targetNetworkId.trim().uppercase(Locale.ROOT)
        if (!AndroidPeerHostManager.isValidCanonicalNetworkId(cleanSourceNet) ||
            (cleanTargetNet.isNotEmpty() && cleanTargetNet != active.networkId) ||
            cleanSourceNet == active.networkId
        ) {
            return BridgeGrantResult(
                success = false,
                errorCode = ErrorCode.INVALID_PAYLOAD,
                errorMessage = "Federation target or source network mismatch."
            )
        }

        val cleanFp = peerCertFingerprint.replace(":", "").replace(" ", "").trim().uppercase(Locale.ROOT)
        if (cleanFp.length != 64 || !cleanFp.all { it in '0'..'9' || it in 'A'..'F' }) {
            return BridgeGrantResult(
                success = false,
                errorCode = ErrorCode.UNAUTHORIZED,
                errorMessage = "Peer Head TLS certificate fingerprint is required for federation."
            )
        }

        val cleanReqTier = FederationBridgePolicy.normalizeTier(requestedTier, defaultTier = "invalid")
        if (cleanReqTier == "invalid" || cleanReqTier == "not_allowed") {
            return BridgeGrantResult(
                success = false,
                errorCode = ErrorCode.INVALID_PAYLOAD,
                errorMessage = "Requested federation tier '$requestedTier' is invalid."
            )
        }

        // Check existing grant pinning for this peer head
        val existingForHead = grants.values.firstOrNull {
            it.isActive() && it.peerHeadDeviceId.equals(peerHeadDeviceId.trim(), ignoreCase = true) &&
                it.peerCertFingerprint.isNotBlank()
        }
        if (existingForHead != null && !existingForHead.peerCertFingerprint.equals(cleanFp, ignoreCase = true)) {
            return BridgeGrantResult(
                success = false,
                errorCode = ErrorCode.UNAUTHORIZED,
                errorMessage = "Peer Head certificate fingerprint mismatch."
            )
        }

        active.usesRemaining -= 1
        if (active.usesRemaining <= 0) {
            active.isCancelled = true
            activeBridgeCode = null
        }

        val effectiveTier = FederationBridgePolicy.intersectTiers(active.tier, cleanReqTier)
        val existingGrant = grants.values.firstOrNull {
            it.isActive() && it.localNetworkId == active.networkId && it.peerNetworkId == cleanSourceNet
        }
        val grantId = existingGrant?.grantId ?: "fedg-${UUID.randomUUID().toString().replace("-", "").take(12)}"
        val grant = FederationBridgeGrant(
            grantId = grantId,
            localNetworkId = active.networkId,
            peerNetworkId = cleanSourceNet,
            peerNetworkName = sourceNetworkName.trim().ifBlank { cleanSourceNet },
            peerHeadDeviceId = peerHeadDeviceId.trim(),
            peerHeadSnowId = peerHeadSnowId.trim().uppercase(Locale.ROOT),
            peerCertFingerprint = cleanFp,
            tier = effectiveTier,
            status = "ACTIVE",
            rosterDeviceIds = rosterDeviceIds.map { it.trim() }.filter { it.isNotEmpty() }.toMutableSet(),
            rosterSnowIds = rosterSnowIds.map { it.trim().uppercase(Locale.ROOT) }.filter { it.isNotEmpty() }.toMutableSet(),
            createdAtMs = now
        )
        grants[grant.grantId] = grant
        return BridgeGrantResult(success = true, grant = grant)
    }

    @Synchronized
    fun upsertGrant(grant: FederationBridgeGrant) {
        grants[grant.grantId] = grant
    }

    @Synchronized
    fun updateGrantTier(
        grantId: String,
        tier: String,
        isLocalHead: Boolean,
        principal: String = "OWNER_MANUAL"
    ): BridgeGrantResult {
        if (FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            return BridgeGrantResult(false, errorCode = FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP, errorMessage = "AI_MCP is forbidden from modifying federation tiers.")
        }
        if (!isLocalHead) {
            return BridgeGrantResult(false, errorCode = FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED, errorMessage = "${FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can update federation tiers.")
        }
        val norm = FederationBridgePolicy.normalizeTier(tier, defaultTier = "invalid")
        if (norm == "invalid") {
            return BridgeGrantResult(false, errorCode = ErrorCode.INVALID_PAYLOAD, errorMessage = "Invalid federation tier '$tier'.")
        }
        val grant = grants[grantId.trim()]
            ?: return BridgeGrantResult(false, errorCode = ErrorCode.INVALID_PAYLOAD, errorMessage = "Federation grant '$grantId' not found.")
        grant.tier = norm
        return BridgeGrantResult(true, grant = grant)
    }

    @Synchronized
    fun revokeGrant(
        grantId: String,
        isLocalHead: Boolean,
        reason: String = "Revoked by Network Head",
        principal: String = "OWNER_MANUAL"
    ): BridgeGrantResult {
        if (FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            return BridgeGrantResult(false, errorCode = FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP, errorMessage = "AI_MCP is forbidden from revoking federation grants.")
        }
        if (!isLocalHead) {
            return BridgeGrantResult(false, errorCode = FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED, errorMessage = "${FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can revoke federation bridges.")
        }
        val grant = grants[grantId.trim()]
            ?: return BridgeGrantResult(false, errorCode = ErrorCode.INVALID_PAYLOAD, errorMessage = "Federation grant '$grantId' not found.")
        grant.status = "REVOKED"
        grant.revokedReason = reason
        return BridgeGrantResult(true, grant = grant)
    }

    @Synchronized
    fun revokePeerNetworkGrants(peerNetworkId: String, reason: String = "Revoked by peer Network Head") {
        val cleanPeerNet = peerNetworkId.trim().uppercase(Locale.ROOT)
        grants.values.filter { it.peerNetworkId == cleanPeerNet && it.isActive() }.forEach {
            it.status = "REVOKED"
            it.revokedReason = reason
        }
    }

    @Synchronized
    fun killSwitch(
        isLocalHead: Boolean,
        reason: String = "Emergency Federation Kill Switch",
        principal: String = "OWNER_MANUAL"
    ): Pair<Boolean, String?> {
        if (FederationBridgePolicy.isAiMcpPrincipal(principal)) {
            return false to "${FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP}: AI_MCP is forbidden from triggering kill switch."
        }
        if (!isLocalHead) {
            return false to "${FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED}: Only the Network Head can trigger the federation kill switch."
        }
        activeBridgeCode?.isCancelled = true
        activeBridgeCode = null
        grants.values.forEach {
            if (it.isActive()) {
                it.status = "REVOKED"
                it.revokedReason = reason
            }
        }
        return true to null
    }

    @Synchronized
    fun listGrants(activeOnly: Boolean = false): List<FederationBridgeGrant> {
        return grants.values
            .filter { !activeOnly || it.isActive() }
            .sortedByDescending { it.createdAtMs }
    }

    @Synchronized
    fun getActiveFederatedNetworkIds(localNetworkId: String? = null): List<String> {
        val cleanLocal = localNetworkId?.trim()?.uppercase(Locale.ROOT)
        return grants.values
            .filter { it.isActive() && (cleanLocal.isNullOrBlank() || it.localNetworkId == cleanLocal) }
            .map { it.peerNetworkId }
            .filter { AndroidPeerHostManager.isValidCanonicalNetworkId(it) }
            .distinct()
            .sorted()
    }

    @Synchronized
    fun findActiveGrantForCaller(callerDeviceId: String?, callerNetworkId: String? = null): FederationBridgeGrant? {
        val cleanDev = callerDeviceId?.trim().orEmpty()
        val cleanNet = callerNetworkId?.trim()?.uppercase(Locale.ROOT).orEmpty()
        return grants.values.firstOrNull { g ->
            g.isActive() && (
                (cleanNet.isNotEmpty() && g.peerNetworkId == cleanNet) ||
                    (cleanDev.isNotEmpty() && (g.peerHeadDeviceId.equals(cleanDev, true) || g.rosterDeviceIds.any { it.equals(cleanDev, true) }))
                )
        }
    }

    @Synchronized
    fun exportGrantsJson(): String {
        val arr = JSONArray()
        grants.values.forEach { arr.put(it.toJsonObject()) }
        return arr.toString()
    }

    @Synchronized
    fun importGrantsJson(raw: String) {
        if (raw.isBlank()) return
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val g = FederationBridgeGrant.fromJsonObject(obj) ?: continue
                grants[g.grantId] = g
            }
        } catch (_: Exception) {}
    }

    @Synchronized
    fun clearAll() {
        activeBridgeCode?.isCancelled = true
        activeBridgeCode = null
        grants.clear()
    }
}
