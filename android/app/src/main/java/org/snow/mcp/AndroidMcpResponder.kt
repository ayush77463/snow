package org.snow.mcp

import android.os.Environment
import android.os.StatFs
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.protocol.SnowError
import org.snow.security.SafeLog
import java.io.File
import java.net.URI
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

data class McpPeerDescriptor(
    val deviceId: String,
    val snowId: String = "",
    val deviceName: String = "",
    val deviceType: String = "android",
    val networkId: String = "",
    val isOnline: Boolean = false,
    val transport: String = "offline",
    val isFederated: Boolean = false,
    val supportedActions: Set<String> = emptySet()
)

data class PendingToolApprovalSnapshot(
    val requestId: String,
    val clientId: String,
    val clientName: String,
    val toolName: String,
    val action: String,
    val targetDeviceId: String,
    val riskLevel: String,
    val reason: String,
    val paramsHash: String,
    val sanitizedSummary: Map<String, Any?>,
    val createdAtMs: Long,
    val expiresAtMs: Long
)

data class McpAuditEntry(
    val timestampMs: Long,
    val clientId: String,
    val action: String,
    val targetDeviceId: String,
    val outcome: String
)

/**
 * Native Streamable HTTP MCP (JSON-RPC 2.0) + OAuth HTTP sub-router running locally inside Android.
 *
 * Security invariants:
 * - Every `/mcp` (`POST`, `GET`, `DELETE`) request enforces Bearer OAuth authentication first;
 *   unauthenticated `initialize`, `tools/list`, and `tools/call` fail closed with 401 + `WWW-Authenticate`.
 * - Strict `Mcp-Session-Id` ownership per `(clientId, familyId)`: no session fixation or cross-client reuse.
 * - `tools/call` independently re-validates OAuth bearer/resource/scopes, enabled toggle, target online/network state,
 *   5-tier `AI_MCP` permission profile, and owner approval (zero reliance on prior `tools/list`).
 * - Cross-device routing never silently falls back to another peer and never forwards across disconnected networks.
 * - Secret-redacted audit logging: never logs raw bearer tokens, clipboard text, or file contents.
 */
class AndroidMcpResponder(
    private val oauthManager: AndroidOAuthManager,
    private val localDeviceIdProvider: () -> String,
    private val localSnowIdProvider: () -> String,
    private val localDeviceNameProvider: () -> String = { android.os.Build.MODEL ?: "Android" },
    private val localNetworkIdProvider: () -> String? = { null },
    private val remoteMcpEnabledProvider: () -> Boolean = { true },
    private val localCapabilityDispatcher: AndroidCapabilityDispatcher,
    private val localActionExecutor: (suspend (action: String, params: Map<String, Any?>?) -> Pair<Map<String, Any?>?, SnowError?>)? = null,
    private val peerDirectoryProvider: () -> List<McpPeerDescriptor> = { emptyList() },
    private val peerActionForwarder: (suspend (targetDeviceId: String, action: String, params: Map<String, Any?>, originClientId: String) -> Pair<Map<String, Any?>?, String?>)? = null,
    private val onPendingToolApprovalsChanged: ((List<PendingToolApprovalSnapshot>) -> Unit)? = null,
    private val onToolApprovalNotification: ((PendingToolApprovalSnapshot) -> Unit)? = null,
    private val onToolApprovalCancelled: ((String) -> Unit)? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val localClipboardBufferHandler: (suspend (action: String, params: Map<String, Any?>) -> Pair<Map<String, Any?>?, String?>)? = null,
    private val localFileTransferHandler: (suspend (params: Map<String, Any?>) -> Pair<Map<String, Any?>?, String?>)? = null,
    private val onActiveSessionsChanged: ((Boolean) -> Unit)? = null
) {
    companion object {
        private const val TAG = "AndroidMcpResponder"
        const val MAX_MCP_REQUEST_BYTES = 128 * 1024
        const val MAX_MCP_RESPONSE_BYTES = 512 * 1024
        const val TOOL_TIMEOUT_MS = 25_000L
        const val SESSION_TTL_MS = 24L * 3600_000L
        const val APPROVAL_TTL_MS = 300_000L
        const val MAX_SESSIONS = 128
        const val DEFAULT_PROTOCOL_VERSION = "2025-11-25"
        const val MIN_PROTOCOL_VERSION = "2024-11-05"
        private val PROTOCOL_DATE_REGEX = Regex("^\\d{4}-\\d{2}-\\d{2}$")

        private val CORS_HEADERS = mapOf(
            "Access-Control-Allow-Origin" to "*",
            "Access-Control-Allow-Methods" to "GET, POST, DELETE, OPTIONS",
            "Access-Control-Allow-Headers" to "Authorization, Content-Type, Mcp-Session-Id, MCP-Protocol-Version",
            "Access-Control-Expose-Headers" to "Mcp-Session-Id, MCP-Protocol-Version"
        )

        val SUPPORTED_PROTOCOL_VERSIONS = listOf(
            "2026-07-28",
            "2025-11-25",
            "2025-06-18",
            "2025-03-26",
            "2024-11-05"
        )

        fun negotiateProtocolVersion(requested: String?): String? {
            val clean = requested?.trim().orEmpty()
            if (clean.isEmpty() || !PROTOCOL_DATE_REGEX.matches(clean)) return null
            val parsed = runCatching { java.time.LocalDate.parse(clean) }.getOrNull() ?: return null
            val minDate = java.time.LocalDate.parse(MIN_PROTOCOL_VERSION)
            if (parsed.isBefore(minDate)) return null
            return SUPPORTED_PROTOCOL_VERSIONS.firstOrNull { candidate ->
                !java.time.LocalDate.parse(candidate).isAfter(parsed)
            }
        }

        const val TOPOLOGY_RESOURCE_URI = "snow://mesh/topology"
        const val CLIPBOARD_RECENT_RESOURCE_URI = "snow://clipboard/recent"
        const val WORKFLOWS_CATALOG_RESOURCE_URI = "snow://workflows/catalog"

        private val BLOCKED_CROSS_NETWORK_FIELDS = setOf(
            "token", "auth_token", "hub_token", "bootstrap_token", "refresh_token", "access_token",
            "seed", "private_key", "recovery_key", "cert_fingerprint", "tls_pin", "secret", "ipc_secret"
        )

        private fun canonicalObjectEntries(entries: Iterable<Pair<String, Any?>>): String {
            val sorted = java.util.TreeMap<String, Any?>()
            for ((k, v) in entries) {
                sorted[k] = v
            }
            return sorted.entries.joinToString(prefix = "{", postfix = "}", separator = ",") { (k, v) ->
                "${JSONObject.quote(k)}:${canonicalJsonString(v)}"
            }
        }

        internal fun canonicalJsonString(value: Any?): String = when (value) {
            null, JSONObject.NULL -> "null"
            is Boolean -> value.toString()
            is Double -> if (value.isFinite()) value.toString() else "null"
            is Float -> if (value.isFinite()) value.toString() else "null"
            is Number -> value.toString()
            is String -> JSONObject.quote(value)
            is JSONObject -> {
                val entries = ArrayList<Pair<String, Any?>>()
                val keys = value.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    entries.add(k to value.opt(k))
                }
                canonicalObjectEntries(entries)
            }
            is Map<*, *> -> {
                val entries = value.entries.mapNotNull { (k, v) -> k?.toString()?.let { it to v } }
                canonicalObjectEntries(entries)
            }
            is JSONArray -> (0 until value.length()).joinToString(prefix = "[", postfix = "]", separator = ",") { idx ->
                canonicalJsonString(value.opt(idx))
            }
            is Iterable<*> -> value.joinToString(prefix = "[", postfix = "]", separator = ",") { item ->
                canonicalJsonString(item)
            }
            is Array<*> -> value.joinToString(prefix = "[", postfix = "]", separator = ",") { item ->
                canonicalJsonString(item)
            }
            else -> JSONObject.quote(value.toString())
        }
    }

    private data class McpSession(
        val sessionId: String,
        val clientId: String,
        val familyId: String,
        val resource: String,
        val protocolVersion: String,
        val createdAtMs: Long,
        @Volatile var lastSeenMs: Long
    )

    private data class ToolSpec(
        val name: String,
        val wireAction: String,
        val description: String,
        val requiredScope: String,
        val readOnlyHint: Boolean,
        val destructiveHint: Boolean,
        val requiresApproval: Boolean,
        val riskLevel: String,
        val targetKind: String, // "android", "windows", "mesh"
        val schemaJson: JSONObject
    )

    private data class PendingApprovalRecord(
        val requestId: String,
        val clientId: String,
        val clientName: String,
        val toolName: String,
        val action: String,
        val targetDeviceId: String,
        val riskLevel: String,
        val reason: String,
        val paramsHash: String,
        val sanitizedSummary: Map<String, Any?>,
        val createdAtMs: Long,
        val expiresAtMs: Long,
        var approved: Boolean = false,
        var rejected: Boolean = false,
        var consumed: Boolean = false
    ) {
        fun toSnapshot(): PendingToolApprovalSnapshot = PendingToolApprovalSnapshot(
            requestId = requestId,
            clientId = clientId,
            clientName = clientName,
            toolName = toolName,
            action = action,
            targetDeviceId = targetDeviceId,
            riskLevel = riskLevel,
            reason = reason,
            paramsHash = paramsHash,
            sanitizedSummary = sanitizedSummary,
            createdAtMs = createdAtMs,
            expiresAtMs = expiresAtMs
        )
    }

    private val sessions = ConcurrentHashMap<String, McpSession>()
    private val approvals = ConcurrentHashMap<String, PendingApprovalRecord>()
    private val auditLog = ArrayDeque<McpAuditEntry>()

    private val localTools: List<ToolSpec> = buildToolCatalog()

    fun hasInitializedSession(): Boolean {
        pruneSessions(clockMs())
        return sessions.isNotEmpty()
    }

    fun dropSessionsForClient(clientId: String) {
        val clean = clientId.trim()
        if (clean.isEmpty()) return
        val toRemove = sessions.entries.filter { it.value.clientId == clean }.map { it.key }
        if (toRemove.isNotEmpty()) {
            toRemove.forEach { sessions.remove(it) }
            onActiveSessionsChanged?.invoke(sessions.isNotEmpty())
        }
        oauthManager.removeMcpSessionsForClient(clean)
    }

    fun clearAllSessions() {
        if (sessions.isNotEmpty()) {
            sessions.clear()
            onActiveSessionsChanged?.invoke(false)
        }
    }

    fun listPendingToolApprovals(): List<PendingToolApprovalSnapshot> {
        val now = clockMs()
        pruneApprovals(now)
        return approvals.values
            .filter { !it.approved && !it.rejected && !it.consumed && now <= it.expiresAtMs }
            .map { it.toSnapshot() }
    }

    fun approveToolRequest(requestId: String): Boolean {
        val now = clockMs()
        val rec = approvals[requestId] ?: return false
        synchronized(rec) {
            if (rec.rejected || rec.consumed || now > rec.expiresAtMs) return false
            rec.approved = true
        }
        onToolApprovalCancelled?.invoke(requestId)
        onPendingToolApprovalsChanged?.invoke(listPendingToolApprovals())
        return true
    }

    fun rejectToolRequest(requestId: String): Boolean {
        val rec = approvals[requestId] ?: return false
        synchronized(rec) {
            if (rec.consumed) return false
            rec.rejected = true
        }
        onToolApprovalCancelled?.invoke(requestId)
        onPendingToolApprovalsChanged?.invoke(listPendingToolApprovals())
        return true
    }

    fun recentAuditEntries(): List<McpAuditEntry> = synchronized(auditLog) { auditLog.toList() }

    suspend fun handleForwardedHttp(req: McpHttpRequest): McpHttpResponse {
        val path = normalizeSubpath(req.subpath)
        if (req.method.equals("OPTIONS", ignoreCase = true)) {
            val allowHeader = when (path) {
                "/.well-known/oauth-protected-resource",
                "/.well-known/oauth-protected-resource/mcp",
                "/.well-known/oauth-authorization-server",
                "/oauth/status" -> "GET, HEAD, OPTIONS"
                "/oauth/register", "/oauth/token", "/oauth/revoke" -> "POST, OPTIONS"
                "/oauth/authorize" -> "GET, POST, HEAD, OPTIONS"
                "/mcp" -> "POST, DELETE, OPTIONS"
                else -> "GET, POST, DELETE, OPTIONS"
            }
            val optHeaders = linkedMapOf(
                "Allow" to allowHeader,
                "Cache-Control" to "no-store"
            ).apply {
                putAll(CORS_HEADERS)
                if (path == "/mcp") {
                    put("MCP-Protocol-Version", DEFAULT_PROTOCOL_VERSION)
                }
            }
            val optResp = McpHttpResponse(
                status = 204,
                headers = optHeaders,
                body = ByteArray(0)
            )
            logSanitizedNon200(req.method, path, optResp)
            return optResp
        }
        val isHead = req.method.equals("HEAD", ignoreCase = true)
        val effectiveGetOrActual = if (isHead) req.copy(method = "GET") else req
        val resp = when {
            path == "/.well-known/oauth-protected-resource" ||
                path == "/.well-known/oauth-protected-resource/mcp" -> {
                if (!effectiveGetOrActual.method.equals("GET", ignoreCase = true)) {
                    methodNotAllowed("GET, HEAD, OPTIONS")
                } else {
                    oauthManager.handleWellKnownProtectedResource(effectiveGetOrActual)
                }
            }
            path == "/.well-known/oauth-authorization-server" -> {
                if (!effectiveGetOrActual.method.equals("GET", ignoreCase = true)) {
                    methodNotAllowed("GET, HEAD, OPTIONS")
                } else {
                    oauthManager.handleWellKnownAuthorizationServer(effectiveGetOrActual)
                }
            }
            path == "/oauth/register" -> {
                if (!req.method.equals("POST", ignoreCase = true)) methodNotAllowed("POST, OPTIONS") else oauthManager.handleRegister(req)
            }
            path == "/oauth/authorize" -> {
                if (!effectiveGetOrActual.method.equals("GET", true) && !req.method.equals("POST", true)) {
                    methodNotAllowed("GET, POST, HEAD, OPTIONS")
                } else {
                    oauthManager.handleAuthorize(effectiveGetOrActual)
                }
            }
            path == "/oauth/status" -> {
                if (!effectiveGetOrActual.method.equals("GET", ignoreCase = true)) methodNotAllowed("GET, HEAD, OPTIONS") else oauthManager.handleAuthorizeStatus(effectiveGetOrActual)
            }
            path == "/oauth/token" -> {
                if (!req.method.equals("POST", ignoreCase = true)) methodNotAllowed("POST, OPTIONS") else oauthManager.handleToken(req)
            }
            path == "/oauth/revoke" -> {
                if (!req.method.equals("POST", ignoreCase = true)) methodNotAllowed("POST, OPTIONS") else oauthManager.handleRevoke(req)
            }
            path == "/mcp" -> handleMcpEndpoint(req)
            else -> McpHttpResponse.json(
                404,
                JSONObject().put("error", "not_found").put("error_description", "Unknown MCP/OAuth path.")
            )
        }
        val finalResp = if (isHead) resp.copy(body = ByteArray(0)) else resp
        if (finalResp.status != 200) {
            logSanitizedNon200(req.method, path, finalResp)
        }
        return finalResp
    }

    private fun logSanitizedNon200(rawMethod: String, subpath: String, resp: McpHttpResponse) {
        val safeMethod = rawMethod.trim().uppercase(Locale.ROOT).ifEmpty { "UNKNOWN" }
        val errorCode = extractSanitizedErrorCode(resp)
        val msg = "MCP/OAuth response method=$safeMethod subpath=$subpath status=${resp.status} error_code=$errorCode"
        if (resp.status >= 400) {
            SafeLog.w(TAG, msg)
        } else {
            SafeLog.i(TAG, msg)
        }
    }

    private fun extractSanitizedErrorCode(resp: McpHttpResponse): String {
        if (resp.body.isNotEmpty()) {
            val ct = resp.headers.entries.firstOrNull { it.key.equals("Content-Type", ignoreCase = true) }?.value.orEmpty()
            if (ct.contains("json", ignoreCase = true)) {
                runCatching {
                    val obj = JSONObject(String(resp.body, StandardCharsets.UTF_8))
                    val strErr = obj.opt("error") as? String
                    if (!strErr.isNullOrBlank()) return strErr.take(64)
                    val rpcErr = obj.optJSONObject("error")
                    if (rpcErr != null && rpcErr.has("code")) {
                        return "jsonrpc_${rpcErr.optInt("code")}"
                    }
                }
            }
        }
        return when (resp.status) {
            201 -> "created"
            204 -> "no_content"
            302 -> "redirect"
            else -> "http_${resp.status}"
        }
    }

    private fun attachMcpResponseHeaders(resp: McpHttpResponse, protocolVersion: String): McpHttpResponse {
        val merged = LinkedHashMap<String, String>(resp.headers).apply {
            for ((k, v) in CORS_HEADERS) {
                if (keys.none { it.equals(k, ignoreCase = true) }) {
                    put(k, v)
                }
            }
            if (keys.none { it.equals("MCP-Protocol-Version", ignoreCase = true) }) {
                put("MCP-Protocol-Version", protocolVersion)
            } else {
                put("MCP-Protocol-Version", protocolVersion)
            }
        }
        return resp.copy(headers = merged)
    }

    private fun resolveVerifiedSession(
        incomingSessionId: String,
        authRes: TokenValidationResult,
        expectedResource: String
    ): Pair<McpSession?, McpSessionRecoveryStatus> {
        val recRes = oauthManager.recoverMcpSession(
            sessionId = incomingSessionId,
            clientId = authRes.clientId!!,
            familyId = authRes.familyId!!,
            expectedResource = expectedResource
        )
        if (recRes.status != McpSessionRecoveryStatus.VALID || recRes.session == null) {
            sessions.remove(incomingSessionId)
            return null to recRes.status
        }
        val persisted = recRes.session
        val cached = sessions[incomingSessionId]
        val sessionObj = if (cached != null &&
            cached.clientId == persisted.clientId &&
            cached.familyId == persisted.familyId &&
            AndroidOAuthManager.normalizeResourceUri(cached.resource) == AndroidOAuthManager.normalizeResourceUri(persisted.resource)
        ) {
            cached.lastSeenMs = clockMs()
            cached
        } else {
            val restored = McpSession(
                sessionId = persisted.sessionId,
                clientId = persisted.clientId,
                familyId = persisted.familyId,
                resource = persisted.resource,
                protocolVersion = persisted.protocolVersion,
                createdAtMs = persisted.createdAtMs,
                lastSeenMs = clockMs()
            )
            val wasEmpty = sessions.isEmpty()
            sessions[persisted.sessionId] = restored
            if (wasEmpty) {
                onActiveSessionsChanged?.invoke(true)
            }
            restored
        }
        return sessionObj to McpSessionRecoveryStatus.VALID
    }

    private suspend fun handleMcpEndpoint(req: McpHttpRequest): McpHttpResponse {
        val (resp, negotiatedProto) = handleMcpEndpointInner(req)
        return attachMcpResponseHeaders(resp, negotiatedProto)
    }

    private suspend fun handleMcpEndpointInner(req: McpHttpRequest): Pair<McpHttpResponse, String> {
        if (!remoteMcpEnabledProvider()) {
            return McpHttpResponse.json(
                503,
                JSONObject()
                    .put("error", "service_unavailable")
                    .put("error_description", "Android Remote MCP is disabled by owner.")
            ) to DEFAULT_PROTOCOL_VERSION
        }

        val method = req.method.uppercase(Locale.ROOT)
        if (method == "HEAD") {
            return McpHttpResponse(
                status = 405,
                headers = linkedMapOf(
                    "Allow" to "POST, DELETE, OPTIONS",
                    "Cache-Control" to "no-store"
                ),
                body = ByteArray(0)
            ) to DEFAULT_PROTOCOL_VERSION
        }
        if (method !in setOf("POST", "GET", "DELETE")) {
            return methodNotAllowed() to DEFAULT_PROTOCOL_VERSION
        }

        val (issuer, expectedResource, _) = oauthManager.resolveIssuerAndResource(req)
        val authRes = oauthManager.validateBearerHeader(
            authorizationHeader = req.header("authorization"),
            expectedResource = expectedResource,
            requiredScopes = setOf("snow:read")
        )
        if (!authRes.valid || authRes.clientId.isNullOrEmpty() || authRes.familyId.isNullOrEmpty()) {
            val status = authRes.httpStatus
            val wwwAuth = if (status == 403) {
                "Bearer error=\"insufficient_scope\", resource_metadata=\"$issuer/.well-known/oauth-protected-resource\""
            } else {
                "Bearer error=\"invalid_token\", resource_metadata=\"$issuer/.well-known/oauth-protected-resource\""
            }
            return McpHttpResponse.json(
                status,
                JSONObject()
                    .put("error", authRes.errorCode ?: "invalid_token")
                    .put("error_description", authRes.errorDescription ?: "Unauthorized MCP access."),
                mapOf("WWW-Authenticate" to wwwAuth)
            ) to DEFAULT_PROTOCOL_VERSION
        }

        val rawProtoHeader = req.header("mcp-protocol-version")?.trim()
        val negotiatedHeaderProto: String? = if (!rawProtoHeader.isNullOrEmpty()) {
            negotiateProtocolVersion(rawProtoHeader) ?: return McpHttpResponse.json(
                400,
                JSONObject()
                    .put("error", "unsupported_protocol_version")
                    .put("error_description", "Unsupported or malformed MCP-Protocol-Version header.")
            ) to DEFAULT_PROTOCOL_VERSION
        } else {
            null
        }

        val incomingSessionId = req.header("mcp-session-id")?.trim()
        if (method == "DELETE") {
            if (incomingSessionId.isNullOrEmpty()) {
                return McpHttpResponse.json(
                    400,
                    JSONObject().put("error", "invalid_request").put("error_description", "Mcp-Session-Id required.")
                ) to (negotiatedHeaderProto ?: DEFAULT_PROTOCOL_VERSION)
            }
            val (verifiedSess, recStatus) = resolveVerifiedSession(incomingSessionId, authRes, expectedResource)
            if (verifiedSess == null) {
                return if (recStatus == McpSessionRecoveryStatus.FORBIDDEN_MISMATCH_OR_FORGED) {
                    McpHttpResponse.json(403, JSONObject().put("error", "session_forbidden")) to (negotiatedHeaderProto ?: DEFAULT_PROTOCOL_VERSION)
                } else {
                    McpHttpResponse.json(404, JSONObject().put("error", "session_not_found")) to (negotiatedHeaderProto ?: DEFAULT_PROTOCOL_VERSION)
                }
            }
            sessions.remove(incomingSessionId)
            oauthManager.removeMcpSession(incomingSessionId)
            onActiveSessionsChanged?.invoke(sessions.isNotEmpty())
            return McpHttpResponse.json(200, JSONObject().put("closed", true)) to (negotiatedHeaderProto ?: verifiedSess.protocolVersion)
        }

        if (method == "GET") {
            var activeProto = negotiatedHeaderProto ?: DEFAULT_PROTOCOL_VERSION
            if (!incomingSessionId.isNullOrEmpty()) {
                val (verifiedSess, _) = resolveVerifiedSession(incomingSessionId, authRes, expectedResource)
                if (verifiedSess == null) {
                    return McpHttpResponse.json(403, JSONObject().put("error", "invalid_session")) to activeProto
                }
                activeProto = negotiatedHeaderProto ?: verifiedSess.protocolVersion
            }
            return McpHttpResponse.json(
                405,
                JSONObject()
                    .put("error", "sse_not_supported")
                    .put("error_description", "Use POST /mcp Streamable HTTP JSON-RPC requests."),
                linkedMapOf("Allow" to "POST, DELETE, OPTIONS")
            ) to activeProto
        }

        // POST /mcp
        val fallbackProto = negotiatedHeaderProto ?: DEFAULT_PROTOCOL_VERSION
        val ct = req.header("content-type")?.lowercase(Locale.ROOT).orEmpty()
        if (ct.isNotEmpty() && !ct.contains("application/json")) {
            return McpHttpResponse.json(415, JSONObject().put("error", "unsupported_media_type")) to fallbackProto
        }
        if (req.body.size > MAX_MCP_REQUEST_BYTES) {
            return McpHttpResponse.json(413, JSONObject().put("error", "payload_too_large")) to fallbackProto
        }

        val rpcReq = try {
            JSONObject(String(req.body, StandardCharsets.UTF_8))
        } catch (_: Exception) {
            return jsonRpcErrorResponse(400, JSONObject.NULL, -32700, "Parse error: invalid JSON.") to fallbackProto
        }

        val rpcId = rpcReq.opt("id")
        val rpcMethod = rpcReq.optString("method", "").trim()
        if (rpcReq.optString("jsonrpc") != "2.0" || rpcMethod.isEmpty()) {
            return jsonRpcErrorResponse(400, rpcId ?: JSONObject.NULL, -32600, "Invalid JSON-RPC 2.0 Request.") to fallbackProto
        }
        val params = rpcReq.optJSONObject("params") ?: JSONObject()

        var verifiedSession: McpSession? = null
        if (rpcMethod != "initialize" && !incomingSessionId.isNullOrEmpty()) {
            val (sess, recStatus) = resolveVerifiedSession(incomingSessionId, authRes, expectedResource)
            if (sess == null) {
                return if (recStatus == McpSessionRecoveryStatus.FORBIDDEN_MISMATCH_OR_FORGED) {
                    jsonRpcErrorResponse(403, rpcId ?: JSONObject.NULL, -32003, "Mcp-Session-Id belongs to a different client, resource, or token grant.") to fallbackProto
                } else {
                    jsonRpcErrorResponse(404, rpcId ?: JSONObject.NULL, -32001, "Unknown or expired Mcp-Session-Id.") to fallbackProto
                }
            }
            verifiedSession = sess
        }

        val activeProto = negotiatedHeaderProto ?: verifiedSession?.protocolVersion ?: DEFAULT_PROTOCOL_VERSION

        val isNotificationNoId = !rpcReq.has("id") || rpcId == null || rpcId == JSONObject.NULL
        val responseTriple: Triple<McpHttpResponse, String?, String> = when {
            rpcMethod == "initialize" -> {
                val (initResp, newSid, initProto) = handleInitialize(rpcId, params, authRes, expectedResource)
                Triple(initResp, newSid, negotiatedHeaderProto ?: initProto)
            }
            rpcMethod == "notifications/initialized" || (isNotificationNoId && rpcMethod.startsWith("notifications/")) -> {
                Triple(
                    McpHttpResponse(
                        status = 204,
                        headers = linkedMapOf("Cache-Control" to "no-store"),
                        body = ByteArray(0)
                    ),
                    incomingSessionId,
                    activeProto
                )
            }
            rpcMethod == "ping" -> {
                Triple(jsonRpcResultResponse(rpcId, JSONObject()), incomingSessionId, activeProto)
            }
            rpcMethod == "tools/list" -> {
                val listObj = buildFilteredToolsList(authRes)
                Triple(jsonRpcResultResponse(rpcId, listObj), incomingSessionId, activeProto)
            }
            rpcMethod == "resources/list" -> {
                val resList = JSONObject().put(
                    "resources",
                    JSONArray()
                        .put(
                            JSONObject()
                                .put("uri", TOPOLOGY_RESOURCE_URI)
                                .put("name", "SNOW Mesh Topology")
                                .put("description", "Live read-only view of this device and reachable same-network SNOW peers (redacted).")
                                .put("mimeType", "application/json")
                        )
                        .put(
                            JSONObject()
                                .put("uri", CLIPBOARD_RECENT_RESOURCE_URI)
                                .put("name", "SNOW Recent Clipboard Buffer")
                                .put("description", "Up to 15 recent metadata-only entries from the SNOW shared clipboard ring buffer (raw text omitted).")
                                .put("mimeType", "application/json")
                        )
                        .put(
                            JSONObject()
                                .put("uri", WORKFLOWS_CATALOG_RESOURCE_URI)
                                .put("name", "SNOW Workflows Catalog")
                                .put("description", "Available preset and custom declarative multi-step workflows (secret-redacted).")
                                .put("mimeType", "application/json")
                        )
                )
                Triple(jsonRpcResultResponse(rpcId, resList), incomingSessionId, activeProto)
            }
            rpcMethod == "resources/read" -> Triple(handleResourcesRead(rpcId, params), incomingSessionId, activeProto)
            rpcMethod == "tools/call" -> Triple(handleToolsCall(rpcId, params, authRes), incomingSessionId, activeProto)
            else -> Triple(jsonRpcErrorResponse(200, rpcId ?: JSONObject.NULL, -32601, "Method not found: $rpcMethod"), incomingSessionId, activeProto)
        }

        val baseResp = responseTriple.first
        val outProto = responseTriple.third
        if (baseResp.body.size > MAX_MCP_RESPONSE_BYTES) {
            return jsonRpcErrorResponse(413, rpcId ?: JSONObject.NULL, -32603, "MCP response exceeded 512 KiB size cap.") to outProto
        }
        val sessIdHeader = responseTriple.second
        if (sessIdHeader.isNullOrEmpty()) return baseResp to outProto
        val mergedHeaders = LinkedHashMap(baseResp.headers).apply {
            put("Mcp-Session-Id", sessIdHeader)
        }
        return McpHttpResponse(status = baseResp.status, headers = mergedHeaders, body = baseResp.body) to outProto
    }

    private fun handleInitialize(
        rpcId: Any?,
        params: JSONObject,
        authRes: TokenValidationResult,
        expectedResource: String
    ): Triple<McpHttpResponse, String?, String> {
        val requestedVer = params.optString("protocolVersion", DEFAULT_PROTOCOL_VERSION).trim()
        val negotiated = negotiateProtocolVersion(requestedVer) ?: DEFAULT_PROTOCOL_VERSION
        val now = clockMs()
        pruneSessions(now)
        val persisted = oauthManager.createMcpSession(
            clientId = authRes.clientId!!,
            familyId = authRes.familyId!!,
            resource = expectedResource,
            protocolVersion = negotiated,
            ttlMs = SESSION_TTL_MS
        ) ?: return Triple(
            jsonRpcErrorResponse(503, rpcId ?: JSONObject.NULL, -32603, "Unable to initialize secure MCP session."),
            null,
            negotiated
        )
        val newSessionId = persisted.sessionId
        sessions[newSessionId] = McpSession(
            sessionId = newSessionId,
            clientId = persisted.clientId,
            familyId = persisted.familyId,
            resource = persisted.resource,
            protocolVersion = negotiated,
            createdAtMs = persisted.createdAtMs,
            lastSeenMs = persisted.lastSeenMs
        )
        onActiveSessionsChanged?.invoke(true)
        val result = JSONObject()
            .put("protocolVersion", negotiated)
            .put(
                "capabilities",
                JSONObject()
                    .put("tools", JSONObject().put("listChanged", true))
                    .put("resources", JSONObject().put("listChanged", false))
            )
            .put(
                "serverInfo",
                JSONObject()
                    .put("name", "SNOW Android Native MCP")
                    .put("version", "7.1.3")
                    .put("device_snow_id", localSnowIdProvider())
            )
        return Triple(jsonRpcResultResponse(rpcId, result), newSessionId, negotiated)
    }

    private fun buildFilteredToolsList(authRes: TokenValidationResult): JSONObject {
        val peers = peerDirectoryProvider()
        val hasOnlineWindows = peers.any { it.isOnline && it.deviceType.equals("windows", ignoreCase = true) }
        val arr = JSONArray()

        for (spec in localTools) {
            if (spec.requiredScope !in authRes.scopes) continue
            if (spec.targetKind == "android" && !localCapabilityDispatcher.isActionAllowedByProfile(spec.wireAction)) {
                continue
            }
            if (spec.targetKind == "windows" && !hasOnlineWindows) {
                continue
            }
            arr.put(
                JSONObject()
                    .put("name", spec.name)
                    .put("description", spec.description)
                    .put("inputSchema", spec.schemaJson)
                    .put(
                        "annotations",
                        JSONObject()
                            .put("readOnlyHint", spec.readOnlyHint)
                            .put("destructiveHint", spec.destructiveHint)
                    )
            )
        }
        return JSONObject().put("tools", arr)
    }

    private suspend fun handleResourcesRead(rpcId: Any?, params: JSONObject): McpHttpResponse {
        val uri = params.optString("uri", "").trim()
        val payloadObj: JSONObject = when (uri) {
            TOPOLOGY_RESOURCE_URI -> buildRedactedTopologyJson()
            CLIPBOARD_RECENT_RESOURCE_URI -> buildClipboardRecentResourceJson()
            WORKFLOWS_CATALOG_RESOURCE_URI -> buildWorkflowsCatalogResourceJson()
            else -> return jsonRpcErrorResponse(200, rpcId ?: JSONObject.NULL, -32602, "Unknown resource URI: $uri")
        }
        val contentArr = JSONArray().put(
            JSONObject()
                .put("uri", uri)
                .put("mimeType", "application/json")
                .put("text", payloadObj.toString())
        )
        return jsonRpcResultResponse(rpcId, JSONObject().put("contents", contentArr))
    }

    private suspend fun buildClipboardRecentResourceJson(): JSONObject {
        val cbHandler = localClipboardBufferHandler
        if (cbHandler == null) {
            return mapToJsonObject(
                mapOf(
                    "status" to "success",
                    "metadata_only" to true,
                    "count" to 0,
                    "items" to emptyList<Any>(),
                    "storage_mode" to "unavailable"
                )
            )
        }
        val (cbRes, _) = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
            cbHandler.invoke("clipboard_buffer_list", mapOf("limit" to 15))
        } ?: (null to "timeout")
        val rawItems = (cbRes?.get("items") as? List<*>) ?: emptyList<Any?>()
        val metaKeys = listOf(
            "item_id", "type", "source_device", "size_bytes", "timestamp",
            "is_pinned", "event_id", "seq", "origin_device_id", "sha256", "mime_type"
        )
        val metadataItems = rawItems.take(15).mapNotNull { entry ->
            val m = entry as? Map<*, *> ?: return@mapNotNull null
            LinkedHashMap<String, Any?>().apply {
                for (key in metaKeys) {
                    if (m.containsKey(key)) put(key, m[key])
                }
            }
        }
        return mapToJsonObject(
            mapOf(
                "status" to "success",
                "metadata_only" to true,
                "count" to metadataItems.size,
                "items" to metadataItems,
                "device_id" to (cbRes?.get("device_id") ?: localDeviceIdProvider())
            )
        )
    }

    private fun buildWorkflowsCatalogResourceJson(): JSONObject {
        val catalog = localCapabilityDispatcher.workflowEngine.listWorkflows()
        @Suppress("UNCHECKED_CAST")
        val redacted = redactResourceSecrets(catalog) as? Map<String, Any?> ?: emptyMap()
        return mapToJsonObject(redacted)
    }

    private fun redactResourceSecrets(value: Any?): Any? = when (value) {
        is Map<*, *> -> {
            val out = LinkedHashMap<String, Any?>()
            for ((k, v) in value) {
                val keyStr = k?.toString() ?: continue
                val low = keyStr.lowercase(Locale.ROOT)
                if (low in BLOCKED_CROSS_NETWORK_FIELDS ||
                    low.contains("password") ||
                    low.contains("secret") ||
                    low.contains("token") ||
                    low.contains("api_key") ||
                    low.contains("private_key")
                ) {
                    out[keyStr] = "[REDACTED]"
                } else {
                    out[keyStr] = redactResourceSecrets(v)
                }
            }
            out
        }
        is List<*> -> value.map { redactResourceSecrets(it) }
        else -> value
    }

    private suspend fun handleToolsCall(
        rpcId: Any?,
        params: JSONObject,
        authRes: TokenValidationResult
    ): McpHttpResponse {
        val toolName = params.optString("name", "").trim()
        val argsObj = params.optJSONObject("arguments") ?: JSONObject()
        val argsMap = jsonObjectToMap(argsObj).toMutableMap()

        // Strip caller authority spoofing attempts
        argsMap.remove("principal")
        argsMap.remove("trust_tier")
        argsMap.remove("execution_principal")
        argsMap.remove("origin_device_id")
        argsMap.remove("origin_snow_id")

        if (toolName == "snow_mesh_peers") {
            val topo = buildRedactedTopologyJson()
            recordAudit(authRes.clientId!!, "snow_mesh_peers", localDeviceIdProvider(), "SUCCESS")
            return toolSuccessResult(rpcId, topo)
        }

        if (toolName == "snow_mesh_health_summary") {
            val summary = buildRedactedMeshHealthJson()
            recordAudit(authRes.clientId!!, "snow_mesh_health_summary", localDeviceIdProvider(), "SUCCESS")
            return toolSuccessResult(rpcId, summary)
        }

        val spec = localTools.firstOrNull { it.name == toolName }
            ?: return jsonRpcErrorResponse(200, rpcId ?: JSONObject.NULL, -32601, "Unknown MCP tool '$toolName'.")

        // Independent re-validation: OAuth scope check
        if (spec.requiredScope !in authRes.scopes) {
            recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INSUFFICIENT_SCOPE")
            val (issuer, _, _) = oauthManager.resolveIssuerAndResource()
            return McpHttpResponse.json(
                403,
                JSONObject()
                    .put("error", "insufficient_scope")
                    .put("error_description", "Bearer token lacks required scope '${spec.requiredScope}' for '$toolName'."),
                mapOf("WWW-Authenticate" to "Bearer error=\"insufficient_scope\", scope=\"${spec.requiredScope}\", resource_metadata=\"$issuer/.well-known/oauth-protected-resource\"")
            )
        }

        // Tool-specific argument validation before approval/routing
        when (toolName) {
            "snow_android_open_url", "snow_web_open" -> {
                val rawUrl = (argsMap["url"] as? String)?.trim().orEmpty()
                val validUrl = validateHttpOrHttpsUrl(rawUrl)
                    ?: run {
                        recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_URL")
                        return toolErrorResult(
                            rpcId = rpcId,
                            status = "INVALID_URL",
                            error = "URL must use http:// or https:// with a valid host (dangerous schemes like file://, intent://, javascript: are blocked)."
                        )
                    }
                argsMap["url"] = validUrl
            }
            "snow_youtube_play" -> {
                val rawUrl = (argsMap["url"] as? String)?.trim().orEmpty()
                val rawQuery = (argsMap["query"] as? String)?.trim().orEmpty()
                val resolvedUrl = resolveYouTubeUrl(rawUrl, rawQuery)
                    ?: run {
                        recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                        return toolErrorResult(
                            rpcId = rpcId,
                            status = "INVALID_PAYLOAD",
                            error = "Provide a valid youtube.com/youtu.be HTTPS URL or a non-empty search query."
                        )
                    }
                argsMap["url"] = resolvedUrl
            }
            "snow_windows_brightness_set" -> {
                val lvl = (argsMap["level"] as? Number)?.toInt()
                if (lvl == null || lvl !in 0..100) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                    return toolErrorResult(rpcId, "INVALID_PAYLOAD", "Brightness level must be an integer between 0 and 100.")
                }
            }
            "snow_windows_power_action" -> {
                val act = (argsMap["action"] as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
                if (act !in setOf("sleep", "hibernate", "restart", "shutdown")) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                    return toolErrorResult(
                        rpcId = rpcId,
                        status = "INVALID_PAYLOAD",
                        error = "Power action '$act' is not allowlisted. Allowed: sleep, hibernate, restart, shutdown."
                    )
                }
                argsMap["action"] = act
                val rawDelay = (argsMap["delay_seconds"] as? Number)?.toInt() ?: 5
                argsMap["delay_seconds"] = rawDelay.coerceIn(0, 300)
            }
            "snow_workflow_manage" -> {
                val act = (argsMap["action"] as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty().ifBlank { "list" }
                if (act !in setOf("create", "list", "update", "delete", "run", "status", "cancel")) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                    return toolErrorResult(
                        rpcId = rpcId,
                        status = "INVALID_PAYLOAD",
                        error = "Workflow action '$act' is unsupported. Allowed: create, list, update, delete, run, status, cancel."
                    )
                }
                argsMap["action"] = act
                if (act in setOf("create", "update", "delete", "run", "cancel") && "snow:write" !in authRes.scopes && "snow:execute" !in authRes.scopes) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INSUFFICIENT_SCOPE")
                    return toolErrorResult(rpcId, "PERMISSION_DENIED", "OAuth scope 'snow:write' or 'snow:execute' is required for workflow '$act'.")
                }
            }
            "snow_smart_files" -> {
                val act = (argsMap["action"] as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
                if (act !in setOf("search_all_devices", "find_duplicates", "organize_preview", "organize_apply", "zip", "unzip", "metadata")) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                    return toolErrorResult(
                        rpcId = rpcId,
                        status = "INVALID_PAYLOAD",
                        error = "Smart files action '$act' is unsupported. Allowed: search_all_devices, find_duplicates, organize_preview, organize_apply, zip, unzip, metadata."
                    )
                }
                argsMap["action"] = act
                if (act in setOf("organize_apply", "zip", "unzip") && "snow:write" !in authRes.scopes) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INSUFFICIENT_SCOPE")
                    return toolErrorResult(rpcId, "PERMISSION_DENIED", "OAuth scope 'snow:write' is required for smart_files '$act'.")
                }
            }
            "snow_clipboard_search" -> {
                val act = (argsMap["action"] as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty().ifBlank { "search" }
                if (act !in setOf("search", "pin", "unpin", "broadcast")) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                    return toolErrorResult(
                        rpcId = rpcId,
                        status = "INVALID_PAYLOAD",
                        error = "Clipboard search action '$act' is unsupported. Allowed: search, pin, unpin, broadcast."
                    )
                }
                argsMap["action"] = act
                if (act in setOf("pin", "unpin", "broadcast") && "snow:write" !in authRes.scopes) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INSUFFICIENT_SCOPE")
                    return toolErrorResult(rpcId, "PERMISSION_DENIED", "OAuth scope 'snow:write' is required for clipboard_search '$act'.")
                }
            }
            "snow_android_notification_reply" -> {
                val replyKey = (argsMap["key"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    ?: (argsMap["notification_key"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    ?: ""
                val replyTxt = (argsMap["text"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    ?: (argsMap["reply_text"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    ?: ""
                if (replyKey.isEmpty() || replyTxt.isEmpty()) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                    return toolErrorResult(rpcId, "INVALID_PAYLOAD", "Both notification 'key'/'notification_key' and 'text'/'reply_text' are required.")
                }
                argsMap["key"] = replyKey
                argsMap["text"] = replyTxt
            }
            "snow_system_volume_set" -> {
                val lvl = (argsMap["level"] as? Number)?.toInt()
                if (lvl == null || lvl !in 0..100) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                    return toolErrorResult(rpcId, "INVALID_PAYLOAD", "Volume 'level' must be an integer between 0 and 100.")
                }
            }
            "snow_android_notify" -> {
                val title = (argsMap["title"] as? String)?.trim().orEmpty()
                val msg = (argsMap["message"] as? String)?.trim().orEmpty()
                if (title.isEmpty() || msg.isEmpty()) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                    return toolErrorResult(rpcId, "INVALID_PAYLOAD", "Both 'title' and 'message' are required for snow_android_notify.")
                }
                val rawUrl = (argsMap["url"] as? String)?.trim().orEmpty()
                if (rawUrl.isNotEmpty()) {
                    val validUrl = validateHttpOrHttpsUrl(rawUrl)
                        ?: run {
                            recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_URL")
                            return toolErrorResult(rpcId, "INVALID_URL", "Optional 'url' must use http:// or https:// with a valid host.")
                        }
                    argsMap["url"] = validUrl
                }
            }
            "snow_android_device_controls" -> {
                val act = ((argsMap["action"] as? String) ?: "status").trim().lowercase(Locale.ROOT)
                if (act !in setOf("status", "set_volume", "set_ringer_mode", "set_dnd", "wake_alert")) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                    return toolErrorResult(rpcId, "INVALID_PAYLOAD", "action must be status, set_volume, set_ringer_mode, set_dnd, or wake_alert.")
                }
                argsMap["action"] = act
                if (act != "status" && "snow:write" !in authRes.scopes && "snow:execute" !in authRes.scopes) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INSUFFICIENT_SCOPE")
                    return toolErrorResult(rpcId, "PERMISSION_DENIED", "OAuth scope 'snow:write' or 'snow:execute' is required for device control '$act'.")
                }
                if (act == "set_volume") {
                    val lvl = (argsMap["level"] as? Number)?.toInt()
                    val strm = ((argsMap["stream"] as? String) ?: "media").trim().lowercase(Locale.ROOT)
                    if (lvl == null || lvl !in 0..100) {
                        recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                        return toolErrorResult(rpcId, "INVALID_PAYLOAD", "'level' must be integer 0..100.")
                    }
                    if (strm !in setOf("media", "music", "ring", "alarm", "notification")) {
                        recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                        return toolErrorResult(rpcId, "INVALID_PAYLOAD", "'stream' must be media, ring, alarm, or notification.")
                    }
                } else if (act == "set_ringer_mode") {
                    val mode = ((argsMap["ringer_mode"] as? String) ?: (argsMap["mode"] as? String) ?: "")
                        .trim().lowercase(Locale.ROOT)
                    if (mode !in setOf("normal", "vibrate", "silent")) {
                        recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                        return toolErrorResult(rpcId, "INVALID_PAYLOAD", "'ringer_mode' must be normal, vibrate, or silent.")
                    }
                    argsMap["ringer_mode"] = mode
                } else if (act == "set_dnd") {
                    if (argsMap["enabled"] !is Boolean) {
                        recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                        return toolErrorResult(rpcId, "INVALID_PAYLOAD", "Boolean 'enabled' is required for set_dnd.")
                    }
                }
            }
            "snow_workflow_run" -> {
                if (argsMap["params"] == null && argsMap["arguments"] is Map<*, *>) {
                    argsMap["params"] = argsMap["arguments"]
                }
                argsMap["action"] = "run"
                val wfId = (argsMap["workflow_id"] as? String)?.trim().orEmpty()
                val runId = (argsMap["run_id"] as? String)?.trim().orEmpty()
                if (wfId.isEmpty() && runId.isEmpty()) {
                    recordAudit(authRes.clientId!!, toolName, localDeviceIdProvider(), "INVALID_PAYLOAD")
                    return toolErrorResult(rpcId, "INVALID_PAYLOAD", "'workflow_id' or 'run_id' is required for snow_workflow_run.")
                }
            }
        }

        // Resolve target cleanly (never silently fall back to another device)
        val requestedTarget = (argsMap["device_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
            ?: (argsMap["target_device_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
            ?: (argsMap["target_device"] as? String)?.trim()?.takeIf { it.isNotEmpty() }

        if (toolName == "snow_list_devices") {
            return executeListDevices(rpcId, authRes)
        }
        if (toolName == "snow_mesh_topology") {
            val topo = buildRedactedTopologyJson()
            recordAudit(authRes.clientId!!, "snow_mesh_topology", localDeviceIdProvider(), "SUCCESS")
            return toolSuccessResult(rpcId, topo)
        }
        if (toolName == "snow_device_storage_summary") {
            return executeDeviceStorageSummary(rpcId, spec, requestedTarget, argsMap, authRes)
        }
        if (toolName == "snow_connection_diagnostics") {
            return executeConnectionDiagnostics(rpcId, spec, requestedTarget, argsMap, authRes)
        }
        if (toolName == "snow_smart_files" && (argsMap["action"] as? String) == "search_all_devices") {
            return executeSmartFilesSearchAllDevices(rpcId, spec, requestedTarget, argsMap, authRes)
        }
        if (toolName == "snow_workflow_manage" || toolName == "snow_workflow_run") {
            val routeTarget = (argsMap["device_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                ?: (argsMap["target_device_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
            return executeWorkflowManage(rpcId, spec, routeTarget, argsMap, authRes)
        }
        if (toolName == "snow_transfer_file") {
            return executeTransferFile(rpcId, spec, requestedTarget, argsMap, authRes)
        }
        if (toolName == "snow_sync_clipboard") {
            return executeSyncClipboard(rpcId, spec, requestedTarget, argsMap, authRes)
        }

        val platformArg = (argsMap["target"] as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val localId = localDeviceIdProvider().trim()
        val localSnow = localSnowIdProvider().trim().uppercase(Locale.ROOT)
        fun isExplicitLocalTarget(candidate: String?): Boolean = candidate != null && (
            candidate.equals(localId, ignoreCase = true) ||
                candidate.equals(localSnow, ignoreCase = true)
            )
        val isTargetingLocal = when {
            spec.targetKind == "windows" -> false
            toolName in setOf("snow_media_control", "snow_web_open", "snow_youtube_play", "snow_system_volume_set", "snow_share_link") -> {
                when (platformArg) {
                    "windows", "desktop", "pc" -> false
                    "android", "phone" -> requestedTarget == null || isExplicitLocalTarget(requestedTarget)
                    else -> requestedTarget == null || isExplicitLocalTarget(requestedTarget)
                }
            }
            toolName.startsWith("snow_clipboard_buffer_") || toolName == "snow_clipboard_search" -> {
                val explicitLocal = isExplicitLocalTarget(requestedTarget)
                val hasWindowsPeer = peerDirectoryProvider().any { it.isOnline && it.deviceType.equals("windows", ignoreCase = true) }
                explicitLocal || (!hasWindowsPeer && requestedTarget == null)
            }
            toolName == "snow_smart_files" -> {
                requestedTarget == null || isExplicitLocalTarget(requestedTarget)
            }
            else -> {
                requestedTarget == null || isExplicitLocalTarget(requestedTarget)
            }
        }

        if (isTargetingLocal) {
            return executeLocalAndroidTool(rpcId, spec, argsMap, authRes)
        }

        return executeRemotePeerTool(rpcId, spec, requestedTarget, argsMap, authRes)
    }

    private fun checkOwnerApprovalGate(
        rpcId: Any?,
        spec: ToolSpec,
        targetDeviceId: String,
        targetDisplayId: String,
        rawArgs: MutableMap<String, Any?>,
        authRes: TokenValidationResult
    ): McpHttpResponse? {
        val subAction = (rawArgs["action"] as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
        val dynamicRequiresApproval = spec.requiresApproval ||
            (spec.name == "snow_windows_hotkey" &&
                (rawArgs["shortcut"] as? String)?.trim()?.lowercase(Locale.ROOT) == "alt+f4") ||
            (spec.name == "snow_smart_files" && subAction in setOf("organize_apply", "unzip")) ||
            (spec.name == "snow_clipboard_search" && subAction == "broadcast") ||
            (spec.name == "snow_android_device_controls" && subAction in setOf("set_dnd", "set_ringer_mode"))
        if (!dynamicRequiresApproval) return null

        val sanitizedParams = LinkedHashMap<String, Any?>()
        for ((k, v) in rawArgs) {
            if (k == "approval_id" || k in BLOCKED_CROSS_NETWORK_FIELDS) continue
            if (k == "content" || k == "text") {
                sanitizedParams[k] = "<${v?.toString()?.length ?: 0} chars>"
            } else {
                sanitizedParams[k] = v
            }
        }
        val paramsHash = AndroidOAuthManager.sha256Hex(canonicalJsonString(sanitizedParams))

        val approvalId = (rawArgs["approval_id"] as? String)?.trim().orEmpty()
        if (approvalId.isEmpty()) {
            val now = clockMs()
            val reqId = "mcp_appr_" + AndroidOAuthManager.randomToken(12)
            val rec = PendingApprovalRecord(
                requestId = reqId,
                clientId = authRes.clientId!!,
                clientName = authRes.clientName ?: "AI Client",
                toolName = spec.name,
                action = spec.wireAction,
                targetDeviceId = targetDisplayId,
                riskLevel = spec.riskLevel,
                reason = "${authRes.clientName ?: "AI Client"} requested '${spec.name}' on $targetDisplayId.",
                paramsHash = paramsHash,
                sanitizedSummary = sanitizedParams,
                createdAtMs = now,
                expiresAtMs = now + APPROVAL_TTL_MS
            )
            approvals[reqId] = rec
            val snap = rec.toSnapshot()
            onPendingToolApprovalsChanged?.invoke(listPendingToolApprovals())
            onToolApprovalNotification?.invoke(snap)
            recordAudit(authRes.clientId, spec.name, targetDeviceId, "APPROVAL_REQUIRED")
            return toolErrorResult(
                rpcId = rpcId,
                status = "APPROVAL_REQUIRED",
                error = "Action '${spec.name}' requires explicit owner approval.",
                extraData = mapOf(
                    "request_id" to reqId,
                    "approval_request_id" to reqId,
                    "next_action" to "Ask the owner to approve request '$reqId' in SNOW Web Dashboard or Android app, then retry this exact tool call with approval_id='$reqId'. Do not auto-retry."
                )
            )
        }

        val rec = approvals[approvalId]
        val now = clockMs()
        val ok = if (rec != null) {
            synchronized(rec) {
                val valid = rec.approved &&
                    !rec.rejected &&
                    !rec.consumed &&
                    now <= rec.expiresAtMs &&
                    rec.clientId == authRes.clientId &&
                    rec.action == spec.wireAction &&
                    rec.paramsHash == paramsHash
                if (valid) rec.consumed = true
                valid
            }
        } else false
        if (!ok) {
            recordAudit(authRes.clientId!!, spec.name, targetDeviceId, "APPROVAL_REJECTED")
            return toolErrorResult(
                rpcId = rpcId,
                status = "UNAUTHORIZED",
                error = "Invalid, expired, unapproved, or mismatched approval_id."
            )
        }
        return null
    }

    private suspend fun executeLocalAndroidTool(
        rpcId: Any?,
        spec: ToolSpec,
        rawArgs: MutableMap<String, Any?>,
        authRes: TokenValidationResult
    ): McpHttpResponse {
        val targetId = localDeviceIdProvider().trim()
        // Enforce 5-tier AI_MCP permission profile independently
        if (!localCapabilityDispatcher.isActionAllowedByProfile(spec.wireAction)) {
            recordAudit(authRes.clientId!!, spec.name, targetId, "PERMISSION_DENIED")
            return toolErrorResult(
                rpcId = rpcId,
                status = "PERMISSION_DENIED",
                error = "Tool '${spec.name}' is blocked by active Android permission profile '${localCapabilityDispatcher.activePermissionProfile}'."
            )
        }

        checkOwnerApprovalGate(
            rpcId = rpcId,
            spec = spec,
            targetDeviceId = targetId,
            targetDisplayId = localSnowIdProvider(),
            rawArgs = rawArgs,
            authRes = authRes
        )?.let { return it }

        // Re-check right before execution that client wasn't revoked and MCP is enabled
        if (!remoteMcpEnabledProvider()) {
            return toolErrorResult(rpcId, "SERVICE_DISABLED", "Android Remote MCP was disabled.")
        }

        val dispatched: Pair<Map<String, Any?>?, SnowError?>? = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
            val cbHandler = localClipboardBufferHandler
            if (cbHandler != null && spec.wireAction in setOf("clipboard_buffer_list", "clipboard_buffer_add", "clipboard_buffer_apply", "clipboard_search")) {
                val (cbMap, cbErr) = cbHandler.invoke(spec.wireAction, rawArgs)
                if (cbErr != null) {
                    val errStatus = cbErr.substringBefore(':').trim().takeIf {
                        it.matches(Regex("^[A-Z0-9_]{3,40}$"))
                    } ?: org.snow.protocol.ErrorCode.INVALID_PAYLOAD
                    Pair(null, SnowError(code = errStatus, message = cbErr))
                } else {
                    Pair(cbMap ?: mapOf("status" to "success", "success" to true), null)
                }
            } else if (localActionExecutor != null) {
                localActionExecutor.invoke(spec.wireAction, rawArgs)
            } else {
                localCapabilityDispatcher.dispatch(spec.wireAction, rawArgs)
            }
        }
        if (dispatched == null) {
            recordAudit(authRes.clientId!!, spec.name, targetId, "TIMEOUT")
            return toolErrorResult(rpcId, "TIMEOUT", "Android capability '${spec.name}' timed out after ${TOOL_TIMEOUT_MS}ms.")
        }

        val (resMap, err) = dispatched
        if (err != null) {
            val errStatus = err.message.substringBefore(':').trim().takeIf {
                it.matches(Regex("^[A-Z0-9_]{3,40}$"))
            } ?: err.code
            recordAudit(authRes.clientId!!, spec.name, targetId, errStatus)
            return toolErrorResult(rpcId, errStatus, err.message)
        }
        val outMap = resMap ?: emptyMap()
        val ok = outMap["status"] == "success" || outMap["success"] == true
        recordAudit(authRes.clientId!!, spec.name, targetId, if (ok) "SUCCESS" else (outMap["status"]?.toString() ?: "ERROR"))
        return if (ok) {
            toolSuccessResult(rpcId, mapToJsonObject(outMap))
        } else {
            toolErrorResult(
                rpcId = rpcId,
                status = (outMap["status"] ?: outMap["error"] ?: "ERROR").toString(),
                error = (outMap["error"] ?: outMap["message"] ?: "Capability failed.").toString(),
                extraData = outMap
            )
        }
    }

    private suspend fun executeRemotePeerTool(
        rpcId: Any?,
        spec: ToolSpec,
        requestedTarget: String?,
        rawArgs: MutableMap<String, Any?>,
        authRes: TokenValidationResult
    ): McpHttpResponse {
        val peers = peerDirectoryProvider()
        val resolvedPeer = if (requestedTarget != null) {
            peers.firstOrNull {
                it.deviceId.equals(requestedTarget, ignoreCase = true) ||
                    (it.snowId.isNotBlank() && it.snowId.equals(requestedTarget, ignoreCase = true))
            }
        } else {
            val winPeers = peers.filter { it.deviceType.equals("windows", ignoreCase = true) }
            val onlineWinPeers = winPeers.filter { it.isOnline }
            if (onlineWinPeers.size >= 2) {
                val candidates = onlineWinPeers.map { p ->
                    mapOf(
                        "device_id" to p.deviceId,
                        "snow_id" to p.snowId,
                        "device_name" to p.deviceName
                    )
                }
                recordAudit(authRes.clientId!!, spec.name, "ambiguous", "AMBIGUOUS_TARGET")
                return toolErrorResult(
                    rpcId = rpcId,
                    status = "AMBIGUOUS_TARGET",
                    error = "Multiple online Windows PCs (${onlineWinPeers.size}) connected. Specify 'device_id' (or SNOW ID) to select a target.",
                    extraData = mapOf("candidates" to candidates)
                )
            }
            onlineWinPeers.singleOrNull() ?: winPeers.singleOrNull()
        }

        if (resolvedPeer == null) {
            recordAudit(authRes.clientId!!, spec.name, requestedTarget ?: "unknown", "DEVICE_NOT_FOUND")
            return toolErrorResult(
                rpcId = rpcId,
                status = "DEVICE_NOT_FOUND",
                error = "Target device '${requestedTarget ?: "windows"}' is not paired on this network."
            )
        }

        val localNet = localNetworkIdProvider()?.trim()?.uppercase(Locale.ROOT).orEmpty()
        val peerNet = resolvedPeer.networkId.trim().uppercase(Locale.ROOT)
        if (resolvedPeer.isFederated || (localNet.isNotEmpty() && peerNet.isNotEmpty() && localNet != peerNet)) {
            if ("snow:mesh" !in authRes.scopes) {
                recordAudit(authRes.clientId!!, spec.name, resolvedPeer.deviceId, "CROSS_NETWORK_FORBIDDEN")
                return toolErrorResult(
                    rpcId = rpcId,
                    status = "PERMISSION_DENIED",
                    error = "Cross-network routing requires 'snow:mesh' OAuth scope and explicit federation."
                )
            }
        }

        if (!resolvedPeer.isOnline) {
            recordAudit(authRes.clientId!!, spec.name, resolvedPeer.deviceId, "DEVICE_OFFLINE")
            return toolErrorResult(
                rpcId = rpcId,
                status = "DEVICE_OFFLINE",
                error = "Target device '${resolvedPeer.deviceId}' is offline; SNOW will not silently route to another device."
            )
        }

        checkOwnerApprovalGate(
            rpcId = rpcId,
            spec = spec,
            targetDeviceId = resolvedPeer.deviceId,
            targetDisplayId = resolvedPeer.snowId.ifBlank { resolvedPeer.deviceId },
            rawArgs = rawArgs,
            authRes = authRes
        )?.let { return it }

        val forwarder = peerActionForwarder ?: run {
            recordAudit(authRes.clientId!!, spec.name, resolvedPeer.deviceId, "ROUTING_UNAVAILABLE")
            return toolErrorResult(
                rpcId = rpcId,
                status = "ROUTING_UNAVAILABLE",
                error = "Peer transport forwarder is unavailable."
            )
        }

        val forwardParams = LinkedHashMap<String, Any?>()
        for ((k, v) in rawArgs) {
            if (k in BLOCKED_CROSS_NETWORK_FIELDS) continue
            forwardParams[k] = v
        }

        val (peerResp, peerErr) = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
            forwarder.invoke(resolvedPeer.deviceId, spec.wireAction, forwardParams, authRes.clientId!!)
        } ?: (null to "Peer execution timed out.")

        if (peerErr != null || peerResp == null) {
            val status = when {
                peerErr?.contains("PERMISSION_DENIED", ignoreCase = true) == true ||
                    peerErr?.contains("UNAUTHORIZED", ignoreCase = true) == true -> "PERMISSION_DENIED"
                peerErr?.contains("OFFLINE", ignoreCase = true) == true ||
                    peerErr?.contains("UNREACHABLE", ignoreCase = true) == true -> "DEVICE_OFFLINE"
                else -> "PEER_EXECUTION_FAILED"
            }
            recordAudit(authRes.clientId!!, spec.name, resolvedPeer.deviceId, status)
            return toolErrorResult(rpcId, status, peerErr ?: "Peer request failed.")
        }

        val ok = peerResp["success"] == true || peerResp["status"] == "success"
        recordAudit(authRes.clientId!!, spec.name, resolvedPeer.deviceId, if (ok) "SUCCESS" else (peerResp["status"]?.toString() ?: "ERROR"))
        return if (ok) {
            toolSuccessResult(rpcId, mapToJsonObject(peerResp))
        } else {
            toolErrorResult(
                rpcId = rpcId,
                status = (peerResp["status"] ?: "ERROR").toString(),
                error = (peerResp["error"] ?: "Peer capability denied or failed.").toString(),
                extraData = peerResp
            )
        }
    }

    private fun validateHttpOrHttpsUrl(rawUrl: String): String? {
        val clean = rawUrl.trim()
        if (clean.isEmpty() || clean.length > 2048) return null
        val lower = clean.lowercase(Locale.ROOT)
        if (lower.startsWith("javascript:") || lower.startsWith("file:") || lower.startsWith("intent:") ||
            lower.startsWith("content:") || lower.startsWith("data:")
        ) {
            return null
        }
        return try {
            val uri = URI(clean)
            val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return null
            if (scheme !in setOf("http", "https")) return null
            if (uri.host.isNullOrBlank()) return null
            clean
        } catch (_: Exception) {
            null
        }
    }

    private fun resolveYouTubeUrl(rawUrl: String, rawQuery: String): String? {
        if (rawUrl.isNotBlank()) {
            val valid = validateHttpOrHttpsUrl(rawUrl) ?: return null
            val host = try { URI(valid).host?.lowercase(Locale.ROOT).orEmpty() } catch (_: Exception) { "" }
            if (host == "youtube.com" || host.endsWith(".youtube.com") || host == "youtu.be") {
                return valid
            }
            return null
        }
        if (rawQuery.isNotBlank()) {
            return "https://www.youtube.com/results?search_query=${URLEncoder.encode(rawQuery, "UTF-8")}"
        }
        return null
    }

    private fun computeLocalAndroidStorageSummary(): JSONObject {
        val path = try {
            Environment.getDataDirectory()?.absolutePath ?: "/"
        } catch (_: Exception) {
            "/"
        }
        val (totalBytes, freeBytes) = try {
            val stat = StatFs(path)
            stat.totalBytes to stat.availableBytes
        } catch (_: Exception) {
            val rootFile = File(path)
            rootFile.totalSpace to rootFile.usableSpace
        }
        val usedBytes = (totalBytes - freeBytes).coerceAtLeast(0L)
        return JSONObject()
            .put("device_id", localDeviceIdProvider())
            .put("snow_id", localSnowIdProvider())
            .put("device_name", localDeviceNameProvider())
            .put("platform", "android")
            .put("mount_path", path)
            .put("total_bytes", totalBytes)
            .put("free_bytes", freeBytes)
            .put("used_bytes", usedBytes)
    }

    private suspend fun executeDeviceStorageSummary(
        rpcId: Any?,
        spec: ToolSpec,
        requestedTarget: String?,
        argsMap: MutableMap<String, Any?>,
        authRes: TokenValidationResult
    ): McpHttpResponse {
        val localId = localDeviceIdProvider().trim()
        val localSnow = localSnowIdProvider().trim().uppercase(Locale.ROOT)
        val localWanted = requestedTarget == null ||
            requestedTarget.equals(localId, ignoreCase = true) ||
            requestedTarget.equals(localSnow, ignoreCase = true)
        if (localWanted && !localCapabilityDispatcher.isActionAllowedByProfile("android_device_info")) {
            recordAudit(authRes.clientId!!, spec.name, localId, "PERMISSION_DENIED")
            return toolErrorResult(
                rpcId = rpcId,
                status = "PERMISSION_DENIED",
                error = "Storage summary is blocked by active Android permission profile '${localCapabilityDispatcher.activePermissionProfile}'."
            )
        }
        if (requestedTarget != null && !localWanted) {
            return executeRemotePeerTool(rpcId, spec, requestedTarget, argsMap, authRes)
        }
        val resultObj = JSONObject()
            .put("status", "success")
            .put("local_android", computeLocalAndroidStorageSummary())
        val onlineWin = peerDirectoryProvider().firstOrNull { it.isOnline && it.deviceType.equals("windows", ignoreCase = true) }
        val forwarder = peerActionForwarder
        if (onlineWin != null && forwarder != null) {
            val (peerResp, _) = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
                forwarder.invoke(onlineWin.deviceId, "device_storage_summary", emptyMap(), authRes.clientId!!)
            } ?: (null to "timeout")
            if (peerResp != null) {
                resultObj.put("peer_storage", mapToJsonObject(peerResp))
            }
        }
        recordAudit(authRes.clientId!!, spec.name, localId, "SUCCESS")
        return toolSuccessResult(rpcId, resultObj)
    }

    private suspend fun executeConnectionDiagnostics(
        rpcId: Any?,
        spec: ToolSpec,
        requestedTarget: String?,
        argsMap: MutableMap<String, Any?>,
        authRes: TokenValidationResult
    ): McpHttpResponse {
        val localId = localDeviceIdProvider().trim()
        val localSnow = localSnowIdProvider().trim().uppercase(Locale.ROOT)
        val localWanted = requestedTarget == null ||
            requestedTarget.equals(localId, ignoreCase = true) ||
            requestedTarget.equals(localSnow, ignoreCase = true)
        if (requestedTarget != null && !localWanted) {
            return executeRemotePeerTool(rpcId, spec, requestedTarget, argsMap, authRes)
        }
        val peers = peerDirectoryProvider()
        val onlineWin = peers.firstOrNull { it.isOnline && it.deviceType.equals("windows", ignoreCase = true) }
        val health = buildRedactedMeshHealthJson()
        val recs = JSONArray()
        if (peers.none { it.isOnline }) {
            recs.put("No peers currently online; verify Wi-Fi LAN, USB ADB, or Render Hub relay connectivity.")
        } else {
            recs.put("Active mesh transport detected; peer routing ready.")
        }
        val resultObj = JSONObject()
            .put("status", "success")
            .put("success", true)
            .put("local_device", JSONObject()
                .put("device_id", localId)
                .put("snow_id", localSnowIdProvider())
                .put("device_name", localDeviceNameProvider())
                .put("network_id", localNetworkIdProvider() ?: JSONObject.NULL)
                .put("permission_profile", localCapabilityDispatcher.activePermissionProfile)
                .put("remote_mcp_enabled", remoteMcpEnabledProvider()))
            .put("mesh_health", health)
            .put("recommendations", recs)
        val forwarder = peerActionForwarder
        if (onlineWin != null && forwarder != null) {
            val (peerResp, _) = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
                forwarder.invoke(onlineWin.deviceId, "connection_diagnostics", emptyMap(), authRes.clientId!!)
            } ?: (null to "timeout")
            if (peerResp != null) {
                val filteredPeer = peerResp.filterKeys { it.lowercase(Locale.ROOT) !in BLOCKED_CROSS_NETWORK_FIELDS }
                resultObj.put("peer_windows_diagnostics", mapToJsonObject(filteredPeer))
            }
        }
        recordAudit(authRes.clientId!!, spec.name, localId, "SUCCESS")
        return toolSuccessResult(rpcId, resultObj)
    }

    private suspend fun executeSmartFilesSearchAllDevices(
        rpcId: Any?,
        spec: ToolSpec,
        requestedTarget: String?,
        argsMap: MutableMap<String, Any?>,
        authRes: TokenValidationResult
    ): McpHttpResponse {
        val query = (argsMap["query"] as? String)?.trim().orEmpty()
        if (query.isEmpty()) {
            recordAudit(authRes.clientId!!, spec.name, localDeviceIdProvider(), "INVALID_PAYLOAD")
            return toolErrorResult(rpcId, "INVALID_PAYLOAD", "'query' is required for search_all_devices.")
        }
        val limit = ((argsMap["limit"] as? Number)?.toInt() ?: 25).coerceIn(1, 100)
        val localId = localDeviceIdProvider().trim()
        val localSnow = localSnowIdProvider().trim().uppercase(Locale.ROOT)
        val localWanted = requestedTarget == null ||
            requestedTarget.equals(localId, ignoreCase = true) ||
            requestedTarget.equals(localSnow, ignoreCase = true)

        if (!localWanted && requestedTarget != null) {
            return executeRemotePeerTool(rpcId, spec, requestedTarget, argsMap, authRes)
        }

        val combined = JSONArray()
        val peerResults = JSONArray()
        val searchedDevices = JSONArray().put(localId)
        val localMatches = JSONArray()

        if (localCapabilityDispatcher.isActionAllowedByProfile("android_file_search")) {
            val localRes = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
                val searchArgs = mapOf("query" to query, "limit" to limit, "max_results" to limit)
                if (localActionExecutor != null) {
                    localActionExecutor.invoke("android_file_search", searchArgs)
                } else {
                    localCapabilityDispatcher.dispatch("android_file_search", searchArgs)
                }
            }
            val matchesAny = localRes?.first?.get("matches") as? List<*> ?: localRes?.first?.get("files") as? List<*>
            matchesAny?.forEach { entry ->
                if (entry is Map<*, *>) {
                    @Suppress("UNCHECKED_CAST")
                    val m = LinkedHashMap<String, Any?>(entry as Map<String, Any?>)
                    m["device_id"] = localId
                    m["platform"] = "android"
                    val obj = mapToJsonObject(m)
                    localMatches.put(obj)
                    combined.put(obj)
                }
            }
        }

        val includePeers = (argsMap["include_peers"] as? Boolean) ?: true
        val forwarder = peerActionForwarder
        if (includePeers && forwarder != null) {
            val targetPeers = peerDirectoryProvider().filter { it.isOnline && !it.isFederated }
            val fanOutResults = coroutineScope {
                targetPeers.map { peer ->
                    async {
                        val peerAction = if (peer.deviceType.equals("windows", ignoreCase = true)) "windows_file_search" else "android_file_search"
                        val (pResp, pErr) = withTimeoutOrNull(6_000L) {
                            forwarder.invoke(peer.deviceId, peerAction, mapOf("query" to query, "limit" to limit, "max_results" to limit), authRes.clientId!!)
                        } ?: (null to "timeout")
                        Triple(peer, pResp, pErr)
                    }
                }.awaitAll()
            }
            for ((peer, pResp, pErr) in fanOutResults) {
                searchedDevices.put(peer.deviceId)
                val dataMap = (pResp?.get("data") as? Map<*, *>) ?: pResp
                val found = (dataMap?.get("matches") as? List<*>) ?: (dataMap?.get("files") as? List<*>) ?: emptyList<Any?>()
                for (item in found) {
                    if (item is Map<*, *>) {
                        @Suppress("UNCHECKED_CAST")
                        val enriched = LinkedHashMap<String, Any?>(item as Map<String, Any?>)
                        enriched["device_id"] = peer.deviceId
                        enriched["platform"] = peer.deviceType
                        combined.put(mapToJsonObject(enriched))
                    }
                }
                peerResults.put(
                    JSONObject()
                        .put("device_id", peer.deviceId)
                        .put("platform", peer.deviceType)
                        .put("success", pErr == null && pResp != null)
                        .put("match_count", found.size)
                        .put("error", pErr ?: JSONObject.NULL)
                )
            }
        }

        recordAudit(authRes.clientId!!, spec.name, localId, "SUCCESS")
        return toolSuccessResult(
            rpcId,
            JSONObject()
                .put("status", "success")
                .put("success", true)
                .put("action", "search_all_devices")
                .put("query", query)
                .put("local_matches", localMatches)
                .put("peer_results", peerResults)
                .put("matches", combined)
                .put("total_count", combined.length())
                .put("searched_devices", searchedDevices)
        )
    }

    private fun executeListDevices(
        rpcId: Any?,
        authRes: TokenValidationResult
    ): McpHttpResponse {
        val localId = localDeviceIdProvider().trim()
        val arr = JSONArray().put(
            JSONObject()
                .put("device_id", localId)
                .put("snow_id", localSnowIdProvider())
                .put("device_name", localDeviceNameProvider())
                .put("device_type", "android")
                .put("network_id", localNetworkIdProvider() ?: JSONObject.NULL)
                .put("is_online", true)
                .put("transport", "local")
                .put("is_self", true)
        )
        for (p in peerDirectoryProvider()) {
            arr.put(
                JSONObject()
                    .put("device_id", p.deviceId)
                    .put("snow_id", p.snowId)
                    .put("device_name", p.deviceName)
                    .put("device_type", p.deviceType)
                    .put("network_id", p.networkId)
                    .put("is_online", p.isOnline)
                    .put("transport", p.transport)
                    .put("is_federated", p.isFederated)
                    .put("is_self", false)
            )
        }
        recordAudit(authRes.clientId!!, "snow_list_devices", localId, "SUCCESS")
        return toolSuccessResult(
            rpcId,
            JSONObject()
                .put("status", "success")
                .put("success", true)
                .put("count", arr.length())
                .put("devices", arr)
        )
    }

    private suspend fun executeSyncClipboard(
        rpcId: Any?,
        spec: ToolSpec,
        requestedTarget: String?,
        argsMap: MutableMap<String, Any?>,
        authRes: TokenValidationResult
    ): McpHttpResponse {
        val localId = localDeviceIdProvider().trim()
        if (!localCapabilityDispatcher.isActionAllowedByProfile("sync_clipboard")) {
            recordAudit(authRes.clientId!!, spec.name, localId, "PERMISSION_DENIED")
            return toolErrorResult(
                rpcId = rpcId,
                status = "PERMISSION_DENIED",
                error = "Clipboard sync is blocked by active Android permission profile '${localCapabilityDispatcher.activePermissionProfile}'."
            )
        }
        val cbHandler = localClipboardBufferHandler
        if (cbHandler != null) {
            val (cbMap, cbErr) = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
                cbHandler.invoke("sync_clipboard", argsMap)
            } ?: (null to "TIMEOUT: Clipboard sync timed out.")
            if (cbErr != null || cbMap == null) {
                val errStatus = cbErr?.substringBefore(':')?.trim()?.takeIf { it.matches(Regex("^[A-Z0-9_]{3,40}$")) } ?: "ERROR"
                recordAudit(authRes.clientId!!, spec.name, localId, errStatus)
                return toolErrorResult(rpcId, errStatus, cbErr ?: "Clipboard sync failed.")
            }
            recordAudit(authRes.clientId!!, spec.name, localId, "SUCCESS")
            return toolSuccessResult(rpcId, mapToJsonObject(cbMap))
        }

        // Standalone fallback without repository ring buffer (used in isolated responder tests)
        var text = (argsMap["text"] as? String)?.takeIf { it.isNotBlank() }
        if (text == null && requestedTarget != null &&
            !requestedTarget.equals(localId, ignoreCase = true) &&
            !requestedTarget.equals(localSnowIdProvider(), ignoreCase = true)
        ) {
            val peer = peerDirectoryProvider().firstOrNull {
                it.deviceId.equals(requestedTarget, ignoreCase = true) ||
                    (it.snowId.isNotBlank() && it.snowId.equals(requestedTarget, ignoreCase = true))
            } ?: return toolErrorResult(rpcId, "DEVICE_NOT_FOUND", "Target peer '$requestedTarget' not found.")
            if (!peer.isOnline) return toolErrorResult(rpcId, "DEVICE_OFFLINE", "Target peer '${peer.deviceId}' is offline.")
            val pullAction = if (peer.deviceType.equals("windows", true)) "windows_clipboard_get" else "clipboard_pull"
            val forwarder = peerActionForwarder ?: return toolErrorResult(rpcId, "ROUTING_UNAVAILABLE", "Peer transport forwarder unavailable.")
            val (pResp, pErr) = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
                forwarder.invoke(peer.deviceId, pullAction, emptyMap(), authRes.clientId!!)
            } ?: (null to "timeout")
            if (pErr != null || pResp == null) {
                return toolErrorResult(rpcId, "PEER_EXECUTION_FAILED", pErr ?: "Failed pulling peer clipboard.")
            }
            text = (pResp["text"] as? String) ?: (pResp["clipboard_text"] as? String)
        }
        if (text == null) {
            val pulled = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
                if (localActionExecutor != null) {
                    localActionExecutor.invoke("clipboard_pull", emptyMap())
                } else {
                    localCapabilityDispatcher.dispatch("clipboard_pull", emptyMap())
                }
            }
            text = (pulled?.first?.get("text") as? String)?.takeIf { it.isNotBlank() }
        }
        if (text.isNullOrBlank()) {
            recordAudit(authRes.clientId!!, spec.name, localId, "INVALID_PAYLOAD")
            return toolErrorResult(rpcId, "INVALID_PAYLOAD", "Provide 'text' or ensure clipboard has text to synchronize.")
        }

        val pushRes = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
            val payload = mapOf("text" to text)
            if (localActionExecutor != null) {
                localActionExecutor.invoke("clipboard_push", payload)
            } else {
                localCapabilityDispatcher.dispatch("clipboard_push", payload)
            }
        }
        if (pushRes?.second != null) {
            val err = pushRes.second!!
            recordAudit(authRes.clientId!!, spec.name, localId, err.code)
            return toolErrorResult(rpcId, err.code, err.message)
        }

        var syncedPeers = 0
        val forwarder = peerActionForwarder
        if (forwarder != null) {
            val peers = peerDirectoryProvider().filter { p ->
                p.isOnline && !p.isFederated &&
                    (requestedTarget == null ||
                        requestedTarget.equals(localId, ignoreCase = true) ||
                        p.deviceId.equals(requestedTarget, ignoreCase = true) ||
                        (p.snowId.isNotBlank() && p.snowId.equals(requestedTarget, ignoreCase = true)))
            }
            for (peer in peers) {
                val peerAction = if (peer.deviceType.equals("windows", ignoreCase = true)) "windows_clipboard_set" else "clipboard_push"
                val (_, pErr) = withTimeoutOrNull(8_000L) {
                    forwarder.invoke(peer.deviceId, peerAction, mapOf("text" to text), authRes.clientId!!)
                } ?: (null to "timeout")
                if (pErr == null) syncedPeers++
            }
        }
        recordAudit(authRes.clientId!!, spec.name, localId, "SUCCESS")
        return toolSuccessResult(
            rpcId,
            JSONObject()
                .put("status", "success")
                .put("success", true)
                .put("action", "sync_clipboard")
                .put("text_length", text.length)
                .put("synced_peers", syncedPeers)
                .put("storage_mode", if (syncedPeers > 0) "mesh_broadcast" else "standalone_local")
        )
    }

    private suspend fun executeTransferFile(
        rpcId: Any?,
        spec: ToolSpec,
        requestedTarget: String?,
        argsMap: MutableMap<String, Any?>,
        authRes: TokenValidationResult
    ): McpHttpResponse {
        val localId = localDeviceIdProvider().trim()
        if (!localCapabilityDispatcher.isActionAllowedByProfile("transfer_file")) {
            recordAudit(authRes.clientId!!, spec.name, localId, "PERMISSION_DENIED")
            return toolErrorResult(
                rpcId = rpcId,
                status = "PERMISSION_DENIED",
                error = "File transfer is blocked by active Android permission profile '${localCapabilityDispatcher.activePermissionProfile}'."
            )
        }
        val rawPath = ((argsMap["source_path"] as? String)
            ?: (argsMap["path"] as? String)
            ?: (argsMap["file_path"] as? String))?.trim().orEmpty()
        if (rawPath.isEmpty()) {
            recordAudit(authRes.clientId!!, spec.name, localId, "INVALID_PAYLOAD")
            return toolErrorResult(rpcId, "INVALID_PAYLOAD", "'source_path' (or 'path') is required for snow_transfer_file.")
        }

        checkOwnerApprovalGate(
            rpcId = rpcId,
            spec = spec,
            targetDeviceId = requestedTarget ?: localId,
            targetDisplayId = requestedTarget ?: localSnowIdProvider(),
            rawArgs = argsMap,
            authRes = authRes
        )?.let { return it }

        val customTransfer = localFileTransferHandler
        if (customTransfer != null) {
            val (resMap, errStr) = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
                customTransfer.invoke(argsMap)
            } ?: (null to "TIMEOUT: File transfer timed out.")
            if (errStr != null || resMap == null) {
                val errStatus = errStr?.substringBefore(':')?.trim()?.takeIf { it.matches(Regex("^[A-Z0-9_]{3,40}$")) } ?: "TRANSFER_FAILED"
                recordAudit(authRes.clientId!!, spec.name, requestedTarget ?: localId, errStatus)
                return toolErrorResult(rpcId, errStatus, errStr ?: "File transfer failed.")
            }
            recordAudit(authRes.clientId!!, spec.name, requestedTarget ?: localId, "SUCCESS")
            return toolSuccessResult(rpcId, mapToJsonObject(resMap))
        }

        // Standalone fallback (SAF verification + peer forward)
        val rawDir = ((argsMap["direction"] as? String) ?: "send").trim().lowercase(Locale.ROOT)
        val isReceive = rawDir in setOf("receive", "from_device", "pull", "download")
        val fh = localCapabilityDispatcher.fileHandler
        val peers = peerDirectoryProvider()
        val peer = if (requestedTarget != null) {
            peers.firstOrNull {
                it.deviceId.equals(requestedTarget, ignoreCase = true) ||
                    (it.snowId.isNotBlank() && it.snowId.equals(requestedTarget, ignoreCase = true))
            }
        } else {
            peers.firstOrNull { it.isOnline }
        }
        if (peer == null) {
            recordAudit(authRes.clientId!!, spec.name, requestedTarget ?: localId, "DEVICE_NOT_FOUND")
            return toolErrorResult(rpcId, "DEVICE_NOT_FOUND", "Target peer '${requestedTarget ?: "online_peer"}' not found.")
        }
        if (!peer.isOnline) {
            recordAudit(authRes.clientId!!, spec.name, peer.deviceId, "DEVICE_OFFLINE")
            return toolErrorResult(rpcId, "DEVICE_OFFLINE", "Target peer '${peer.deviceId}' is offline.")
        }
        if (!isReceive) {
            val (segs, pathErr) = fh.validateRelativeSafSegments(rawPath, allowEmpty = false)
            if (pathErr != null || segs == null || segs.isEmpty()) {
                return toolErrorResult(rpcId, pathErr?.get("status")?.toString() ?: "INVALID_PATH", pathErr?.get("error")?.toString() ?: "Invalid relative SAF path.")
            }
            val (root, safErr) = fh.resolveSafRootForM44(requireWrite = false)
            if (safErr != null || root == null) {
                return toolErrorResult(rpcId, safErr?.get("status")?.toString() ?: "SAF_FOLDER_NOT_CONFIGURED", safErr?.get("error")?.toString() ?: "Transfer Folder not configured.")
            }
            var cur: org.snow.capabilities.AndroidFileHandler.SafNode = root
            for (s in segs) {
                val next = cur.findChild(s)
                    ?: return toolErrorResult(rpcId, "FILE_NOT_FOUND", "File '$rawPath' not found in Android Transfer Folder.")
                cur = next
            }
            if (!cur.isFile) {
                return toolErrorResult(rpcId, "INVALID_PAYLOAD", "'$rawPath' is a directory, not a file.")
            }
        }
        val forwarder = peerActionForwarder ?: return toolErrorResult(rpcId, "ROUTING_UNAVAILABLE", "Peer transport forwarder is unavailable.")
        val peerAction = if (isReceive) {
            if (peer.deviceType.equals("windows", true)) "android_file_send" else "file_receive_request"
        } else {
            "file_send_request"
        }
        val forwardPayload = LinkedHashMap<String, Any?>(argsMap).apply {
            put("source_path", rawPath)
            put("file_name", rawPath.substringAfterLast('/'))
        }
        val (pResp, pErr) = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
            forwarder.invoke(peer.deviceId, peerAction, forwardPayload, authRes.clientId!!)
        } ?: (null to "timeout")
        if (pErr != null || pResp == null) {
            recordAudit(authRes.clientId!!, spec.name, peer.deviceId, "TRANSFER_FAILED")
            return toolErrorResult(rpcId, "TRANSFER_FAILED", pErr ?: "Peer transfer failed.")
        }
        recordAudit(authRes.clientId!!, spec.name, peer.deviceId, "SUCCESS")
        return toolSuccessResult(rpcId, mapToJsonObject(pResp + mapOf("direction" to if (isReceive) "receive" else "send", "target_device_id" to peer.deviceId)))
    }

    private suspend fun executeWorkflowManage(
        rpcId: Any?,
        spec: ToolSpec,
        requestedTarget: String?,
        argsMap: MutableMap<String, Any?>,
        authRes: TokenValidationResult
    ): McpHttpResponse {
        val localId = localDeviceIdProvider().trim()
        val localSnow = localSnowIdProvider().trim().uppercase(Locale.ROOT)
        val explicitRemote = requestedTarget != null &&
            !requestedTarget.equals(localId, ignoreCase = true) &&
            !requestedTarget.equals(localSnow, ignoreCase = true)
        if (explicitRemote) {
            return executeRemotePeerTool(rpcId, spec, requestedTarget, argsMap, authRes)
        }
        if (!localCapabilityDispatcher.isActionAllowedByProfile("workflow_manage")) {
            recordAudit(authRes.clientId!!, spec.name, localId, "PERMISSION_DENIED")
            return toolErrorResult(
                rpcId = rpcId,
                status = "PERMISSION_DENIED",
                error = "Workflow engine is blocked by active Android permission profile '${localCapabilityDispatcher.activePermissionProfile}'."
            )
        }

        val engine = localCapabilityDispatcher.workflowEngine
        val act = ((argsMap["action"] as? String) ?: "list").trim().lowercase(Locale.ROOT)
        val resMap: Map<String, Any?> = when (act) {
            "list" -> engine.listWorkflows()
            "create" -> engine.createOrUpdateWorkflow(argsMap, isUpdate = false)
            "update" -> engine.createOrUpdateWorkflow(argsMap, isUpdate = true)
            "delete" -> engine.deleteWorkflow((argsMap["workflow_id"] as? String).orEmpty())
            "status" -> engine.getStatus(
                runId = argsMap["run_id"] as? String,
                workflowId = argsMap["workflow_id"] as? String,
                limit = (argsMap["limit"] as? Number)?.toInt() ?: 20
            )
            "cancel" -> engine.cancelRun((argsMap["run_id"] as? String).orEmpty())
            "run" -> {
                val suppliedApproval = (argsMap["approval_id"] as? String)?.trim().orEmpty()
                var consumedApprovalForThisCall = false
                engine.runWorkflow(
                    params = argsMap,
                    approvalGate = { wfId, stepIndex, stepAction, stepParams, stepTarget ->
                        val now = clockMs()
                        val stepParamsHash = AndroidOAuthManager.sha256Hex(
                            "$wfId:$stepIndex:$stepAction:${canonicalJsonString(stepParams)}"
                        )
                        val validSupplied = if (suppliedApproval.isNotEmpty() && !consumedApprovalForThisCall) {
                            val rec = approvals[suppliedApproval]
                            if (rec != null) {
                                synchronized(rec) {
                                    val ok = rec.approved && !rec.rejected && !rec.consumed &&
                                        now <= rec.expiresAtMs &&
                                        rec.clientId == authRes.clientId &&
                                        rec.action == "workflow_step" &&
                                        rec.paramsHash == stepParamsHash
                                    if (ok) {
                                        rec.consumed = true
                                        consumedApprovalForThisCall = true
                                    }
                                    ok
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                        if (validSupplied) {
                            null
                        } else {
                            val reqId = "mcp_appr_" + AndroidOAuthManager.randomToken(12)
                            val rec = PendingApprovalRecord(
                                requestId = reqId,
                                clientId = authRes.clientId!!,
                                clientName = authRes.clientName ?: "AI Client",
                                toolName = spec.name,
                                action = "workflow_step",
                                targetDeviceId = stepTarget ?: localSnow,
                                riskLevel = "HIGH",
                                reason = "${authRes.clientName ?: "AI Client"} requested workflow step '$stepAction'.",
                                paramsHash = stepParamsHash,
                                sanitizedSummary = mapOf(
                                    "step_action" to stepAction,
                                    "step_index" to stepIndex,
                                    "workflow_id" to wfId
                                ),
                                createdAtMs = now,
                                expiresAtMs = now + APPROVAL_TTL_MS
                            )
                            approvals[reqId] = rec
                            val snap = rec.toSnapshot()
                            onPendingToolApprovalsChanged?.invoke(listPendingToolApprovals())
                            onToolApprovalNotification?.invoke(snap)
                            reqId
                        }
                    },
                    stepExecutor = { stepAction, stepParams, stepTarget ->
                        executeWorkflowStep(stepAction, stepParams, stepTarget, authRes)
                    }
                )
            }
            else -> mapOf("status" to "INVALID_PAYLOAD", "error" to "Unsupported workflow_manage action '$act'.")
        }

        val statusStr = (resMap["status"] as? String) ?: "ERROR"
        val isSuccess = resMap["success"] == true || statusStr.equals("success", ignoreCase = true)
        recordAudit(authRes.clientId!!, spec.name, localId, if (isSuccess) "SUCCESS" else statusStr)
        return if (isSuccess) {
            toolSuccessResult(rpcId, mapToJsonObject(resMap))
        } else {
            toolErrorResult(
                rpcId = rpcId,
                status = statusStr,
                error = (resMap["error"] ?: "Workflow '$act' failed.").toString(),
                extraData = resMap
            )
        }
    }

    private suspend fun executeWorkflowStep(
        stepAction: String,
        stepParams: Map<String, Any?>,
        stepTarget: String?,
        authRes: TokenValidationResult
    ): Pair<Map<String, Any?>?, String?> {
        val localId = localDeviceIdProvider().trim()
        val localSnow = localSnowIdProvider().trim().uppercase(Locale.ROOT)
        val normAction = stepAction.trim().lowercase(Locale.ROOT)
        val isRemote = !stepTarget.isNullOrBlank() &&
            !stepTarget.equals(localId, ignoreCase = true) &&
            !stepTarget.equals(localSnow, ignoreCase = true) &&
            !stepTarget.equals("local", ignoreCase = true)

        if (isRemote) {
            val peer = peerDirectoryProvider().firstOrNull {
                it.deviceId.equals(stepTarget, ignoreCase = true) ||
                    (it.snowId.isNotBlank() && it.snowId.equals(stepTarget, ignoreCase = true))
            } ?: return null to "DEVICE_NOT_FOUND: Workflow step target '$stepTarget' is not paired."
            if (!peer.isOnline) return null to "DEVICE_OFFLINE: Target '${peer.deviceId}' is offline."
            val localNet = localNetworkIdProvider()?.trim()?.uppercase(Locale.ROOT).orEmpty()
            val peerNet = peer.networkId.trim().uppercase(Locale.ROOT)
            if ((peer.isFederated || (localNet.isNotEmpty() && peerNet.isNotEmpty() && localNet != peerNet)) &&
                "snow:mesh" !in authRes.scopes
            ) {
                return null to "PERMISSION_DENIED: Cross-network step requires 'snow:mesh' OAuth scope."
            }
            val forwarder = peerActionForwarder ?: return null to "ROUTING_UNAVAILABLE: Peer forwarder unavailable."
            return withTimeoutOrNull(TOOL_TIMEOUT_MS) {
                forwarder.invoke(peer.deviceId, normAction, stepParams, authRes.clientId!!)
            } ?: (null to "TIMEOUT: Remote workflow step '$normAction' timed out.")
        }

        if (normAction in setOf("mesh_health_summary", "snow_mesh_health_summary")) {
            return jsonObjectToMap(buildRedactedMeshHealthJson()) + mapOf("success" to true) to null
        }
        val cbHandler = localClipboardBufferHandler
        val canonicalCbAction = normAction.removePrefix("snow_")
        if (cbHandler != null && canonicalCbAction in setOf("clipboard_buffer_list", "clipboard_buffer_add", "clipboard_buffer_apply", "clipboard_search", "sync_clipboard")) {
            return cbHandler.invoke(canonicalCbAction, stepParams)
        }
        if (!localCapabilityDispatcher.isActionAllowedByProfile(normAction)) {
            return null to "PERMISSION_DENIED: '$normAction' blocked by profile '${localCapabilityDispatcher.activePermissionProfile}'."
        }
        val (res, err) = withTimeoutOrNull(TOOL_TIMEOUT_MS) {
            if (localActionExecutor != null) {
                localActionExecutor.invoke(normAction, stepParams)
            } else {
                localCapabilityDispatcher.dispatch(normAction, stepParams)
            }
        } ?: return null to "TIMEOUT: Step '$normAction' timed out."
        return if (err != null) null to "${err.code}: ${err.message}" else (res to null)
    }

    private fun buildRedactedMeshHealthJson(): JSONObject {
        val peers = peerDirectoryProvider()
        val onlineCount = peers.count { it.isOnline }
        val winCount = peers.count { it.deviceType.equals("windows", ignoreCase = true) }
        val androidCount = peers.count { it.deviceType.equals("android", ignoreCase = true) || it.deviceType.equals("phone", ignoreCase = true) }
        val fedCount = peers.count { it.isFederated }
        val arr = JSONArray()
        for (p in peers) {
            arr.put(
                JSONObject()
                    .put("device_id", p.deviceId)
                    .put("snow_id", p.snowId)
                    .put("device_name", p.deviceName)
                    .put("device_type", p.deviceType)
                    .put("is_online", p.isOnline)
                    .put("transport", p.transport)
                    .put("is_federated", p.isFederated)
            )
        }
        return JSONObject()
            .put("status", "success")
            .put("local_device_id", localDeviceIdProvider())
            .put("local_snow_id", localSnowIdProvider())
            .put("network_id", localNetworkIdProvider() ?: JSONObject.NULL)
            .put("remote_mcp_enabled", remoteMcpEnabledProvider())
            .put("total_peers", peers.size)
            .put("online_peers", onlineCount)
            .put("offline_peers", (peers.size - onlineCount).coerceAtLeast(0))
            .put("windows_peers", winCount)
            .put("android_peers", androidCount)
            .put("federated_peers", fedCount)
            .put("peers", arr)
    }

    private fun buildRedactedTopologyJson(): JSONObject {
        val localObj = JSONObject()
            .put("device_id", localDeviceIdProvider())
            .put("snow_id", localSnowIdProvider())
            .put("device_name", localDeviceNameProvider())
            .put("device_type", "android")
            .put("network_id", localNetworkIdProvider() ?: JSONObject.NULL)
            .put("permission_profile", localCapabilityDispatcher.activePermissionProfile)
            .put("is_online", true)

        val peersArr = JSONArray()
        for (p in peerDirectoryProvider()) {
            peersArr.put(
                JSONObject()
                    .put("device_id", p.deviceId)
                    .put("snow_id", p.snowId)
                    .put("device_name", p.deviceName)
                    .put("device_type", p.deviceType)
                    .put("network_id", p.networkId)
                    .put("is_online", p.isOnline)
                    .put("transport", p.transport)
                    .put("is_federated", p.isFederated)
            )
        }
        return JSONObject()
            .put("local_device", localObj)
            .put("peers", peersArr)
            .put("peer_count", peersArr.length())
    }

    private fun buildToolCatalog(): List<ToolSpec> {
        fun schema(props: JSONObject, required: List<String> = emptyList()): JSONObject =
            JSONObject()
                .put("type", "object")
                .put("properties", props)
                .put("required", JSONArray(required))

        fun strProp(desc: String) = JSONObject().put("type", "string").put("description", desc)
        fun boolProp(desc: String) = JSONObject().put("type", "boolean").put("description", desc)
        fun intProp(desc: String) = JSONObject().put("type", "integer").put("description", desc)
        fun arrProp(desc: String) = JSONObject().put("type", "array").put("description", desc)
        fun objProp(desc: String) = JSONObject().put("type", "object").put("description", desc)

        val targetProp = strProp("Optional target device_id or SNW-XXXX-XXXX on this SNOW network.")
        val approvalProp = strProp("Single-use approval_id after owner approval.")

        return listOf(
            ToolSpec("snow_android_battery", "battery_status", "Read battery telemetry from Android device or peer.", "snow:read", true, false, false, "LOW", "android",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_android_device_info", "android_device_info", "Read Android device model, OS version, RAM, storage, screen lock, and active M4.3 transport.", "snow:read", true, false, false, "LOW", "android",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_android_audio_status", "android_audio_status", "Read Android volume levels, ringer mode, and Do Not Disturb status without modifying audio settings.", "snow:read", true, false, false, "LOW", "android",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_android_clipboard_get", "clipboard_pull", "Read current Android clipboard text strictly when SNOW is in foreground.", "snow:read", true, false, false, "MEDIUM", "android",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_android_clipboard_push", "clipboard_push", "Push text to Android device clipboard.", "snow:write", false, false, false, "LOW", "android",
                schema(JSONObject().put("text", strProp("UTF-8 clipboard text")).put("device_id", targetProp), listOf("text"))),
            ToolSpec("snow_android_file_list", "file_list", "List files inside Android configured SAF folder.", "snow:read", true, false, false, "LOW", "android",
                schema(JSONObject().put("subpath", strProp("Relative folder path")).put("device_id", targetProp))),
            ToolSpec("snow_android_file_read", "android_file_read", "Read a UTF-8 text file (up to 256 KiB) inside Android SAF folder.", "snow:read", true, false, false, "LOW", "android",
                schema(JSONObject().put("path", strProp("Relative SAF file path")).put("device_id", targetProp), listOf("path"))),
            ToolSpec("snow_android_file_write", "android_file_write", "Write a UTF-8 text file (up to 256 KiB) inside Android SAF folder (requires owner approval).", "snow:write", false, true, true, "HIGH", "android",
                schema(JSONObject().put("path", strProp("Relative SAF file path")).put("content", strProp("UTF-8 content")).put("overwrite", boolProp("Overwrite existing file")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("path", "content"))),
            ToolSpec("snow_android_file_search", "android_file_search", "Search filenames inside Android SAF folder with bounded depth and result count.", "snow:read", true, false, false, "LOW", "android",
                schema(JSONObject().put("query", strProp("Case-insensitive filename query")).put("max_results", intProp("Max results (1..50)")).put("max_depth", intProp("Max recursion depth (1..5)")).put("device_id", targetProp), listOf("query"))),
            ToolSpec("snow_android_list_apps", "list_apps", "List launchable whitelisted apps on Android.", "snow:read", true, false, false, "LOW", "android",
                schema(JSONObject().put("limit", intProp("Maximum apps to return")).put("device_id", targetProp))),
            ToolSpec("snow_android_launch_app", "launch_app", "Launch a whitelisted application on Android.", "snow:execute", false, false, true, "MEDIUM", "android",
                schema(JSONObject().put("package_name", strProp("Android package name")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("package_name"))),
            ToolSpec("snow_android_notifications_list", "notifications_list", "List active notifications on Android if Notification Listener is enabled.", "snow:read", true, false, false, "LOW", "android",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_android_dnd_toggle", "android_dnd_toggle", "Toggle Do Not Disturb on Android.", "snow:write", false, false, true, "MEDIUM", "android",
                schema(JSONObject().put("enabled", boolProp("Enable or disable DND")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("enabled"))),
            ToolSpec("snow_android_media_control", "media_control", "Control media playback or volume on Android.", "snow:write", false, false, false, "LOW", "android",
                schema(JSONObject().put("action", strProp("play_pause|next|previous|volume_up|volume_down|mute|volume_set")).put("value", intProp("Optional volume 0..100")).put("device_id", targetProp), listOf("action"))),
            ToolSpec("snow_android_share_link", "share_link", "Share a URL or text note on Android.", "snow:write", false, false, false, "LOW", "android",
                schema(JSONObject().put("url", strProp("HTTP/HTTPS URL")).put("text", strProp("Text note")).put("device_id", targetProp))),
            ToolSpec("snow_android_ring", "ring_phone", "Ring Android device at loud volume to help locate it.", "snow:execute", false, false, false, "LOW", "android",
                schema(JSONObject().put("duration_seconds", intProp("Duration in seconds")).put("device_id", targetProp))),
            ToolSpec("snow_android_notification_dismiss", "notification_dismiss", "Dismiss an Android notification (requires approval).", "snow:write", false, true, true, "MEDIUM", "android",
                schema(JSONObject().put("key", strProp("Notification key")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("key"))),
            ToolSpec("snow_android_notification_reply", "notification_reply", "Reply to an Android notification (requires approval).", "snow:write", false, false, true, "HIGH", "android",
                schema(JSONObject().put("key", strProp("Notification key")).put("notification_key", strProp("Alias for notification key")).put("text", strProp("Reply message")).put("reply_text", strProp("Alias for reply message")).put("approval_id", approvalProp).put("device_id", targetProp))),
            ToolSpec("snow_android_send_message", "send_message", "Compose/send a message on Android (requires approval).", "snow:write", false, false, true, "HIGH", "android",
                schema(JSONObject().put("recipient", strProp("Phone or contact")).put("message", strProp("Message text")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("recipient", "message"))),
            ToolSpec("snow_android_whatsapp_send", "whatsapp_send", "Compose WhatsApp message on Android (requires approval).", "snow:write", false, false, true, "HIGH", "android",
                schema(JSONObject().put("recipient", strProp("Phone/contact")).put("message", strProp("Message text")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("recipient", "message"))),
            ToolSpec("snow_android_screenshot", "android_screenshot", "Capture Android screen with on-device MediaProjection consent.", "snow:read", true, false, false, "MEDIUM", "android",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_android_camera_capture", "android_camera_capture", "Request foreground Android camera photo capture.", "snow:execute", false, false, true, "MEDIUM", "android",
                schema(JSONObject().put("approval_id", approvalProp).put("device_id", targetProp))),
            ToolSpec("snow_mesh_peers", "mesh_list_peers", "List authenticated peers on this SNOW network (credentials redacted).", "snow:read", true, false, false, "LOW", "mesh",
                schema(JSONObject())),
            ToolSpec("snow_windows_system_info", "windows_system_info", "Read Windows PC CPU/RAM/OS telemetry when paired PC is online.", "snow:read", true, false, false, "LOW", "windows",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_windows_battery", "windows_battery", "Read Windows PC battery status when paired PC is online.", "snow:read", true, false, false, "LOW", "windows",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_windows_clipboard_get", "windows_clipboard_get", "Read clipboard text from paired Windows PC when online.", "snow:read", true, false, false, "MEDIUM", "windows",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_windows_clipboard_set", "windows_clipboard_set", "Write clipboard text on paired Windows PC (requires owner approval).", "snow:write", false, false, true, "MEDIUM", "windows",
                schema(JSONObject().put("text", strProp("UTF-8 text")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("text"))),
            ToolSpec("snow_windows_file_list", "windows_file_list", "List allowed workspace directory files on paired Windows PC when online.", "snow:read", true, false, false, "LOW", "windows",
                schema(JSONObject().put("path", strProp("Directory path")).put("device_id", targetProp))),
            ToolSpec("snow_windows_file_read", "windows_file_read", "Read a file inside allowed Windows workspace directory.", "snow:read", true, false, false, "LOW", "windows",
                schema(JSONObject().put("path", strProp("File path")).put("device_id", targetProp), listOf("path"))),
            ToolSpec("snow_windows_file_write", "windows_file_write", "Write a file inside allowed Windows workspace directory (requires approval).", "snow:write", false, true, true, "HIGH", "windows",
                schema(JSONObject().put("path", strProp("File path")).put("content", strProp("File content")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("path", "content"))),
            // 18 Missing Windows/Mesh Tools for Android Native MCP Parity
            ToolSpec("snow_windows_processes", "windows_processes", "List active Windows processes sorted by memory or CPU usage.", "snow:read", true, false, false, "LOW", "windows",
                schema(JSONObject().put("limit", intProp("Maximum process count")).put("sort_by", strProp("memory|cpu")).put("device_id", targetProp))),
            ToolSpec("snow_windows_launch_app", "windows_launch_app", "Launch a whitelisted Windows application.", "snow:execute", false, false, false, "MEDIUM", "windows",
                schema(JSONObject().put("app_name", strProp("Whitelisted app key or name")).put("device_id", targetProp), listOf("app_name"))),
            ToolSpec("snow_windows_active_window", "windows_active_window", "Query the active foreground window title and owning process on Windows.", "snow:read", true, false, false, "LOW", "windows",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_windows_list_windows", "windows_list_windows", "List visible top-level windows on the Windows desktop.", "snow:read", true, false, false, "LOW", "windows",
                schema(JSONObject().put("include_empty_titles", boolProp("Include windows with empty titles")).put("limit", intProp("Maximum windows")).put("device_id", targetProp))),
            ToolSpec("snow_windows_focus_window", "windows_focus_window", "Focus an open Windows desktop window by hwnd, title substring, or process name.", "snow:write", false, false, false, "MEDIUM", "windows",
                schema(JSONObject().put("hwnd", intProp("Window handle")).put("title_contains", strProp("Window title substring")).put("process_name", strProp("Process executable name")).put("device_id", targetProp))),
            ToolSpec("snow_windows_notify", "windows_notify", "Display a bounded Windows desktop toast notification with title and message.", "snow:write", false, false, false, "LOW", "windows",
                schema(JSONObject().put("title", strProp("Notification title")).put("message", strProp("Notification body")).put("device_id", targetProp), listOf("title", "message"))),
            ToolSpec("snow_windows_lock_screen", "windows_lock_screen", "Lock the Windows workstation session (requires owner approval).", "snow:execute", false, true, true, "HIGH", "windows",
                schema(JSONObject().put("approval_id", approvalProp).put("device_id", targetProp))),
            ToolSpec("snow_windows_brightness_set", "windows_brightness_set", "Set primary Windows display brightness percentage between 0 and 100.", "snow:write", false, false, false, "LOW", "windows",
                schema(JSONObject().put("level", intProp("Brightness level 0..100")).put("device_id", targetProp), listOf("level"))),
            ToolSpec("snow_windows_hotkey", "windows_hotkey", "Trigger an allowlisted Windows keyboard shortcut (alt+f4 requires owner approval).", "snow:execute", false, true, false, "HIGH", "windows",
                schema(JSONObject().put("shortcut", strProp("Allowlisted shortcut (win+d, alt+tab, ctrl+shift+s, win+tab, ctrl+c, ctrl+v, win+e, alt+f4)")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("shortcut"))),
            ToolSpec("snow_windows_file_search", "windows_file_search", "Search for files by query name within permitted Windows directory roots.", "snow:read", true, false, false, "LOW", "windows",
                schema(JSONObject().put("query", strProp("Case-insensitive filename query")).put("root_path", strProp("Optional allowed subdirectory")).put("limit", intProp("Max results")).put("device_id", targetProp), listOf("query"))),
            ToolSpec("snow_windows_screenshot", "windows_screenshot", "Capture primary Windows desktop screenshot (requires owner approval).", "snow:read", true, false, true, "MEDIUM", "windows",
                schema(JSONObject().put("approval_id", approvalProp).put("device_id", targetProp))),
            ToolSpec("snow_media_control", "media_control", "Control media playback and volume across Windows or connected Android device.", "snow:write", false, false, false, "LOW", "cross_platform",
                schema(JSONObject().put("action", strProp("play_pause|next|previous|volume_up|volume_down|mute|volume_set")).put("target", strProp("windows|android")).put("value", intProp("Optional volume 0..100")).put("device_id", targetProp), listOf("action"))),
            ToolSpec("snow_web_open", "share_link", "Open a validated http:// or https:// URL in the browser on Windows or Android (for text notes or sharing notes across devices, use snow_share_link; for Android-only direct URL open, use snow_android_open_url).", "snow:write", false, false, false, "LOW", "cross_platform",
                schema(JSONObject().put("url", strProp("Validated http:// or https:// URL")).put("target", strProp("windows|android")).put("device_id", targetProp), listOf("url"))),
            ToolSpec("snow_youtube_play", "share_link", "Open a validated YouTube video/URL or search query on Windows or Android.", "snow:write", false, false, false, "LOW", "cross_platform",
                schema(JSONObject().put("query", strProp("YouTube search query")).put("url", strProp("Direct YouTube HTTPS URL")).put("target", strProp("windows|android")).put("device_id", targetProp))),
            ToolSpec("snow_clipboard_buffer_list", "clipboard_buffer_list", "List recent items chronologically from the SNOW shared clipboard ring buffer (to search/filter by query/pinned or pin/broadcast, use snow_clipboard_search).", "snow:read", true, false, false, "LOW", "cross_platform",
                schema(JSONObject().put("limit", intProp("Max items (default 15)")).put("device_id", targetProp))),
            ToolSpec("snow_clipboard_buffer_add", "clipboard_buffer_add", "Add a text entry to the SNOW shared clipboard ring buffer (requires owner approval).", "snow:write", false, false, true, "MEDIUM", "cross_platform",
                schema(JSONObject().put("text", strProp("UTF-8 clipboard text")).put("is_pinned", boolProp("Pin entry")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("text"))),
            ToolSpec("snow_clipboard_buffer_apply", "clipboard_buffer_apply", "Apply an item from the shared clipboard buffer to PC or Android (requires approval).", "snow:write", false, false, true, "MEDIUM", "cross_platform",
                schema(JSONObject().put("item_id", strProp("Clipboard buffer item_id")).put("target", strProp("pc|android")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("item_id"))),
            ToolSpec("snow_mesh_health_summary", "mesh_health_summary", "Return a compact redacted summary of SNOW mesh health, peer counts, and transports.", "snow:read", true, false, false, "LOW", "mesh",
                schema(JSONObject())),
            // 4 New M4.7C v7.1.0 Tools
            ToolSpec("snow_device_storage_summary", "device_storage_summary", "Read free, used, and total storage metrics across Windows drives and Android device.", "snow:read", true, false, false, "LOW", "cross_platform",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_windows_network_info", "windows_network_info", "Inspect active Windows LAN IPv4 addresses, hotspot/Wi-Fi/USB link status, and Render Hub reachability (secret-redacted).", "snow:read", true, false, false, "LOW", "windows",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_android_open_url", "share_link", "Open a validated http:// or https:// URL strictly on Android (blocks file://, intent://, javascript:; to target Windows or switch platforms, use snow_web_open).", "snow:write", false, false, false, "LOW", "android",
                schema(JSONObject().put("url", strProp("Validated http:// or https:// URL")).put("device_id", targetProp), listOf("url"))),
            ToolSpec("snow_windows_power_action", "windows_power_action", "Execute an owner-approved Windows power action (sleep, hibernate, restart, shutdown).", "snow:execute", false, true, true, "CRITICAL", "windows",
                schema(JSONObject().put("action", strProp("sleep|hibernate|restart|shutdown")).put("delay_seconds", intProp("Delay seconds (0..300)")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("action"))),
            // 4 Closure Pass Composite Productivity Tools (65..68)
            ToolSpec("snow_connection_diagnostics", "connection_diagnostics", "Inspect redacted local, USB ADB, LAN, Render Hub relay, and peer diagnostics with recommendations.", "snow:read", true, false, false, "LOW", "cross_platform",
                schema(JSONObject().put("device_id", targetProp))),
            ToolSpec("snow_workflow_manage", "workflow_manage", "Create, list, update, delete, inspect status, or cancel multi-step workflows (to simply execute or dry-run an existing workflow, prefer snow_workflow_run).", "snow:read", false, false, false, "MEDIUM", "cross_platform",
                schema(
                    JSONObject()
                        .put("action", strProp("create|list|update|delete|run|status|cancel"))
                        .put("workflow_id", strProp("Workflow identifier"))
                        .put("name", strProp("Workflow display name"))
                        .put("description", strProp("Workflow description"))
                        .put("steps", arrProp("Ordered list of 1..15 step objects"))
                        .put("dry_run", boolProp("Validate plan without executing steps"))
                        .put("run_id", strProp("Run identifier for status/cancel/resume"))
                        .put("approval_id", approvalProp)
                        .put("target_device", strProp("Optional target device_id"))
                        .put("params", objProp("Optional parameter overrides"))
                        .put("limit", intProp("Max runs for status"))
                        .put("device_id", targetProp),
                    listOf("action")
                )),
            ToolSpec("snow_smart_files", "smart_files", "Cross-device file search, duplicate scan, organize preview/apply, bounded zip/unzip, and metadata inspection.", "snow:read", false, false, false, "MEDIUM", "cross_platform",
                schema(
                    JSONObject()
                        .put("action", strProp("search_all_devices|find_duplicates|organize_preview|organize_apply|zip|unzip|metadata"))
                        .put("query", strProp("Filename search query"))
                        .put("root_path", strProp("Directory root within permitted scope"))
                        .put("path", strProp("File or directory path"))
                        .put("strategy", strProp("by_type|by_extension|by_date"))
                        .put("source_paths", arrProp("Source paths for zip"))
                        .put("archive_path", strProp("Archive zip path"))
                        .put("dest_dir", strProp("Destination directory for unzip"))
                        .put("include_peers", boolProp("Include connected peers in search_all_devices"))
                        .put("limit", intProp("Max search results"))
                        .put("min_size_bytes", intProp("Minimum file size filter"))
                        .put("approval_id", approvalProp)
                        .put("device_id", targetProp),
                    listOf("action")
                )),
            ToolSpec("snow_clipboard_search", "clipboard_search", "Filter/search clipboard buffer entries by query/pinned/type, pin/unpin items, or run an owner-approved mesh broadcast (for plain recent list, use snow_clipboard_buffer_list).", "snow:read", false, false, false, "MEDIUM", "cross_platform",
                schema(
                    JSONObject()
                        .put("action", strProp("search|pin|unpin|broadcast"))
                        .put("query", strProp("Case-insensitive search filter"))
                        .put("item_id", strProp("Clipboard buffer item_id"))
                        .put("text", strProp("Text payload to broadcast"))
                        .put("pinned_only", boolProp("Filter to pinned entries only"))
                        .put("content_type", strProp("text|image|file|file_bundle"))
                        .put("is_pinned", boolProp("Pin broadcast item"))
                        .put("limit", intProp("Max results (1..30)"))
                        .put("approval_id", approvalProp)
                        .put("device_id", targetProp),
                    listOf("action")
                )),
            // 9 Unified Parity + Standalone / Peer-to-Peer Android Tools
            ToolSpec("snow_list_devices", "list_devices", "List paired SNOW devices, SNOW IDs, active transports, and online status.", "snow:read", true, false, false, "LOW", "mesh",
                schema(JSONObject())),
            ToolSpec("snow_mesh_topology", "mesh_topology", "Inspect reachable SNOW network topology, transports, and principal-scoped capabilities.", "snow:read", true, false, false, "LOW", "mesh",
                schema(JSONObject())),
            ToolSpec("snow_share_link", "share_link", "Share a validated HTTP/HTTPS URL or text note across Windows or Android (to open a webpage directly in a browser, prefer snow_web_open or snow_android_open_url).", "snow:write", false, false, false, "LOW", "cross_platform",
                schema(JSONObject().put("url", strProp("HTTP/HTTPS URL")).put("text", strProp("Text note")).put("target", strProp("windows|android (default local)")).put("device_id", targetProp))),
            ToolSpec("snow_system_volume_set", "system_volume_set", "Set master media/system volume level (0..100) on Windows or Android.", "snow:write", false, false, false, "LOW", "cross_platform",
                schema(JSONObject().put("level", intProp("Volume level 0..100")).put("target", strProp("windows|android (default local)")).put("device_id", targetProp), listOf("level"))),
            ToolSpec("snow_sync_clipboard", "sync_clipboard", "Synchronize UTF-8 clipboard text across local buffer and connected mesh peers with deduplication.", "snow:write", false, false, false, "LOW", "cross_platform",
                schema(JSONObject().put("text", strProp("Optional UTF-8 clipboard text")).put("direction", strProp("laptop_to_phone|phone_to_laptop|broadcast|auto")).put("device_id", targetProp).put("source_device", strProp("Optional source device_id")).put("target_device", strProp("Optional target device_id")).put("is_pinned", boolProp("Pin item in clipboard buffer")))),
            ToolSpec("snow_transfer_file", "transfer_file", "Transfer a file between local Android Transfer Folder (SAF) and a paired peer device (requires owner approval).", "snow:write", false, false, true, "HIGH", "cross_platform",
                schema(JSONObject().put("source_path", strProp("Relative file path")).put("path", strProp("Alias for source_path")).put("destination_path", strProp("Optional destination path")).put("direction", strProp("send|receive|to_device|from_device")).put("target_device", strProp("Target device_id or SNW-XXXX-XXXX")).put("source_device", strProp("Source device_id or SNW-XXXX-XXXX")).put("device_id", targetProp).put("approval_id", approvalProp))),
            ToolSpec("snow_workflow_run", "workflow_run", "Execute, dry-run, or resume an existing preset or custom multi-step workflow (to create, edit, list, check status, or cancel workflows, use snow_workflow_manage).", "snow:execute", false, false, false, "MEDIUM", "cross_platform",
                schema(JSONObject().put("workflow_id", strProp("Preset or custom workflow_id")).put("arguments", objProp("Parameter overrides")).put("params", objProp("Parameter overrides")).put("dry_run", boolProp("Validate plan without executing steps")).put("run_id", strProp("Paused run_id to resume")).put("approval_id", approvalProp).put("target_device", strProp("Optional default step target device_id")).put("device_id", targetProp))),
            ToolSpec("snow_android_notify", "android_notify", "Display a local notification banner on the Android device (with optional validated https/http tap URL).", "snow:write", false, false, false, "LOW", "android",
                schema(JSONObject().put("title", strProp("Notification title")).put("message", strProp("Notification message body")).put("url", strProp("Optional http:// or https:// URL")).put("silent", boolProp("Post silently without sound")).put("device_id", targetProp), listOf("title", "message"))),
            ToolSpec("snow_android_device_controls", "android_device_controls", "Inspect or control Android volume streams, ringer mode, Do Not Disturb, or wake alert.", "snow:read", false, false, false, "MEDIUM", "android",
                schema(JSONObject().put("action", strProp("status|set_volume|set_ringer_mode|set_dnd|wake_alert")).put("stream", strProp("media|music|ring|alarm|notification")).put("level", intProp("Volume level 0..100 for set_volume")).put("ringer_mode", strProp("normal|vibrate|silent for set_ringer_mode")).put("mode", strProp("Alias for ringer_mode")).put("enabled", boolProp("Enable or disable DND for set_dnd")).put("duration_seconds", intProp("Wake alert duration 1..15s")).put("approval_id", approvalProp).put("device_id", targetProp), listOf("action")))
        )
    }

    private fun pruneSessions(now: Long) {
        val hadAny = sessions.isNotEmpty()
        val expired = sessions.entries.filter { (now - it.value.lastSeenMs) > SESSION_TTL_MS }.map { it.key }
        expired.forEach { sessions.remove(it) }
        while (sessions.size > MAX_SESSIONS) {
            val oldest = sessions.entries.minByOrNull { it.value.lastSeenMs }?.key ?: break
            sessions.remove(oldest)
        }
        if (hadAny && sessions.isEmpty()) {
            onActiveSessionsChanged?.invoke(false)
        }
    }

    private fun pruneApprovals(now: Long) {
        val expired = approvals.entries.filter { now > it.value.expiresAtMs }.map { it.key }
        expired.forEach { approvals.remove(it) }
    }

    private fun recordAudit(clientId: String, action: String, targetDeviceId: String, outcome: String) {
        val entry = McpAuditEntry(
            timestampMs = clockMs(),
            clientId = clientId,
            action = action,
            targetDeviceId = targetDeviceId,
            outcome = outcome
        )
        synchronized(auditLog) {
            while (auditLog.size >= 200) {
                auditLog.removeFirst()
            }
            auditLog.addLast(entry)
        }
        SafeLog.i(TAG, "MCP audit client=$clientId action=$action target=$targetDeviceId outcome=$outcome")
    }

    private fun normalizeSubpath(raw: String): String {
        val clean = raw.trim()
        if (clean.isEmpty()) return "/mcp"
        val stripped = clean.substringBefore('?')
        return if (stripped.length > 1) stripped.trimEnd('/') else stripped
    }

    private fun methodNotAllowed(allowHeader: String = "POST, DELETE, OPTIONS"): McpHttpResponse =
        McpHttpResponse.json(
            405,
            JSONObject().put("error", "method_not_allowed"),
            linkedMapOf("Allow" to allowHeader).apply { putAll(CORS_HEADERS) }
        )

    private fun jsonRpcResultResponse(rpcId: Any?, result: JSONObject): McpHttpResponse =
        McpHttpResponse.json(
            200,
            JSONObject()
                .put("jsonrpc", "2.0")
                .put("id", rpcId ?: JSONObject.NULL)
                .put("result", result)
        )

    private fun jsonRpcErrorResponse(httpStatus: Int, rpcId: Any?, code: Int, message: String): McpHttpResponse =
        McpHttpResponse.json(
            httpStatus,
            JSONObject()
                .put("jsonrpc", "2.0")
                .put("id", rpcId ?: JSONObject.NULL)
                .put("error", JSONObject().put("code", code).put("message", message))
        )

    private fun toolSuccessResult(rpcId: Any?, obj: JSONObject): McpHttpResponse {
        val res = JSONObject()
            .put("isError", false)
            .put("content", JSONArray().put(JSONObject().put("type", "text").put("text", obj.toString())))
        return jsonRpcResultResponse(rpcId, res)
    }

    private fun toolErrorResult(
        rpcId: Any?,
        status: String,
        error: String,
        extraData: Map<String, Any?> = emptyMap()
    ): McpHttpResponse {
        val bodyObj = JSONObject()
            .put("success", false)
            .put("status", status)
            .put("error", error)
        for ((k, v) in extraData) {
            if (k !in BLOCKED_CROSS_NETWORK_FIELDS && !bodyObj.has(k)) {
                bodyObj.put(k, wrapJsonValue(v))
            }
        }
        if (status == "APPROVAL_REQUIRED" || status == "PENDING_APPROVAL") {
            val apprId = bodyObj.optString("approval_request_id").takeIf { it.isNotBlank() }
                ?: bodyObj.optString("request_id").takeIf { it.isNotBlank() }
            if (apprId != null) {
                if (!bodyObj.has("request_id")) bodyObj.put("request_id", apprId)
                if (!bodyObj.has("approval_request_id")) bodyObj.put("approval_request_id", apprId)
                if (!bodyObj.has("next_action")) {
                    bodyObj.put(
                        "next_action",
                        "Ask the owner to approve request '$apprId' in SNOW Web Dashboard or Android app, then retry this exact tool call with approval_id='$apprId'. Do not auto-retry."
                    )
                }
            }
        }
        val res = JSONObject()
            .put("isError", true)
            .put("content", JSONArray().put(JSONObject().put("type", "text").put("text", bodyObj.toString())))
        return jsonRpcResultResponse(rpcId, res)
    }

    private fun jsonObjectToMap(obj: JSONObject): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            out[k] = unwrapJsonValue(obj.opt(k))
        }
        return out
    }

    private fun unwrapJsonValue(v: Any?): Any? = when (v) {
        null, JSONObject.NULL -> null
        is JSONObject -> jsonObjectToMap(v)
        is JSONArray -> (0 until v.length()).map { unwrapJsonValue(v.opt(it)) }
        else -> v
    }

    private fun mapToJsonObject(map: Map<String, Any?>): JSONObject {
        val obj = JSONObject()
        for ((k, v) in map) {
            obj.put(k, wrapJsonValue(v))
        }
        return obj
    }

    private fun wrapJsonValue(v: Any?): Any = when (v) {
        null -> JSONObject.NULL
        is JSONObject, is JSONArray, is Boolean, is Number, is String -> v
        is Map<*, *> -> {
            val o = JSONObject()
            for ((mk, mv) in v) {
                if (mk != null) o.put(mk.toString(), wrapJsonValue(mv))
            }
            o
        }
        is Iterable<*> -> JSONArray().apply { v.forEach { put(wrapJsonValue(it)) } }
        is Array<*> -> JSONArray().apply { v.forEach { put(wrapJsonValue(it)) } }
        else -> v.toString()
    }
}
