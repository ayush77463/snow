package org.snow.network

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.SharedPreferences
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.java_websocket.handshake.ClientHandshake
import org.java_websocket.server.WebSocketServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.capabilities.AndroidFileHandler
import org.snow.mcp.AndroidMcpRelayForwarder
import org.snow.mcp.AndroidMcpResponder
import org.snow.mcp.AndroidOAuthManager
import org.snow.mcp.McpHttpRequest
import org.snow.mcp.McpPeerDescriptor
import org.snow.protocol.ErrorCode
import org.snow.protocol.SnowMessage
import org.snow.security.AndroidSelfSignedCertGenerator
import org.snow.security.DeviceIdentity
import org.snow.security.DeviceKeyIdentity
import org.snow.security.InMemoryAesKeyProvider
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.InMemoryPeerHostCertStorage
import org.snow.security.InMemoryTokenStorage
import org.snow.service.SnowForegroundService
import org.snow.transfer.FileTransferClient
import org.snow.ui.SavedDevice
import org.snow.ui.SnowUiRepository
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

@OptIn(ExperimentalCoroutinesApi::class)
class SnowV714Part1Test {

    private class MemPrefs : SharedPreferences {
        private val map = mutableMapOf<String, Any?>()
        override fun getAll(): MutableMap<String, *> = HashMap(map)
        override fun getString(key: String?, defValue: String?): String? = map[key] as? String ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? {
            @Suppress("UNCHECKED_CAST")
            return (map[key] as? Set<String>)?.toMutableSet() ?: defValues
        }
        override fun getInt(key: String?, defValue: Int): Int = (map[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (map[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (map[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (map[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = map.containsKey(key)
        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = mutableMapOf<String, Any?>()
            private val removals = mutableSetOf<String>()
            private var clearAll = false
            override fun putString(key: String?, value: String?) = apply { if (key != null) pending[key] = value }
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply {
                if (key != null) pending[key] = values?.toSet()
            }
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) removals.add(key) }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean {
                if (clearAll) map.clear()
                removals.forEach { map.remove(it) }
                for ((k, v) in pending) {
                    if (v == null) map.remove(k) else map[k] = v
                }
                return true
            }
            override fun apply() { commit() }
        }
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    }

    private lateinit var tempDir: File
    private lateinit var context: Context
    private lateinit var mainExecutor: ExecutorService
    private val prefsByName = mutableMapOf<String, MemPrefs>()

    private fun resetRepoSingleton() {
        val f = SnowUiRepository::class.java.getDeclaredField("instance")
        f.isAccessible = true
        f.set(null, null)
    }

    private fun freeTcpPort(): Int = ServerSocket(0).use { it.localPort }

    private fun attachContextToService(service: SnowForegroundService, base: Context) {
        service.baseContextOverrideForTest = base
    }

    @Before
    fun setUp() {
        mainExecutor = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainExecutor.asCoroutineDispatcher())
        resetRepoSingleton()
        prefsByName.clear()
        tempDir = File(System.getProperty("java.io.tmpdir"), "snow_v714_part1_${UUID.randomUUID()}").apply { mkdirs() }
        context = object : ContextWrapper(null) {
            override fun getApplicationContext(): Context = this
            override fun getFilesDir(): File = tempDir
            override fun getCacheDir(): File = tempDir
            override fun getPackageName(): String = "org.snow"
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences =
                prefsByName.getOrPut(name ?: "default") { MemPrefs() }
            override fun startForegroundService(service: Intent?): ComponentName? = null
            override fun startService(service: Intent?): ComponentName? = null
        }
    }

    @After
    fun tearDown() {
        SnowForegroundService.setDisconnectedByUser(context, false)
        resetRepoSingleton()
        Dispatchers.resetMain()
        mainExecutor.shutdownNow()
        tempDir.deleteRecursively()
    }

    @Test
    fun fix2_claudeMobileStreamableHttpAndCryptoBoundSessionRecoveryAndRejection() = runBlocking {
        val devKey = DeviceKeyIdentity.generate()
        val keyProvider = InMemoryAesKeyProvider()
        val hubHost = "hub.snow.test"

        fun newOAuthManager() = AndroidOAuthManager(
            context = context,
            deviceSnowIdProvider = { devKey.snowId },
            defaultPublicBaseUrlProvider = { "https://$hubHost" },
            keyProvider = keyProvider
        )

        fun newResponder(oauthMgr: AndroidOAuthManager) = AndroidMcpResponder(
            oauthManager = oauthMgr,
            localDeviceIdProvider = { "android-dev-v714" },
            localSnowIdProvider = { devKey.snowId },
            localCapabilityDispatcher = AndroidCapabilityDispatcher(context) { null }.apply {
                activePermissionProfile = "full_control"
            },
            peerDirectoryProvider = {
                listOf(
                    McpPeerDescriptor(
                        deviceId = "win-pc-1",
                        snowId = "SNW-PC00-0001",
                        deviceName = "Workstation",
                        deviceType = "windows",
                        isOnline = true,
                        transport = "remote_relay"
                    )
                )
            }
        )

        fun req(
            method: String,
            subpath: String,
            query: String = "",
            body: String = "",
            headers: Map<String, String> = emptyMap()
        ) = McpHttpRequest(
            method = method,
            subpath = subpath,
            query = query,
            headers = mapOf(
                "x-forwarded-proto" to "https",
                "x-forwarded-host" to hubHost,
                "x-forwarded-prefix" to "/u/${devKey.snowId}"
            ) + headers,
            body = body.toByteArray(StandardCharsets.UTF_8)
        )

        suspend fun issueAccessToken(
            oauthMgr: AndroidOAuthManager,
            responder: AndroidMcpResponder,
            clientName: String,
            scopeStr: String = "claudeai mcp"
        ): Triple<String, String, String> {
            val regResp = responder.handleForwardedHttp(
                req(
                    "POST",
                    "/oauth/register",
                    body = JSONObject()
                        .put("client_name", clientName)
                        .put("redirect_uris", JSONArray().put("claude://oauth/callback"))
                        .put("scope", scopeStr)
                        .put("token_endpoint_auth_method", "none")
                        .toString(),
                    headers = mapOf("content-type" to "application/json")
                )
            )
            assertEquals(201, regResp.status)
            val cid = JSONObject(regResp.bodyText()).getString("client_id")
            val verifier = "V_${UUID.randomUUID().toString().replace("-", "")}_" + "a".repeat(20)
            val challenge = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
            val authResp = responder.handleForwardedHttp(
                req(
                    "GET",
                    "/oauth/authorize",
                    query = "response_type=code&client_id=$cid&redirect_uri=${URLEncoder.encode("claude://oauth/callback", "UTF-8")}&code_challenge=$challenge&code_challenge_method=S256&scope=${URLEncoder.encode(scopeStr, "UTF-8")}"
                )
            )
            assertEquals(200, authResp.status)
            val pending = oauthMgr.listPendingConsents().last { it.clientId == cid }
            assertTrue(oauthMgr.approveAuthorization(pending.requestId))
            val pollTok = Regex("""pollTok="([^"]+)"""").find(authResp.bodyText())!!.groupValues[1]
            val pollResp = responder.handleForwardedHttp(
                req("GET", "/oauth/status", query = "request_id=${pending.requestId}&poll_token=$pollTok")
            )
            val code = JSONObject(pollResp.bodyText()).getString("redirect_url")
                .substringAfter("code=").substringBefore("&")
            val tokResp = responder.handleForwardedHttp(
                req(
                    "POST",
                    "/oauth/token",
                    body = "grant_type=authorization_code&client_id=$cid&code=$code&redirect_uri=${URLEncoder.encode("claude://oauth/callback", "UTF-8")}&code_verifier=$verifier",
                    headers = mapOf("content-type" to "application/x-www-form-urlencoded")
                )
            )
            assertEquals(200, tokResp.status)
            val accessToken = JSONObject(tokResp.bodyText()).getString("access_token")
            val valid = oauthMgr.validateBearerHeader(
                "Bearer $accessToken",
                "https://$hubHost/u/${devKey.snowId}/mcp"
            )
            assertTrue(valid.valid)
            return Triple(cid, valid.familyId!!, accessToken)
        }

        val oauth1 = newOAuthManager()
        val responder1 = newResponder(oauth1)

        val (_, _, tokenA) = issueAccessToken(oauth1, responder1, "Claude Mobile A")

        // 1. HEAD /mcp -> 405 with Allow: POST, DELETE, OPTIONS + empty body + MCP-Protocol-Version + CORS
        val headResp = responder1.handleForwardedHttp(req("HEAD", "/mcp"))
        assertEquals(405, headResp.status)
        assertEquals(0, headResp.body.size)
        assertEquals("POST, DELETE, OPTIONS", headResp.headers["Allow"])
        assertEquals("*", headResp.headers["Access-Control-Allow-Origin"])
        assertFalse(headResp.headers["MCP-Protocol-Version"].isNullOrBlank())

        // 2. MCP-Protocol-Version negotiation on POST /mcp
        val preMinResp = responder1.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject().put("jsonrpc", "2.0").put("id", 99).put("method", "ping").toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "content-type" to "application/json",
                    "mcp-protocol-version" to "2024-11-04"
                )
            )
        )
        assertEquals(400, preMinResp.status)
        assertEquals("*", preMinResp.headers["Access-Control-Allow-Origin"])
        assertFalse(preMinResp.headers["MCP-Protocol-Version"].isNullOrBlank())

        val malformedProtoResp = responder1.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject().put("jsonrpc", "2.0").put("id", 98).put("method", "ping").toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "content-type" to "application/json",
                    "mcp-protocol-version" to "2025-13-99"
                )
            )
        )
        assertEquals(400, malformedProtoResp.status)

        // Intermediate valid YYYY-MM-DD negotiates to highest supported <= requested (2025-06-18)
        val initResp = responder1.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject()
                    .put("jsonrpc", "2.0")
                    .put("id", 1)
                    .put("method", "initialize")
                    .put("params", JSONObject().put("protocolVersion", "2025-09-01"))
                    .toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "content-type" to "application/json",
                    "mcp-protocol-version" to "2025-09-01"
                )
            )
        )
        assertEquals(200, initResp.status)
        assertEquals("2025-06-18", initResp.headers["MCP-Protocol-Version"])
        assertEquals("*", initResp.headers["Access-Control-Allow-Origin"])
        val initResult = JSONObject(initResp.bodyText()).getJSONObject("result")
        assertEquals("2025-06-18", initResult.getString("protocolVersion"))
        val sessionA = initResp.headers["Mcp-Session-Id"]!!
        assertTrue(sessionA.startsWith("mcp_and_"))
        assertTrue(sessionA.contains('.'))

        // 3. notifications/initialized -> 204 No Content with EMPTY body + MCP-Protocol-Version + CORS
        val notifResp = responder1.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject()
                    .put("jsonrpc", "2.0")
                    .put("method", "notifications/initialized")
                    .toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "content-type" to "application/json",
                    "mcp-session-id" to sessionA,
                    "mcp-protocol-version" to "2027-01-15"
                )
            )
        )
        assertEquals(204, notifResp.status)
        assertEquals(0, notifResp.body.size)
        assertEquals("2026-07-28", notifResp.headers["MCP-Protocol-Version"])
        assertEquals(sessionA, notifResp.headers["Mcp-Session-Id"])
        assertEquals("*", notifResp.headers["Access-Control-Allow-Origin"])

        // 4. tools/list & tools/call before restart
        val toolsListResp = responder1.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject().put("jsonrpc", "2.0").put("id", 2).put("method", "tools/list").toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "content-type" to "application/json",
                    "mcp-session-id" to sessionA
                )
            )
        )
        assertEquals(200, toolsListResp.status)
        assertEquals("2025-06-18", toolsListResp.headers["MCP-Protocol-Version"])
        val toolsArr = JSONObject(toolsListResp.bodyText()).getJSONObject("result").getJSONArray("tools")
        assertTrue(toolsArr.length() > 0)

        val storageCallResp = responder1.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject()
                    .put("jsonrpc", "2.0")
                    .put("id", 3)
                    .put("method", "tools/call")
                    .put(
                        "params",
                        JSONObject()
                            .put("name", "snow_device_storage_summary")
                            .put("arguments", JSONObject())
                    )
                    .toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "content-type" to "application/json",
                    "mcp-session-id" to sessionA
                )
            )
        )
        assertEquals(200, storageCallResp.status)
        assertFalse(JSONObject(storageCallResp.bodyText()).getJSONObject("result").getBoolean("isError"))

        // 5. Simulate Android background restart: fresh OAuthManager + Responder reading encrypted prefs
        val oauth2 = newOAuthManager()
        val responder2 = newResponder(oauth2)
        assertFalse(responder2.hasInitializedSession())

        val recoveredListResp = responder2.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject().put("jsonrpc", "2.0").put("id", 4).put("method", "tools/list").toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "content-type" to "application/json",
                    "mcp-session-id" to sessionA
                )
            )
        )
        assertEquals(200, recoveredListResp.status)
        assertTrue(responder2.hasInitializedSession())
        assertEquals("2025-06-18", recoveredListResp.headers["MCP-Protocol-Version"])

        val recoveredCallResp = responder2.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject()
                    .put("jsonrpc", "2.0")
                    .put("id", 5)
                    .put("method", "tools/call")
                    .put(
                        "params",
                        JSONObject()
                            .put("name", "snow_device_storage_summary")
                            .put("arguments", JSONObject())
                    )
                    .toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "content-type" to "application/json",
                    "mcp-session-id" to sessionA
                )
            )
        )
        assertEquals(200, recoveredCallResp.status)
        assertFalse(JSONObject(recoveredCallResp.bodyText()).getJSONObject("result").getBoolean("isError"))

        // 6. Strict rejection of forged / cross-client / cross-family / closed session IDs
        val forgedResp = responder2.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject().put("jsonrpc", "2.0").put("id", 6).put("method", "tools/list").toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "content-type" to "application/json",
                    "mcp-session-id" to "mcp_and_forged_nonce.bad_hmac_tag"
                )
            )
        )
        assertTrue(forgedResp.status == 403 || forgedResp.status == 404)

        val (_, _, tokenB) = issueAccessToken(oauth2, responder2, "Claude Mobile B")
        val crossClientResp = responder2.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject().put("jsonrpc", "2.0").put("id", 7).put("method", "tools/list").toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenB",
                    "content-type" to "application/json",
                    "mcp-session-id" to sessionA
                )
            )
        )
        assertEquals(403, crossClientResp.status)

        // Same client A with a fresh authorization grant (different familyId) MUST NOT hijack sessionA
        val regAgainToken = run {
            val cidA = oauth2.validateBearerHeader("Bearer $tokenA", "https://$hubHost/u/${devKey.snowId}/mcp").clientId!!
            val verifier = "V2_${UUID.randomUUID().toString().replace("-", "")}_" + "b".repeat(20)
            val challenge = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
            val auth2 = responder2.handleForwardedHttp(
                req(
                    "GET",
                    "/oauth/authorize",
                    query = "response_type=code&client_id=$cidA&redirect_uri=${URLEncoder.encode("claude://oauth/callback", "UTF-8")}&code_challenge=$challenge&code_challenge_method=S256&scope=claudeai"
                )
            )
            val pending2 = oauth2.listPendingConsents().last { it.clientId == cidA }
            assertTrue(oauth2.approveAuthorization(pending2.requestId))
            val pollTok2 = Regex("""pollTok="([^"]+)"""").find(auth2.bodyText())!!.groupValues[1]
            val poll2 = responder2.handleForwardedHttp(
                req("GET", "/oauth/status", query = "request_id=${pending2.requestId}&poll_token=$pollTok2")
            )
            val code2 = JSONObject(poll2.bodyText()).getString("redirect_url").substringAfter("code=").substringBefore("&")
            val tok2 = responder2.handleForwardedHttp(
                req(
                    "POST",
                    "/oauth/token",
                    body = "grant_type=authorization_code&client_id=$cidA&code=$code2&redirect_uri=${URLEncoder.encode("claude://oauth/callback", "UTF-8")}&code_verifier=$verifier",
                    headers = mapOf("content-type" to "application/x-www-form-urlencoded")
                )
            )
            JSONObject(tok2.bodyText()).getString("access_token")
        }
        val crossFamilyResp = responder2.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject().put("jsonrpc", "2.0").put("id", 8).put("method", "tools/list").toString(),
                headers = mapOf(
                    "authorization" to "Bearer $regAgainToken",
                    "content-type" to "application/json",
                    "mcp-session-id" to sessionA
                )
            )
        )
        assertEquals(403, crossFamilyResp.status)

        // DELETE /mcp permanently closes persisted session so restart cannot replay it
        val delResp = responder2.handleForwardedHttp(
            req(
                "DELETE",
                "/mcp",
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "mcp-session-id" to sessionA
                )
            )
        )
        assertEquals(200, delResp.status)
        val oauth3 = newOAuthManager()
        val responder3 = newResponder(oauth3)
        val afterDeleteResp = responder3.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject().put("jsonrpc", "2.0").put("id", 9).put("method", "tools/list").toString(),
                headers = mapOf(
                    "authorization" to "Bearer $tokenA",
                    "content-type" to "application/json",
                    "mcp-session-id" to sessionA
                )
            )
        )
        assertEquals(404, afterDeleteResp.status)
    }

    @Test
    fun fix2_oauthMetadataScopesResourceHostCaseParityAndForwarder15sHeartbeatReconnect() = runBlocking {
        val devKey = DeviceKeyIdentity.generate()
        val oauth = AndroidOAuthManager(
            context = context,
            deviceSnowIdProvider = { devKey.snowId },
            defaultPublicBaseUrlProvider = { "https://Hub.Snow.Test" },
            keyProvider = InMemoryAesKeyProvider()
        )
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "android-dev-v714" },
            localSnowIdProvider = { devKey.snowId },
            localCapabilityDispatcher = AndroidCapabilityDispatcher(context) { null }
        )

        val expectedScopes = setOf(
            "snow:mcp", "claudeai", "mcp", "read", "write",
            "snow:read", "snow:write", "snow:execute", "snow:mesh"
        )

        val prMeta = responder.handleForwardedHttp(
            McpHttpRequest(
                method = "GET",
                subpath = "/.well-known/oauth-protected-resource",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to "Hub.Snow.Test")
            )
        )
        assertEquals(200, prMeta.status)
        val prScopesArr = JSONObject(prMeta.bodyText()).getJSONArray("scopes_supported")
        val prScopes = (0 until prScopesArr.length()).map { prScopesArr.getString(it) }.toSet()
        assertEquals(expectedScopes, prScopes)

        val asMeta = responder.handleForwardedHttp(
            McpHttpRequest(
                method = "GET",
                subpath = "/.well-known/oauth-authorization-server",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to "Hub.Snow.Test")
            )
        )
        assertEquals(200, asMeta.status)
        val asScopesArr = JSONObject(asMeta.bodyText()).getJSONArray("scopes_supported")
        val asScopes = (0 until asScopesArr.length()).map { asScopesArr.getString(it) }.toSet()
        assertEquals(expectedScopes, asScopes)

        // OIDC-only client gets least privilege snow:read, and host-case / trailing-slash normalization matches
        fun oReq(method: String, subpath: String, query: String = "", body: String = "", headers: Map<String, String> = emptyMap()) =
            McpHttpRequest(
                method = method,
                subpath = subpath,
                query = query,
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to "Hub.Snow.Test") + headers,
                body = body.toByteArray(StandardCharsets.UTF_8)
            )

        val reg = oauth.handleRegister(
            oReq(
                "POST",
                "/oauth/register",
                body = JSONObject()
                    .put("client_name", "OIDC Client")
                    .put("redirect_uris", JSONArray().put("https://client.example/cb"))
                    .put("scope", "openid profile email")
                    .put("token_endpoint_auth_method", "none")
                    .toString(),
                headers = mapOf("content-type" to "application/json")
            )
        )
        assertEquals(201, reg.status)
        val cid = JSONObject(reg.bodyText()).getString("client_id")
        val verifier = "V3_${UUID.randomUUID().toString().replace("-", "")}_" + "c".repeat(20)
        val challenge = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
        val mixedCaseResource = "https://HUB.SNOW.TEST/u/${devKey.snowId}/mcp/"
        val authPage = oauth.handleAuthorize(
            oReq(
                "GET",
                "/oauth/authorize",
                query = "response_type=code&client_id=$cid&redirect_uri=${URLEncoder.encode("https://client.example/cb", "UTF-8")}&code_challenge=$challenge&code_challenge_method=S256&scope=openid+profile&resource=${URLEncoder.encode(mixedCaseResource, "UTF-8")}"
            )
        )
        assertEquals(200, authPage.status)
        val pending = oauth.listPendingConsents().single()
        assertTrue(oauth.approveAuthorization(pending.requestId))
        val pollTok = Regex("""pollTok="([^"]+)"""").find(authPage.bodyText())!!.groupValues[1]
        val statusResp = oauth.handleAuthorizeStatus(oReq("GET", "/oauth/status", query = "request_id=${pending.requestId}&poll_token=$pollTok"))
        val code = JSONObject(statusResp.bodyText()).getString("redirect_url").substringAfter("code=").substringBefore("&")
        val tokResp = oauth.handleToken(
            oReq(
                "POST",
                "/oauth/token",
                body = "grant_type=authorization_code&client_id=$cid&code=$code&redirect_uri=${URLEncoder.encode("https://client.example/cb", "UTF-8")}&code_verifier=$verifier&resource=${URLEncoder.encode("https://hub.snow.test/u/${devKey.snowId}/mcp", "UTF-8")}",
                headers = mapOf("content-type" to "application/x-www-form-urlencoded")
            )
        )
        assertEquals(200, tokResp.status)
        val accessTok = JSONObject(tokResp.bodyText()).getString("access_token")

        val normLower = oauth.validateBearerHeader("Bearer $accessTok", "https://hub.snow.test/u/${devKey.snowId}/mcp")
        assertTrue(normLower.valid)
        assertEquals(setOf("snow:read"), normLower.scopes)

        val normUpperSlash = oauth.validateBearerHeader("Bearer $accessTok", "HTTPS://HUB.SNOW.TEST/u/${devKey.snowId}/mcp///")
        assertTrue(normUpperSlash.valid)

        val wrongHost = oauth.validateBearerHeader("Bearer $accessTok", "https://evil.snow.test/u/${devKey.snowId}/mcp")
        assertFalse(wrongHost.valid)
        assertEquals(401, wrongHost.httpStatus)

        val wrongSnowPath = oauth.validateBearerHeader("Bearer $accessTok", "https://hub.snow.test/u/SNW-OTHR-0000/mcp")
        assertFalse(wrongSnowPath.valid)
        assertEquals(401, wrongSnowPath.httpStatus)

        // Verify AndroidMcpRelayForwarder default heartbeatIntervalMs == 15_000L & immediate reconnect on network restore
        val hubPort = freeTcpPort()
        val stopFlag = AtomicBoolean(false)
        val httpSock = ServerSocket(hubPort).apply { reuseAddress = true }
        val httpThread = Thread {
            while (!stopFlag.get()) {
                val s = try { httpSock.accept() } catch (_: Exception) { break }
                s.use { sock ->
                    val r = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))
                    val line = r.readLine() ?: return@use
                    var cl = 0
                    while (true) {
                        val h = r.readLine() ?: break
                        if (h.isEmpty()) break
                        if (h.lowercase().startsWith("content-length:")) cl = h.substringAfter(":").trim().toIntOrNull() ?: 0
                    }
                    if (cl > 0) r.read(CharArray(cl), 0, cl)
                    val path = line.split(" ").getOrNull(1).orEmpty().substringBefore("?")
                    val body = when (path) {
                        "/v1/hub/challenge" -> JSONObject()
                            .put("challenge_id", "ch-fwd")
                            .put("nonce", "n-fwd")
                            .put("expires_at", (System.currentTimeMillis() / 1000L) + 120L)
                            .put("audience", "render-hub-tunnel")
                        "/v1/hub/session" -> JSONObject().put("token", "tok-fwd").put("expires_in", 300)
                        else -> JSONObject().put("error", "not_found")
                    }.toString().toByteArray(StandardCharsets.UTF_8)
                    sock.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
                    sock.getOutputStream().write(body)
                    sock.getOutputStream().flush()
                }
            }
        }.apply { isDaemon = true; start() }

        val wsConnectCount = AtomicInteger(0)
        val firstConnectLatch = CountDownLatch(1)
        val reconnectLatch = CountDownLatch(1)
        val activeConn = AtomicReference<org.java_websocket.WebSocket?>(null)
        val wsServer = object : WebSocketServer(InetSocketAddress("127.0.0.1", freeTcpPort())) {
            override fun onStart() {}
            override fun onOpen(conn: org.java_websocket.WebSocket, handshake: ClientHandshake) {
                activeConn.set(conn)
            }
            override fun onClose(conn: org.java_websocket.WebSocket, code: Int, reason: String?, remote: Boolean) {}
            override fun onMessage(conn: org.java_websocket.WebSocket, message: String) {
                val obj = JSONObject(message)
                if (obj.optString("type") == "hello") {
                    conn.send(
                        JSONObject()
                            .put("type", "hello_ack")
                            .put("success", true)
                            .put("snow_id", devKey.snowId)
                            .toString()
                    )
                    val count = wsConnectCount.incrementAndGet()
                    if (count == 1) firstConnectLatch.countDown()
                    if (count >= 2) reconnectLatch.countDown()
                }
            }
            override fun onError(conn: org.java_websocket.WebSocket?, ex: Exception?) {}
        }.apply { isReuseAddr = true; start() }
        Thread.sleep(120)

        val wsClient = OkHttpClient()
        val fwdScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val forwarder = AndroidMcpRelayForwarder(
            hubHttpUrlProvider = { "http://127.0.0.1:$hubPort" },
            deviceIdProvider = { "android-dev-v714" },
            deviceKeyProvider = { devKey },
            responder = responder,
            allowInsecureLocalhostForTest = true,
            autoReconnect = true,
            baseBackoffMs = 20_000L, // deliberately long backoff to prove immediate network-available recovery bypasses backoff
            maxBackoffMs = 30_000L,
            scope = fwdScope,
            webSocketFactory = { req, listener ->
                val wsReq = req.newBuilder().url("ws://127.0.0.1:${wsServer.port}/v1/tunnel").build()
                wsClient.newWebSocket(wsReq, listener)
            }
        )
        assertEquals(15_000L, forwarder.heartbeatIntervalMs)
        try {
            forwarder.start()
            assertTrue("Initial MCP forwarder connect failed", firstConnectLatch.await(5, TimeUnit.SECONDS))
            val waitOnline = System.currentTimeMillis() + 3_000L
            while (!forwarder.isConnected() && System.currentTimeMillis() < waitOnline) delay(25L)
            assertTrue(forwarder.isConnected())

            // Drop socket abruptly to simulate app-switch network drop while backoff would wait 20s
            activeConn.get()?.close(1001, "Simulated app switch drop")
            val waitDrop = System.currentTimeMillis() + 3_000L
            while (forwarder.isConnected() && System.currentTimeMillis() < waitDrop) delay(25L)
            assertFalse(forwarder.isConnected())

            // OS NetworkCallback.onAvailable triggers immediate reconnect check (< 3s, bypassing 20s backoff)
            forwarder.ensureConnectedOnNetworkAvailable()
            assertTrue("MCP forwarder must immediately reconnect on NetworkCallback", reconnectLatch.await(4, TimeUnit.SECONDS))
        } finally {
            forwarder.stop()
            fwdScope.cancel()
            wsServer.stop()
            stopFlag.set(true)
            try { httpSock.close() } catch (_: Exception) {}
            httpThread.join(1000)
        }
    }

    @Test
    fun fix1_serviceRelaySupervisorWiredPairRequestDispatcherAndPreservesOnlineHubOnPeerTimeout() = runBlocking {
        val devKeyHost = DeviceKeyIdentity.generate()
        val devKeyClient = DeviceKeyIdentity.generate()
        val hostCertStore = InMemoryPeerHostCertStorage()
        val hostCert = AndroidSelfSignedCertGenerator.loadOrCreate(hostCertStore)
        val clientCertStore = InMemoryPeerHostCertStorage()
        val clientCert = AndroidSelfSignedCertGenerator.loadOrCreate(clientCertStore)

        val relayPort = freeTcpPort()
        val tunnels = java.util.concurrent.ConcurrentHashMap<String, org.java_websocket.WebSocket>()
        val relayServer = object : WebSocketServer(InetSocketAddress("127.0.0.1", relayPort)) {
            override fun onStart() {}
            override fun onOpen(conn: org.java_websocket.WebSocket, handshake: ClientHandshake) {}
            override fun onClose(conn: org.java_websocket.WebSocket, code: Int, reason: String?, remote: Boolean) {
                tunnels.entries.removeIf { it.value === conn }
            }
            override fun onMessage(conn: org.java_websocket.WebSocket, message: String) {
                val json = JSONObject(message)
                when (json.optString("type")) {
                    "hello" -> {
                        val devId = json.optString("device_id")
                        if (devId.isNotBlank()) tunnels[devId] = conn
                        conn.send(
                            JSONObject()
                                .put("type", "hello_ack")
                                .put("success", true)
                                .put("network_id", "")
                                .put("network_ids", JSONArray())
                                .put("peer_snow_ids", JSONArray())
                                .toString()
                        )
                    }
                    "relay_frame" -> {
                        val target = json.optString("target")
                        val src = tunnels.entries.firstOrNull { it.value === conn }?.key ?: ""
                        val targetConn = tunnels[target]
                        if (targetConn != null) {
                            targetConn.send(
                                JSONObject()
                                    .put("type", "relay_frame")
                                    .put("source", src)
                                    .put("payload_b64", json.getString("payload_b64"))
                                    .toString()
                            )
                        } else {
                            conn.send(
                                JSONObject()
                                    .put("type", "relay_error")
                                    .put("error_code", "PEER_OFFLINE")
                                    .put("target", target)
                                    .put("message", "Peer '$target' is offline.")
                                    .toString()
                            )
                        }
                    }
                }
            }
            override fun onError(conn: org.java_websocket.WebSocket?, ex: Exception?) {}
        }.apply { isReuseAddr = true; start() }
        Thread.sleep(150)

        val hubPort = freeTcpPort()
        val hubStop = AtomicBoolean(false)
        val hubSock = ServerSocket(hubPort).apply { reuseAddress = true }
        val rdvOpenCount = AtomicInteger(0)
        val hubThread = Thread {
            while (!hubStop.get()) {
                val s = try { hubSock.accept() } catch (_: Exception) { break }
                s.use { sock ->
                    val r = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))
                    val line = r.readLine() ?: return@use
                    var cl = 0
                    while (true) {
                        val h = r.readLine() ?: break
                        if (h.isEmpty()) break
                        if (h.lowercase().startsWith("content-length:")) cl = h.substringAfter(":").trim().toIntOrNull() ?: 0
                    }
                    if (cl > 0) r.read(CharArray(cl), 0, cl)
                    val path = line.split(" ").getOrNull(1).orEmpty().substringBefore("?")
                    val body = when (path) {
                        "/v1/hub/challenge" -> JSONObject()
                            .put("challenge_id", "ch-svc")
                            .put("nonce", "n-svc")
                            .put("expires_at", (System.currentTimeMillis() / 1000L) + 120L)
                            .put("audience", "render-hub-tunnel")
                        "/v1/hub/session" -> JSONObject().put("token", "tok-hub-svc").put("expires_in", 300)
                        "/v1/rendezvous/open" -> {
                            rdvOpenCount.incrementAndGet()
                            JSONObject().put("rendezvous_id", "rdv-v714-ok")
                        }
                        else -> JSONObject().put("error", "not_found")
                    }.toString().toByteArray(StandardCharsets.UTF_8)
                    sock.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
                    sock.getOutputStream().write(body)
                    sock.getOutputStream().flush()
                }
            }
        }.apply { isDaemon = true; start() }

        val hostDevId = DeviceIdentity.getOrCreate(context).deviceId
        val wsClient = OkHttpClient()
        val relayWsUrl = "ws://127.0.0.1:$relayPort/v1/tunnel"
        val svc = SnowForegroundService().apply {
            attachContextToService(this, context)
            peerHostCertStorageOverrideForTest = hostCertStore
            certPinStorageOverrideForTest = InMemoryCertPinStorage()
            relayTokenStorageOverrideForTest = InMemoryTokenStorage()
            peerHostTokenStorageOverrideForTest = InMemoryTokenStorage()
            deviceKeyIdentityOverrideForTest = devKeyHost
            hubHttpBaseOverrideForTest = "http://127.0.0.1:$hubPort"
            peerHostPortOverrideForTest = freeTcpPort()
            peerMediaPortOverrideForTest = freeTcpPort()
            relayWebSocketFactoryOverrideForTest = { req, listener ->
                val targetUrl = req.newBuilder().url(relayWsUrl).build()
                wsClient.newWebSocket(targetUrl, listener)
            }
        }
        val repo = SnowUiRepository.getInstance(context).apply {
            tokenStorageOverrideForTest = svc.relayTokenStorageOverrideForTest
            certPinStorageOverrideForTest = svc.certPinStorageOverrideForTest
            peerHostCertStorageOverrideForTest = hostCertStore
            hubUrlOverrideForTest = "http://127.0.0.1:$hubPort"
            bindService(svc)
        }
        context.getSharedPreferences(SnowUiRepository.PREFS_SETTINGS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENABLED, true)
            .putString(SnowUiRepository.PREF_KEY_REMOTE_RELAY_ENDPOINT, relayWsUrl)
            .putString("default_hub_url", "http://127.0.0.1:$hubPort")
            .apply()

        var clockNow = 1_000_000L
        svc.peerHostManager.clockMillis = { clockNow }
        svc.peerHostManager.localIpEnumeratorForTest = { emptyList() }
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            // 1. preparePeerHostPairingQr awaits ONLINE_RELAYED alongside registerRendezvousSlotSync!
            val qrLatch = CountDownLatch(1)
            var qrOut: String? = null
            var qrErr: String? = null
            repo.preparePeerHostPairingQr(includePin = true) { qr, err ->
                qrOut = qr
                qrErr = err
                qrLatch.countDown()
            }
            assertTrue("preparePeerHostPairingQr timed out", qrLatch.await(8, TimeUnit.SECONDS))
            assertNull("QR error unexpected: $qrErr", qrErr)
            assertNotNull(qrOut)
            assertTrue(rdvOpenCount.get() >= 1)
            assertNotNull(svc.relayClient)
            assertEquals(ReachabilityState.ONLINE_RELAYED, svc.relayClient!!.reachabilityState.value)

            // 2. createConfiguredRelayClient wires pairingRequestDispatcher unconditionally and verifies PIN + 3-attempt lockout!
            val (hostRelay, prepErr) = svc.createConfiguredRelayClient(
                endpoint = relayWsUrl,
                overrideHubToken = "tok-hub-svc"
            )
            assertNull(prepErr)
            assertNotNull(hostRelay)
            assertNotNull("pairingRequestDispatcher must be wired unconditionally", hostRelay!!.pairingRequestDispatcher)
            svc.relayClient?.disconnect()
            svc.relayClient = hostRelay

            val clientId = "4b8b8e21-2222-4222-8222-222222222222"
            val clientRelay = RelayClient(
                relayUrl = relayWsUrl,
                deviceId = clientId,
                groupId = hostDevId,
                ticket = "",
                targetPeerId = hostDevId,
                certPinStorage = InMemoryCertPinStorage(),
                expectedPeerFingerprint = hostCert.fingerprint,
                isClientMode = (clientId < hostDevId),
                scope = scope,
                bootstrapToken = "bs-tok-v714",
                snowId = devKeyClient.snowId
            ).apply {
                keyManagers = clientCert.keyManagers
            }

            val tunnelUpLatch = CountDownLatch(1)
            clientRelay.onTunnelEstablished = { tunnelUpLatch.countDown() }
            hostRelay.connect()
            delay(150L)
            clientRelay.connect()
            assertTrue("E2E standby tunnel must establish", tunnelUpLatch.await(5, TimeUnit.SECONDS))

            // 3 invalid PIN attempts -> 3rd triggers PAIRING_LOCKED
            val pin1 = svc.peerHostManager.generatePairingPin()
            assertEquals(6, pin1.length)
            val wrongPin = if (pin1 == "000000") "999999" else "000000"
            for (attempt in 1..3) {
                val respLatch = CountDownLatch(1)
                val respRef = AtomicReference<SnowMessage>()
                assertTrue(
                    clientRelay.sendRequest(
                        "pair_request",
                        mapOf("device_id" to clientId, "device_name" to "Peer Phone", "pin" to wrongPin)
                    ) { msg ->
                        respRef.set(msg)
                        respLatch.countDown()
                    }
                )
                assertTrue(respLatch.await(4, TimeUnit.SECONDS))
                val err = respRef.get().error
                assertNotNull(err)
                assertNotEquals(ErrorCode.UNSUPPORTED_ACTION, err!!.code)
                if (attempt < 3) {
                    assertEquals(ErrorCode.INVALID_PIN, err.code)
                } else {
                    assertEquals(ErrorCode.PAIRING_LOCKED, err.code)
                }
            }

            // Advance clock past lockout cooldown, generate new PIN, valid pair_request MUST succeed
            clockNow += AndroidPeerHostManager.LOCKOUT_COOLDOWN_MS + 1_000L
            val validPin = svc.peerHostManager.generatePairingPin()
            assertEquals(6, validPin.length)
            val okLatch = CountDownLatch(1)
            val okRef = AtomicReference<SnowMessage>()
            assertTrue(
                clientRelay.sendRequest(
                    "pair_request",
                    mapOf("device_id" to clientId, "device_name" to "Peer Phone", "pin" to validPin)
                ) { msg ->
                    okRef.set(msg)
                    okLatch.countDown()
                }
            )
            assertTrue(okLatch.await(4, TimeUnit.SECONDS))
            assertTrue("Valid relayed pair_request should succeed: ${okRef.get().error}", okRef.get().isSuccess)
            @Suppress("UNCHECKED_CAST")
            val dataMap = okRef.get().payload?.get("data") as? Map<String, Any?>
            assertEquals("peer", dataMap?.get("trust_tier"))
            assertFalse((dataMap?.get("auth_token") as? String).isNullOrBlank())

            clientRelay.disconnect()

            // 3. startRelayAndVerify MUST NOT call stopRelay() just because a single target peer timed out!
            svc.stopRelay()
            val offlineTarget = "offline-peer-timeout-test"
            svc.certPinStorageOverrideForTest!!.pinFingerprintForDevice(offlineTarget, clientCert.fingerprint)
            val (verifyOk, _) = svc.startRelayAndVerify(
                endpoint = relayWsUrl,
                targetDeviceId = offlineTarget,
                timeoutMs = 1_200L
            )
            assertFalse("Offline peer verification must report false", verifyOk)
            assertNotNull("Healthy Hub data_ws session must be preserved!", svc.relayClient)
            assertEquals(
                "Hub data_ws must remain ONLINE_RELAYED when single peer times out",
                ReachabilityState.ONLINE_RELAYED,
                svc.relayClient!!.reachabilityState.value
            )

            // 4. ensurePersistentRelaySupervisor starts/keeps data_ws when pinned peer exists
            svc.stopRelay()
            assertTrue(svc.isPersistentRelayEligible())
            svc.ensurePersistentRelaySupervisor()
            val supDeadline = System.currentTimeMillis() + 4_000L
            while (svc.relayClient?.reachabilityState?.value != ReachabilityState.ONLINE_RELAYED &&
                System.currentTimeMillis() < supDeadline
            ) {
                delay(40L)
            }
            assertEquals(ReachabilityState.ONLINE_RELAYED, svc.relayClient?.reachabilityState?.value)

            // 5. generatePeerHostPinAndAwaitRelay confirms ONLINE_RELAYED
            svc.stopRelay()
            val (pinAsync, relayReady) = repo.generatePeerHostPinAndAwaitRelay(timeoutMs = 3_500L)
            assertEquals(6, pinAsync?.length)
            assertTrue("generatePeerHostPinAndAwaitRelay must confirm ONLINE_RELAYED", relayReady)
            assertEquals(ReachabilityState.ONLINE_RELAYED, svc.relayClient?.reachabilityState?.value)
        } finally {
            svc.stopRelay()
            svc.peerHostManager.disableHostMode()
            repo.unbindService()
            scope.cancel()
            relayServer.stop()
            hubStop.set(true)
            try { hubSock.close() } catch (_: Exception) {}
            hubThread.join(1000)
        }
    }

    @Test
    fun fix3_androidFileHandlerAsyncDownloadEmitsCompletedAndFailedFileTransferUpdates() = runBlocking {
        val cert = AndroidSelfSignedCertGenerator.loadOrCreate(InMemoryPeerHostCertStorage())
        val serverTokens = InMemoryTokenStorage().apply {
            saveTokenForDevice("android-rx", "xfer-tok-1")
        }
        val senderStagingDir = File(tempDir, "sender_staging").apply { mkdirs() }
        val mediaPort = freeTcpPort()
        val mediaServer = AndroidPeerMediaServer(
            requestedPort = mediaPort,
            sslContext = cert.sslContext,
            tokenStorage = serverTokens,
            storageRootDir = senderStagingDir
        )
        assertTrue(mediaServer.start())

        val clientPins = InMemoryCertPinStorage().apply {
            pinFingerprint(cert.fingerprint)
            pinFingerprintForDevice("127.0.0.1", cert.fingerprint)
            pinFingerprintForDevice("pc-sender-1", cert.fingerprint)
        }
        val clientTokens = InMemoryTokenStorage().apply {
            saveToken("xfer-tok-1")
            saveTokenForDevice("pc-sender-1", "xfer-tok-1")
        }
        val transferClient = FileTransferClient(
            context = context,
            deviceId = "android-rx",
            certPinStorage = clientPins,
            tokenStorage = clientTokens,
            useTls = true,
            targetDeviceIdProvider = { "pc-sender-1" }
        )

        val fileHandler = AndroidFileHandler(
            context = context,
            transferClientProvider = { transferClient }
        )

        val payloadBytes = "SNOW v7.1.4 async file transfer payload verify SHA256".toByteArray(StandardCharsets.UTF_8)
        val srcFile = File(tempDir, "pc_to_android.txt").apply { writeBytes(payloadBytes) }
        val expectedSha = FileTransferClient.computeSha256(srcFile)
        val serverTxId = mediaServer.registerDownloadTransfer(
            deviceId = "android-rx",
            file = srcFile,
            sha256 = expectedSha
        ).transferId

        try {
            // 1. Success path: async=true returns accepted immediately, then delivers COMPLETED with bytes_downloaded, sha256, saved_path
            val completedUpdates = CopyOnWriteArrayList<Map<String, Any?>>()
            val completedLatch = CountDownLatch(1)
            val acceptedRes = fileHandler.handleFileSendRequest(
                data = mapOf(
                    "transfer_id" to serverTxId,
                    "file_name" to "pc_to_android.txt",
                    "sha256" to expectedSha,
                    "transfer_port" to mediaPort,
                    "async" to true,
                    "relay_source_id" to "pc-sender-1"
                ),
                serverHost = "127.0.0.1",
                defaultTransferPort = mediaPort,
                completionNotifier = { update ->
                    completedUpdates.add(update)
                    completedLatch.countDown()
                }
            )
            assertEquals("accepted", acceptedRes["status"])
            assertEquals(true, acceptedRes["accepted"])
            assertTrue("Async COMPLETED file_transfer_update not delivered", completedLatch.await(8, TimeUnit.SECONDS))

            val comp = completedUpdates.single()
            assertEquals(serverTxId, comp["transfer_id"])
            assertEquals("COMPLETED", comp["status"])
            assertEquals(payloadBytes.size.toLong(), (comp["bytes_downloaded"] as Number).toLong())
            assertEquals(expectedSha, comp["sha256"])
            assertEquals("pc-sender-1", comp["target_device_id"])
            val savedPath = comp["saved_path"] as? String
            assertFalse("saved_path must not be blank", savedPath.isNullOrBlank())
            assertNull(comp["error"])
            assertTrue(File(savedPath!!).exists())
            assertEquals(payloadBytes.toList(), File(savedPath).readBytes().toList())

            // 2. Failure path: wrong SHA-256 -> async=true returns accepted, then delivers FAILED with error & bytes_downloaded=0
            val txFailId = mediaServer.registerDownloadTransfer(
                deviceId = "android-rx",
                file = srcFile,
                sha256 = expectedSha
            ).transferId
            val failedUpdates = CopyOnWriteArrayList<Map<String, Any?>>()
            val failedLatch = CountDownLatch(1)
            val acceptedFail = fileHandler.handleFileSendRequest(
                data = mapOf(
                    "transfer_id" to txFailId,
                    "file_name" to "pc_to_android_bad.txt",
                    "sha256" to "0".repeat(64),
                    "transfer_port" to mediaPort,
                    "async" to true,
                    "relay_source_id" to "pc-sender-1"
                ),
                serverHost = "127.0.0.1",
                defaultTransferPort = mediaPort,
                completionNotifier = { update ->
                    failedUpdates.add(update)
                    failedLatch.countDown()
                }
            )
            assertEquals("accepted", acceptedFail["status"])
            assertTrue("Async FAILED file_transfer_update not delivered", failedLatch.await(8, TimeUnit.SECONDS))

            val fail = failedUpdates.single()
            assertEquals(txFailId, fail["transfer_id"])
            assertEquals("FAILED", fail["status"])
            assertEquals(0L, (fail["bytes_downloaded"] as Number).toLong())
            assertNull(fail["saved_path"])
            assertFalse((fail["error"] as? String).isNullOrBlank())

            // 3. Verify SnowForegroundService.transferStatusReporter delivers file_transfer_update over active RelayClient
            val svc = SnowForegroundService().apply {
                attachContextToService(this, context)
                peerHostCertStorageOverrideForTest = InMemoryPeerHostCertStorage()
                certPinStorageOverrideForTest = InMemoryCertPinStorage()
                relayTokenStorageOverrideForTest = InMemoryTokenStorage()
                peerHostTokenStorageOverrideForTest = InMemoryTokenStorage()
            }
            val relayPort = freeTcpPort()
            val tunnels = java.util.concurrent.ConcurrentHashMap<String, org.java_websocket.WebSocket>()
            val relayServer = object : WebSocketServer(InetSocketAddress("127.0.0.1", relayPort)) {
                override fun onStart() {}
                override fun onOpen(conn: org.java_websocket.WebSocket, handshake: ClientHandshake) {}
                override fun onClose(conn: org.java_websocket.WebSocket, code: Int, reason: String?, remote: Boolean) {
                    tunnels.entries.removeIf { it.value === conn }
                }
                override fun onMessage(conn: org.java_websocket.WebSocket, message: String) {
                    val json = JSONObject(message)
                    when (json.optString("type")) {
                        "hello" -> {
                            tunnels[json.optString("device_id")] = conn
                            conn.send(JSONObject().put("type", "hello_ack").put("success", true).toString())
                        }
                        "relay_frame" -> {
                            val target = json.optString("target")
                            val src = tunnels.entries.firstOrNull { it.value === conn }?.key ?: ""
                            tunnels[target]?.send(
                                JSONObject()
                                    .put("type", "relay_frame")
                                    .put("source", src)
                                    .put("payload_b64", json.getString("payload_b64"))
                                    .toString()
                            )
                        }
                    }
                }
                override fun onError(conn: org.java_websocket.WebSocket?, ex: Exception?) {}
            }.apply { isReuseAddr = true; start() }
            Thread.sleep(120)

            val relayScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            val rxRelayCert = AndroidSelfSignedCertGenerator.loadOrCreate(InMemoryPeerHostCertStorage())
            val pcRelayCert = AndroidSelfSignedCertGenerator.loadOrCreate(InMemoryPeerHostCertStorage())
            val rxPinStore = InMemoryCertPinStorage().apply { pinFingerprintForDevice("pc-sender-1", pcRelayCert.fingerprint) }
            val pcPinStore = InMemoryCertPinStorage().apply { pinFingerprintForDevice("android-rx", rxRelayCert.fingerprint) }
            val rxRelay = RelayClient(
                relayUrl = "ws://127.0.0.1:$relayPort/v1/tunnel",
                deviceId = "android-rx",
                groupId = "",
                ticket = "",
                targetPeerId = "",
                certPinStorage = rxPinStore,
                isClientMode = false,
                scope = relayScope,
                hubToken = "tok-rx"
            ).apply { keyManagers = rxRelayCert.keyManagers }
            val pcRelay = RelayClient(
                relayUrl = "ws://127.0.0.1:$relayPort/v1/tunnel",
                deviceId = "pc-sender-1",
                groupId = "",
                ticket = "",
                targetPeerId = "android-rx",
                certPinStorage = pcPinStore,
                expectedPeerFingerprint = rxRelayCert.fingerprint,
                isClientMode = ("pc-sender-1" < "android-rx"),
                scope = relayScope,
                hubToken = "tok-pc"
            ).apply { keyManagers = pcRelayCert.keyManagers }

            val receivedAck = AtomicReference<Map<String, Any?>?>()
            val ackLatch = CountDownLatch(1)
            pcRelay.requestDispatcherWithSource = { _, action, data ->
                if (action == "file_transfer_update") {
                    receivedAck.set(data)
                    ackLatch.countDown()
                }
                mapOf("ok" to true) to null
            }

            try {
                val upLatch = CountDownLatch(1)
                pcRelay.onTunnelEstablished = { upLatch.countDown() }
                rxRelay.connect()
                delay(120)
                pcRelay.connect()
                assertTrue(upLatch.await(5, TimeUnit.SECONDS))

                svc.relayClient = rxRelay
                val stagedLocal = File(tempDir, "staged_relay_ack.bin").apply { writeBytes(payloadBytes) }
                svc.capabilityDispatcher.fileHandler.registerStagedRelayFile(
                    transferId = "tx-relay-ack-1",
                    file = stagedLocal,
                    sha256 = expectedSha,
                    sourceId = "pc-sender-1"
                )
                val dispatchRes = svc.capabilityDispatcher.dispatch(
                    action = "file_send_request",
                    data = mapOf(
                        "transfer_id" to "tx-relay-ack-1",
                        "file_name" to "staged_relay_ack.bin",
                        "sha256" to expectedSha,
                        "relay_staged" to true,
                        "relay_mode" to true,
                        "relay_source_id" to "pc-sender-1",
                        "async" to true
                    ),
                    serverHost = "relay",
                    defaultTransferPort = 8766
                )
                assertNull(dispatchRes.second)
                assertEquals("accepted", dispatchRes.first?.get("status"))
                assertTrue("Sender did not receive relayed file_transfer_update", ackLatch.await(8, TimeUnit.SECONDS))
                val ackMap = receivedAck.get()!!
                assertEquals("tx-relay-ack-1", ackMap["transfer_id"])
                assertEquals("COMPLETED", ackMap["status"])
                assertEquals(payloadBytes.size.toLong(), (ackMap["bytes_downloaded"] as Number).toLong())
                assertEquals(expectedSha, ackMap["sha256"])
                assertFalse((ackMap["saved_path"] as? String).isNullOrBlank())
            } finally {
                svc.relayClient = null
                rxRelay.disconnect()
                pcRelay.disconnect()
                relayScope.cancel()
                relayServer.stop()
            }
        } finally {
            mediaServer.stop()
        }
    }
}
