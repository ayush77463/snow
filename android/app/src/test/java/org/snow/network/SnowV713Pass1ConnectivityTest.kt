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
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.java_websocket.WebSocket
import org.java_websocket.handshake.ClientHandshake
import org.java_websocket.server.WebSocketServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.capabilities.LiveScreenStreamHandler
import org.snow.capabilities.ScreenQualityProfile
import org.snow.capabilities.ScreenTargetEndpoint
import org.snow.mcp.AndroidMcpRelayForwarder
import org.snow.mcp.AndroidMcpResponder
import org.snow.mcp.AndroidOAuthManager
import org.snow.mcp.McpHttpRequest
import org.snow.protocol.SnowMessage
import org.snow.security.AndroidSelfSignedCertGenerator
import org.snow.security.DeviceKeyIdentity
import org.snow.security.InMemoryAesKeyProvider
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.InMemoryPeerHostCertStorage
import org.snow.security.InMemoryTokenStorage
import org.snow.security.SnowTrustManager
import org.snow.security.TlsConfig
import org.snow.service.SnowForegroundService
import org.snow.transfer.FileTransferClient
import org.snow.ui.SavedDevice
import org.snow.ui.SnowUiRepository
import org.snow.ui.TargetDeviceType
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class SnowV713Pass1ConnectivityTest {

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

    @Before
    fun setUp() {
        mainExecutor = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainExecutor.asCoroutineDispatcher())
        resetRepoSingleton()
        prefsByName.clear()
        tempDir = File(System.getProperty("java.io.tmpdir"), "snow_v713_pass1_${UUID.randomUUID()}").apply { mkdirs() }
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
        resetRepoSingleton()
        Dispatchers.resetMain()
        mainExecutor.shutdownNow()
        tempDir.deleteRecursively()
    }

    @Test
    fun fix1_relayClientTracksHubRoutingAndUpdatesInBandWithoutReconnect() = runBlocking {
        val wsConnectCount = AtomicInteger(0)
        val receivedFrames = CopyOnWriteArrayList<JSONObject>()
        val relayPort = freeTcpPort()
        val helloLatch = CountDownLatch(1)

        val relayServer = object : WebSocketServer(InetSocketAddress("127.0.0.1", relayPort)) {
            override fun onStart() {}
            override fun onOpen(conn: WebSocket, handshake: ClientHandshake) {
                wsConnectCount.incrementAndGet()
            }
            override fun onClose(conn: WebSocket, code: Int, reason: String?, remote: Boolean) {}
            override fun onMessage(conn: WebSocket, message: String) {
                val obj = JSONObject(message)
                receivedFrames.add(obj)
                when (obj.optString("type")) {
                    "hello" -> {
                        conn.send(
                            JSONObject()
                                .put("type", "hello_ack")
                                .put("success", true)
                                .put("network_id", "SNW-NET-AAAA1111")
                                .put("network_ids", JSONArray().put("SNW-NET-AAAA1111"))
                                .put("peer_snow_ids", JSONArray())
                                .toString()
                        )
                        helloLatch.countDown()
                    }
                    "update_routing" -> {
                        conn.send(
                            JSONObject()
                                .put("type", "routing_updated")
                                .put("success", true)
                                .put("network_id", "SNW-NET-AAAA1111")
                                .put("network_ids", obj.optJSONArray("network_ids") ?: JSONArray().put("SNW-NET-AAAA1111"))
                                .put("peer_snow_ids", obj.optJSONArray("peer_snow_ids") ?: JSONArray())
                                .toString()
                        )
                    }
                }
            }
            override fun onError(conn: WebSocket?, ex: Exception?) {}
        }.apply {
            isReuseAddr = true
            start()
        }
        Thread.sleep(150)

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rc = RelayClient(
            relayUrl = "ws://127.0.0.1:$relayPort/v1/tunnel",
            deviceId = "phone-a",
            groupId = "SNW-NET-AAAA1111",
            ticket = "",
            targetPeerId = "pc-b",
            scope = scope,
            hubToken = "hub-tok-1",
            networkId = "SNW-NET-AAAA1111",
            snowId = "SNW-SELF-0001",
            networkIds = listOf("SNW-NET-AAAA1111"),
            peerSnowIds = emptyList()
        )
        try {
            rc.connect()
            assertTrue("Hub hello_ack did not arrive", helloLatch.await(5, TimeUnit.SECONDS))
            val deadline = System.currentTimeMillis() + 3_000L
            while (rc.reachabilityState.value != ReachabilityState.ONLINE_RELAYED && System.currentTimeMillis() < deadline) {
                delay(20L)
            }
            assertEquals(ReachabilityState.ONLINE_RELAYED, rc.reachabilityState.value)
            assertEquals(listOf("SNW-NET-AAAA1111"), rc.confirmedHubNetworkIds())
            assertTrue(rc.confirmedHubPeerSnowIds().isEmpty())

            // Adding a paired Snow ID must trigger needsRoutingRefresh == true
            assertTrue(rc.needsRoutingRefresh(listOf("SNW-NET-AAAA1111"), listOf("SNW-PEER-9999")))

            val updOk = rc.refreshRoutingOnHub(
                hubToken = "hub-tok-2",
                networkId = "SNW-NET-AAAA1111",
                networkIds = listOf("SNW-NET-AAAA1111"),
                peerSnowIds = listOf("SNW-PEER-9999"),
                timeoutMs = 4_000L
            )
            assertTrue("In-band routing refresh should succeed", updOk)
            assertEquals(1, wsConnectCount.get())
            assertTrue(receivedFrames.any { it.optString("type") == "update_routing" })
            assertEquals(listOf("SNW-PEER-9999"), rc.confirmedHubPeerSnowIds())
            assertFalse(rc.needsRoutingRefresh(listOf("SNW-NET-AAAA1111"), listOf("SNW-PEER-9999")))
        } finally {
            rc.disconnect()
            scope.cancel()
            relayServer.stop()
        }
    }

    @Test
    fun fix1_peerHostGeneratesCellularQrWithEmptyIpListAndRetries503Rendezvous() {
        val devKey = DeviceKeyIdentity.generate()
        val openAttempts = AtomicInteger(0)
        val hubPort = freeTcpPort()
        val serverSock = ServerSocket(hubPort).apply { reuseAddress = true }
        val stopFlag = java.util.concurrent.atomic.AtomicBoolean(false)
        val httpThread = Thread {
            while (!stopFlag.get()) {
                val sock = try {
                    serverSock.accept()
                } catch (_: Exception) {
                    break
                }
                sock.use { s ->
                    val reader = BufferedReader(InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8))
                    val reqLine = reader.readLine() ?: return@use
                    var contentLen = 0
                    while (true) {
                        val h = reader.readLine() ?: break
                        if (h.isEmpty()) break
                        if (h.lowercase().startsWith("content-length:")) {
                            contentLen = h.substringAfter(":").trim().toIntOrNull() ?: 0
                        }
                    }
                    if (contentLen > 0) {
                        val cbuf = CharArray(contentLen)
                        var readSoFar = 0
                        while (readSoFar < contentLen) {
                            val r = reader.read(cbuf, readSoFar, contentLen - readSoFar)
                            if (r <= 0) break
                            readSoFar += r
                        }
                    }
                    val path = reqLine.split(" ").getOrNull(1).orEmpty().substringBefore("?")
                    val (status, statusText, payload) = when (path) {
                        "/v1/hub/challenge" -> Triple(
                            200,
                            "OK",
                            JSONObject()
                                .put("challenge_id", "ch-1")
                                .put("nonce", "nonce-xyz")
                                .put("expires_at", (System.currentTimeMillis() / 1000L) + 120L)
                                .put("audience", "render-hub-tunnel")
                        )
                        "/v1/hub/session" -> Triple(
                            200,
                            "OK",
                            JSONObject().put("token", "hub-tok-cellular").put("expires_in", 300)
                        )
                        "/v1/rendezvous/open" -> {
                            val attempt = openAttempts.incrementAndGet()
                            if (attempt == 1) {
                                Triple(503, "Service Unavailable", JSONObject().put("error", "cold start"))
                            } else {
                                Triple(200, "OK", JSONObject().put("rendezvous_id", "rdv-5g-retry-ok"))
                            }
                        }
                        else -> Triple(404, "Not Found", JSONObject().put("error", "not_found"))
                    }
                    val bodyBytes = payload.toString().toByteArray(StandardCharsets.UTF_8)
                    val out = s.getOutputStream()
                    val header = "HTTP/1.1 $status $statusText\r\nContent-Type: application/json\r\nContent-Length: ${bodyBytes.size}\r\nConnection: close\r\n\r\n"
                    out.write(header.toByteArray(StandardCharsets.US_ASCII))
                    out.write(bodyBytes)
                    out.flush()
                }
            }
        }.apply {
            isDaemon = true
            start()
        }

        val mgr = AndroidPeerHostManager(InMemoryPeerHostCertStorage())
        mgr.localIpEnumeratorForTest = { emptyList() }
        mgr.hubHttpUrlProvider = { "http://127.0.0.1:$hubPort" }
        mgr.deviceKeyIdentityProvider = { devKey }
        mgr.localDeviceIdProvider = { "cell-phone-1" }

        val hostScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            mgr.setHostModeSettingEnabled(true)
            val started = mgr.enableHostMode(
                port = freeTcpPort(),
                tokenStorage = InMemoryTokenStorage(),
                dispatcher = AndroidCapabilityDispatcher(context) { null },
                localDeviceId = "cell-phone-1",
                parentScope = hostScope,
                mediaPort = freeTcpPort(),
                snowId = devKey.snowId,
                networkId = "SNW-NET-5G5G5G5G"
            )
            assertTrue(started)
            val rdvId = mgr.registerRendezvousSlotSync(pin = "654321", handshakeToken = "htok-5g", timeoutMs = 12_000L)
            assertEquals("rdv-5g-retry-ok", rdvId)
            assertEquals(2, openAttempts.get())

            val qrRaw = mgr.generatePairingQrJson(
                localDeviceId = "cell-phone-1",
                snowId = devKey.snowId,
                networkId = "SNW-NET-5G5G5G5G",
                version = 2,
                hubUrl = "http://127.0.0.1:$hubPort",
                rdvId = rdvId,
                includePin = true
            )
            assertNotNull("Cellular QR v2 must succeed with empty IP list when hubUrl + rdvId are set", qrRaw)
            val qrJson = JSONObject(qrRaw!!)
            assertEquals(2, qrJson.getInt("v"))
            assertEquals(0, qrJson.getJSONArray("ips").length())
            assertEquals("rdv-5g-retry-ok", qrJson.getString("rdv_id"))
            assertEquals("http://127.0.0.1:$hubPort", qrJson.getString("hub_url"))
        } finally {
            mgr.disableHostMode()
            hostScope.cancel()
            stopFlag.set(true)
            try { serverSock.close() } catch (_: Exception) {}
            httpThread.join(1000)
        }
    }

    @Test
    fun fix2_oauthCustomSchemesBasicAuthDiscoveryAndMcpResponderParity() = runBlocking {
        assertTrue(AndroidOAuthManager.validateRedirectUri("claude://oauth/callback"))
        assertTrue(AndroidOAuthManager.validateRedirectUri("com.anthropic.claude://cb"))
        assertFalse(AndroidOAuthManager.validateRedirectUri("javascript:alert(1)"))
        assertFalse(AndroidOAuthManager.validateRedirectUri("https://claude.ai/*"))
        assertFalse(AndroidOAuthManager.validateRedirectUri("https://claude.ai/cb#frag"))

        val devKey = DeviceKeyIdentity.generate()
        val oauth = AndroidOAuthManager(
            context = context,
            deviceSnowIdProvider = { devKey.snowId },
            defaultPublicBaseUrlProvider = { "https://hub.snow.test" },
            keyProvider = InMemoryAesKeyProvider()
        )
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "android-dev-1" },
            localSnowIdProvider = { devKey.snowId },
            localCapabilityDispatcher = AndroidCapabilityDispatcher(context) { null }
        )
        val fwd = AndroidMcpRelayForwarder(
            hubHttpUrlProvider = { "https://hub.snow.test" },
            deviceIdProvider = { "android-dev-1" },
            deviceKeyProvider = { devKey },
            responder = responder,
            autoReconnect = false
        )
        val normalizedPrPath = fwd.normalizeForwardedSubpath(
            "/.well-known/oauth-protected-resource/u/${devKey.snowId}/mcp",
            devKey.snowId
        )
        assertEquals("/.well-known/oauth-protected-resource", normalizedPrPath)
        val prDiscovery = responder.handleForwardedHttp(
            McpHttpRequest(
                method = "GET",
                subpath = normalizedPrPath,
                headers = mapOf(
                    "x-forwarded-proto" to "https",
                    "x-forwarded-host" to "hub.snow.test",
                    "x-forwarded-prefix" to "/u/${devKey.snowId}"
                )
            )
        )
        assertEquals(200, prDiscovery.status)
        assertTrue(prDiscovery.bodyText().contains("https://hub.snow.test/u/${devKey.snowId}/mcp"))

        fun req(method: String, subpath: String, query: String = "", body: String = "", headers: Map<String, String> = emptyMap()) =
            McpHttpRequest(
                method = method,
                subpath = subpath,
                query = query,
                headers = mapOf(
                    "x-forwarded-proto" to "https",
                    "x-forwarded-host" to "hub.snow.test",
                    "x-forwarded-prefix" to "/u/${devKey.snowId}"
                ) + headers,
                body = body.toByteArray()
            )

        // OPTIONS /mcp -> 204 CORS preflight; unauthenticated GET /mcp -> 401 with WWW-Authenticate
        val optResp = responder.handleForwardedHttp(req("OPTIONS", "/mcp"))
        assertEquals(204, optResp.status)
        assertEquals("*", optResp.headers["Access-Control-Allow-Origin"])

        val unauthGetMcpResp = responder.handleForwardedHttp(req("GET", "/mcp"))
        assertEquals(401, unauthGetMcpResp.status)
        assertTrue((unauthGetMcpResp.headers["WWW-Authenticate"] ?: "").contains("resource_metadata="))

        // Register client with client_secret_basic & custom redirect URI + claude scopes
        val regResp = oauth.handleRegister(
            req(
                "POST",
                "/oauth/register",
                body = JSONObject()
                    .put("client_name", "Claude iOS")
                    .put("redirect_uris", JSONArray().put("claude://oauth/callback"))
                    .put("scope", "openid profile email offline_access claudeai mcp:tools")
                    .put("token_endpoint_auth_method", "client_secret_basic")
                    .toString(),
                headers = mapOf("content-type" to "application/json")
            )
        )
        assertEquals(201, regResp.status)
        val regJson = JSONObject(regResp.bodyText())
        val clientId = regJson.getString("client_id")
        val clientSecret = regJson.getString("client_secret")

        val verifier = "v".repeat(48) + "_PkCe"
        val challenge = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
        val authQuery = "response_type=code&client_id=$clientId&redirect_uri=claude%3A%2F%2Foauth%2Fcallback&code_challenge=$challenge&code_challenge_method=S256&scope=claudeai+mcp%3Atools"
        val authPage = oauth.handleAuthorize(req("GET", "/oauth/authorize", query = authQuery))
        assertEquals(200, authPage.status)
        val authHtml = authPage.bodyText()
        assertTrue(authHtml.contains("snow://oauth/approve"))
        assertTrue(authHtml.contains("Check Now"))
        val pollTok = Regex("""pollTok="([^"]+)"""").find(authHtml)?.groupValues?.getOrNull(1)
        assertNotNull("Authorize page must embed pollTok for polling fallback", pollTok)

        val pendingReqId = oauth.listPendingConsents().single().requestId
        assertTrue(oauth.approveAuthorization(pendingReqId))
        val pollResp = oauth.handleAuthorizeStatus(
            req("GET", "/oauth/status", query = "request_id=$pendingReqId&poll_token=$pollTok")
        )
        assertEquals(200, pollResp.status)
        val redirectUrl = JSONObject(pollResp.bodyText()).getString("redirect_url")
        assertTrue(redirectUrl.startsWith("claude://oauth/callback?code="))
        val code = redirectUrl.substringAfter("code=").substringBefore("&")

        val basicCreds = Base64.getEncoder().encodeToString("$clientId:$clientSecret".toByteArray())
        val tokResp = oauth.handleToken(
            req(
                "POST",
                "/oauth/token",
                body = "grant_type=authorization_code&code=$code&redirect_uri=claude%3A%2F%2Foauth%2Fcallback&code_verifier=$verifier",
                headers = mapOf(
                    "authorization" to "Basic $basicCreds",
                    "content-type" to "application/x-www-form-urlencoded"
                )
            )
        )
        assertEquals(200, tokResp.status)
        val accessTok = JSONObject(tokResp.bodyText()).getString("access_token")

        val authGetMcpResp = responder.handleForwardedHttp(
            req("GET", "/mcp", headers = mapOf("authorization" to "Bearer $accessTok"))
        )
        assertEquals(405, authGetMcpResp.status)
        assertTrue((authGetMcpResp.headers["Allow"] ?: "").contains("POST"))

        assertFalse(responder.hasInitializedSession())
        val initResp = responder.handleForwardedHttp(
            req(
                "POST",
                "/mcp",
                body = JSONObject()
                    .put("jsonrpc", "2.0")
                    .put("id", 1)
                    .put("method", "initialize")
                    .put("params", JSONObject().put("protocolVersion", "2025-11-25"))
                    .toString(),
                headers = mapOf(
                    "authorization" to "Bearer $accessTok",
                    "content-type" to "application/json"
                )
            )
        )
        assertEquals(200, initResp.status)
        assertTrue(responder.hasInitializedSession())
    }

    @Test
    fun fix3_secondaryTokenUploadCommitCompositeDedupAndStrictTargetIsolation() = runBlocking {
        // 1. Secondary token store + user Downloads commit callback on AndroidPeerMediaServer
        val cert = AndroidSelfSignedCertGenerator.loadOrCreate(InMemoryPeerHostCertStorage())
        val primaryStore = InMemoryTokenStorage()
        val secondaryStore = InMemoryTokenStorage().apply {
            saveTokenForDevice("peer-b", "secondary-only-token")
        }
        val committedDir = File(tempDir, "Downloads_SNOW").apply { mkdirs() }
        val mediaPort = freeTcpPort()
        val mediaServer = AndroidPeerMediaServer(
            requestedPort = mediaPort,
            sslContext = cert.sslContext,
            tokenStorage = primaryStore,
            storageRootDir = File(tempDir, "internal_staging").apply { mkdirs() },
            secondaryTokenStorage = secondaryStore,
            commitReceivedFileCallback = { partFile, fileName ->
                val out = File(committedDir, fileName)
                partFile.copyTo(out, overwrite = true)
                out.absolutePath
            }
        )
        assertTrue(mediaServer.start())

        val pinStorage = InMemoryCertPinStorage().apply { pinFingerprintForDevice("host-a", cert.fingerprint) }
        val tm = SnowTrustManager(pinStorage, targetDeviceIdProvider = { "host-a" })
        val client = OkHttpClient.Builder()
            .sslSocketFactory(TlsConfig.createSslContext(tm).socketFactory, tm)
            .hostnameVerifier { _, _ -> true }
            .connectionPool(okhttp3.ConnectionPool(0, 1, TimeUnit.MILLISECONDS))
            .build()
        val srcFile = File(tempDir, "big_upload.bin").apply {
            writeBytes(ByteArray(260 * 1024) { (it % 251).toByte() })
        }
        val shaHex = FileTransferClient.computeSha256(srcFile)
        val base = "https://127.0.0.1:$mediaPort"
        try {
            val initJson = JSONObject()
                .put("file_name", "big_upload.bin")
                .put("file_size", srcFile.length())
                .put("sha256", shaHex)
                .toString()
            val txId = client.newCall(
                Request.Builder()
                    .url("$base/api/v1/transfers/init")
                    .addHeader("Authorization", "Bearer secondary-only-token")
                    .addHeader("X-Snow-Device-Id", "peer-b")
                    .post(initJson.toRequestBody("application/json".toMediaType()))
                    .build()
            ).execute().use { resp ->
                assertEquals(200, resp.code)
                JSONObject(resp.body?.string().orEmpty()).getString("transfer_id")
            }
            client.newCall(
                Request.Builder()
                    .url("$base/api/v1/transfers/upload/$txId")
                    .addHeader("Authorization", "Bearer secondary-only-token")
                    .addHeader("X-Snow-Device-Id", "peer-b")
                    .put(srcFile.readBytes().toRequestBody("application/octet-stream".toMediaType()))
                    .build()
            ).execute().use { resp ->
                assertEquals(200, resp.code)
                val bodyJson = JSONObject(resp.body?.string().orEmpty())
                assertEquals("COMPLETED", bodyJson.getString("status"))
                val savedPath = bodyJson.getString("saved_path")
                assertTrue(savedPath.contains("Downloads_SNOW"))
                assertTrue(File(committedDir, "big_upload.bin").isFile)
                assertEquals(srcFile.readBytes().toList(), File(committedDir, "big_upload.bin").readBytes().toList())
            }
        } finally {
            mediaServer.stop()
        }

        // 2. Repository composite clipboard dedup + strict target device type isolation
        val repo = SnowUiRepository.getInstance(context)
        assertFalse(repo.hasSeenClipboardEvent("ev-1", "origin-a"))
        assertTrue(repo.hasSeenClipboardEvent("ev-1", "origin-a"))
        assertFalse(repo.hasSeenClipboardEvent("ev-1", "origin-b"))

        val pcDev = SavedDevice(
            deviceId = "win-pc-1",
            deviceName = "Workstation",
            host = "192.168.1.50",
            port = 8765,
            deviceType = "pc",
            transferPort = 8766
        )
        val phoneDev = SavedDevice(
            deviceId = "pixel-2",
            deviceName = "Pixel Peer",
            host = "192.168.1.51",
            port = 8767,
            deviceType = "phone",
            transferPort = 8769
        )
        assertEquals(
            TargetDeviceType.WINDOWS_PC,
            repo.resolveTargetDeviceType(pcDev, ConnectionState.CONNECTED)
        )
        assertEquals(
            TargetDeviceType.ANDROID_PEER,
            repo.resolveTargetDeviceType(phoneDev, ConnectionState.CONNECTED)
        )
        repo.toggleInstantClipboardSync(false)
    }

    @Test
    fun fix4_fix5_bilateralTransportModeSyncFastUsbCooldownAndScreenStreamIndependence() = runBlocking {
        val repo = SnowUiRepository.getInstance(context).apply {
            tokenStorageOverrideForTest = InMemoryTokenStorage()
            certPinStorageOverrideForTest = InMemoryCertPinStorage()
        }
        repo.recordSuccessfulConnection(
            host = "192.168.1.50",
            port = 8765,
            sessionId = "sess-sync",
            tier = "owner",
            peerDeviceName = "Office PC",
            peerDeviceType = "pc",
            peerDeviceId = "pc-sync-1",
            peerSnowId = "SNW-PC00-0001"
        )
        assertEquals("wifi", repo.toPublicTransportMode("wifi_lan"))
        assertEquals("remote", repo.toPublicTransportMode("remote_only"))

        // Valid bilateral switch to wifi succeeds and updates snapshot/public mode
        val wifiRes = repo.handleInboundTransportModeSync("pc-sync-1", mapOf("mode" to "wifi"))
        assertEquals("success", wifiRes["status"])
        assertEquals("wifi", wifiRes["public_mode"])

        // Switching to remote without verified relay must fail closed rather than corrupting local WSS
        val remoteFail = repo.handleInboundTransportModeSync("pc-sync-1", mapOf("mode" to "remote"))
        assertEquals("error", remoteFail["status"])

        // Fast USB promotion cooldown = 1500ms
        assertEquals(1500L, SnowForegroundService.USB_PROMOTION_COOLDOWN_MS)
        assertTrue(
            SnowForegroundService.shouldProbeUsbPromotion(
                connectionMode = "auto",
                userDisconnected = false,
                isConnected = true,
                isAuthenticated = true,
                currentHost = "192.168.1.50",
                nowMs = 2_000L,
                lastAttemptMs = 400L
            )
        )

        // Screen streams remain independent of selected global target device
        repo.selectTargetDevice("pc-sync-1")
        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x22, 0x33, 0xFF.toByte(), 0xD9.toByte())
        repo.onIncomingRelayScreenFrame(
            "phone-sender-2",
            mapOf("sender_device_id" to "phone-sender-2", "sender_name" to "Phone B", "session_id" to "s2", "frame_seq" to 1L),
            jpeg
        )
        assertTrue(repo.incomingScreenStreams.value.containsKey("phone-sender-2"))

        // Also confirm LiveScreenStreamHandler exposes getActiveTargetEndpoints()
        val handler = LiveScreenStreamHandler(context) { null }
        assertTrue(handler.getActiveTargetEndpoints().isEmpty())
    }
}
