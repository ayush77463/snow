package org.snow.network

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.SharedPreferences
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.capabilities.LiveScreenStreamHandler
import org.snow.capabilities.ScreenQualityProfile
import org.snow.capabilities.ScreenTargetEndpoint
import org.snow.mcp.AndroidMcpResponder
import org.snow.mcp.AndroidOAuthManager
import org.snow.mcp.McpHttpRequest
import org.snow.mcp.McpPeerDescriptor
import org.snow.security.AndroidSelfSignedCertGenerator
import org.snow.security.DeviceKeyIdentity
import org.snow.security.InMemoryAesKeyProvider
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.InMemoryPeerHostCertStorage
import org.snow.security.InMemoryTokenStorage
import org.snow.security.SnowTrustManager
import org.snow.security.TlsConfig
import org.snow.ui.SnowUiRepository
import java.io.File
import java.net.ServerSocket
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class M47CScreenTransferClipboardAndMcpTest {

    private class MemPrefs : SharedPreferences {
        val map = mutableMapOf<String, Any?>()
        override fun getAll(): MutableMap<String, *> = HashMap(map)
        override fun getString(key: String?, defValue: String?): String? = map[key] as? String ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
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
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply {}
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) removals.add(key) }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean {
                if (clearAll) map.clear()
                removals.forEach { map.remove(it) }
                for ((k, v) in pending) if (v == null) map.remove(k) else map[k] = v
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
        tempDir = File(System.getProperty("java.io.tmpdir"), "snow_m47c_${UUID.randomUUID()}").apply { mkdirs() }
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
        LiveScreenStreamHandler.mockFrameProvider = null
        LiveScreenStreamHandler.mockFramePoster = null
        LiveScreenStreamHandler.mockTargetFramePoster = null
    }

    @After
    fun tearDown() {
        LiveScreenStreamHandler.mockFrameProvider = null
        LiveScreenStreamHandler.mockFramePoster = null
        LiveScreenStreamHandler.mockTargetFramePoster = null
        resetRepoSingleton()
        Dispatchers.resetMain()
        mainExecutor.shutdownNow()
        tempDir.deleteRecursively()
    }

    @Test
    fun peerMediaServerEnforcesRecipientAclOwnerOnlyStopStaleExpiryAnd15MibCap() {
        assertEquals(1_572_864, AndroidPeerMediaServer.MAX_SCREEN_FRAME_BYTES)
        assertEquals(15_000L, AndroidPeerMediaServer.STALE_SESSION_MS)
        assertEquals(16, AndroidPeerMediaServer.CLIENT_THREAD_POOL_SIZE)

        val cert = AndroidSelfSignedCertGenerator.loadOrCreate(InMemoryPeerHostCertStorage())
        val tokenStorage = InMemoryTokenStorage().apply {
            saveTokenForDevice("sender-a", "tok-a")
            saveTokenForDevice("viewer-b", "tok-b")
            saveTokenForDevice("viewer-c", "tok-c")
        }
        val mediaServer = AndroidPeerMediaServer(
            requestedPort = freeTcpPort(),
            sslContext = cert.sslContext,
            tokenStorage = tokenStorage,
            storageRootDir = File(tempDir, "media_m47c").apply { mkdirs() }
        )
        assertTrue(mediaServer.start())

        val pinStorage = InMemoryCertPinStorage().apply {
            pinFingerprintForDevice("sender-a", cert.fingerprint)
        }
        val tm = SnowTrustManager(pinStorage, targetDeviceIdProvider = { "sender-a" })
        val sslCtx = TlsConfig.createSslContext(tm)
        val client = OkHttpClient.Builder()
            .sslSocketFactory(sslCtx.socketFactory, tm)
            .hostnameVerifier { _, _ -> true }
            .build()
        val base = "https://127.0.0.1:${mediaServer.boundPort}"

        try {
            val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x11, 0x22, 0xFF.toByte(), 0xD9.toByte())
            client.newCall(
                Request.Builder()
                    .url("$base/api/v1/screen/frame")
                    .addHeader("Authorization", "Bearer tok-a")
                    .addHeader("X-Snow-Device-Id", "sender-a")
                    .addHeader("X-Snow-Sender-Name", "Pixel Host")
                    .addHeader("X-Snow-Session-Id", "sess-m47c")
                    .addHeader("X-Snow-Frame-Seq", "10")
                    .addHeader("X-Snow-Target-Device-Ids", "viewer-b")
                    .post(jpeg.toRequestBody("image/jpeg".toMediaType()))
                    .build()
            ).execute().use { assertEquals(200, it.code) }

            // viewer-b can see and fetch frame, with honest loopback badge
            client.newCall(
                Request.Builder()
                    .url("$base/api/v1/screen/senders")
                    .addHeader("Authorization", "Bearer tok-b")
                    .addHeader("X-Snow-Device-Id", "viewer-b")
                    .get()
                    .build()
            ).execute().use { resp ->
                assertEquals(200, resp.code)
                val arr = JSONObject(resp.body?.string().orEmpty()).getJSONArray("senders")
                assertEquals(1, arr.length())
                assertEquals("USB • Zero Data", arr.getJSONObject(0).getString("route_badge"))
            }

            // viewer-c excluded from targetDeviceIds -> omitted in /senders and 403 on /frame
            client.newCall(
                Request.Builder()
                    .url("$base/api/v1/screen/senders")
                    .addHeader("Authorization", "Bearer tok-c")
                    .addHeader("X-Snow-Device-Id", "viewer-c")
                    .get()
                    .build()
            ).execute().use { resp ->
                assertEquals(200, resp.code)
                assertEquals(0, JSONObject(resp.body?.string().orEmpty()).getJSONArray("senders").length())
            }
            client.newCall(
                Request.Builder()
                    .url("$base/api/v1/screen/frame?sender_id=sender-a")
                    .addHeader("Authorization", "Bearer tok-c")
                    .addHeader("X-Snow-Device-Id", "viewer-c")
                    .get()
                    .build()
            ).execute().use { assertEquals(403, it.code) }

            // Non-sender cannot stop sender-a's stream -> 403
            client.newCall(
                Request.Builder()
                    .url("$base/api/v1/screen/stop?sender_id=sender-a")
                    .addHeader("Authorization", "Bearer tok-b")
                    .addHeader("X-Snow-Device-Id", "viewer-b")
                    .post(ByteArray(0).toRequestBody("application/json".toMediaType()))
                    .build()
            ).execute().use { assertEquals(403, it.code) }

            // Sender itself stops stream -> 200
            client.newCall(
                Request.Builder()
                    .url("$base/api/v1/screen/stop")
                    .addHeader("Authorization", "Bearer tok-a")
                    .addHeader("X-Snow-Device-Id", "sender-a")
                    .post(ByteArray(0).toRequestBody("application/json".toMediaType()))
                    .build()
            ).execute().use { assertEquals(200, it.code) }

            // Stale session > 15s automatically expires
            assertTrue(mediaServer.getActiveSenders(nowMs = System.currentTimeMillis()).isEmpty())
            assertNull(mediaServer.getLatestFrame("sender-a", nowMs = System.currentTimeMillis()))

            // Re-post a frame then verify > 15s future timestamp expires it cleanly
            client.newCall(
                Request.Builder()
                    .url("$base/api/v1/screen/frame")
                    .addHeader("Authorization", "Bearer tok-a")
                    .addHeader("X-Snow-Device-Id", "sender-a")
                    .addHeader("X-Snow-Session-Id", "sess-m47c-2")
                    .addHeader("X-Snow-Frame-Seq", "1")
                    .post(jpeg.toRequestBody("image/jpeg".toMediaType()))
                    .build()
            ).execute().use { assertEquals(200, it.code) }
            val futureMs = System.currentTimeMillis() + 20_000L
            assertTrue(mediaServer.getActiveSenders(nowMs = futureMs).isEmpty())
            assertNull(mediaServer.getLatestFrame("sender-a", nowMs = futureMs))
        } finally {
            mediaServer.stop()
        }
    }

    @Test
    fun liveScreenQualityProfilesAndConflatedNonBlockingWorkers() = runBlocking {
        assertEquals(720, ScreenQualityProfile.DATA_SAVER.maxLongEdge)
        assertEquals(5.0f, ScreenQualityProfile.DATA_SAVER.targetFps, 0.01f)
        assertEquals(1080, ScreenQualityProfile.BALANCED.maxLongEdge)
        assertEquals(12.0f, ScreenQualityProfile.BALANCED.targetFps, 0.01f)
        assertEquals(1080, ScreenQualityProfile.SMOOTH_HD.maxLongEdge)
        assertEquals(20.0f, ScreenQualityProfile.SMOOTH_HD.targetFps, 0.01f)
        assertEquals(524288, RelayClient.MAX_RELAY_MEDIA_FRAME_BYTES)

        val handler = LiveScreenStreamHandler(context) { null }
        val fastLatch = CountDownLatch(1)
        val slowStarted = CountDownLatch(1)
        val releaseSlow = CountDownLatch(1)
        val fastCount = AtomicInteger(0)

        LiveScreenStreamHandler.mockTargetFramePoster = { ep, _, _, _, _, _ ->
            if (ep.deviceId == "slow-target") {
                slowStarted.countDown()
                releaseSlow.await(2, TimeUnit.SECONDS)
                true
            } else {
                fastCount.incrementAndGet()
                fastLatch.countDown()
                true
            }
        }

        try {
            val targets = listOf(
                ScreenTargetEndpoint("fast-target", "192.168.1.10", 8766, false),
                ScreenTargetEndpoint("slow-target", "192.168.1.20", 8769, false)
            )
            handler.startConflatedTargetWorkers(targets)
            handler.enqueueFrameToConflatedWorkers(
                LiveScreenStreamHandler.TargetFrameEnvelope(
                    frameBytes = byteArrayOf(1, 2, 3),
                    relayFrameBytes = null,
                    sessionId = "s-conflated",
                    width = 1080,
                    height = 1920,
                    fps = 20.0f,
                    senderDeviceId = "phone-1",
                    senderName = "Phone 1",
                    frameSeq = 1L
                )
            )
            assertTrue("Fast target must complete immediately even while slow target blocks", fastLatch.await(1, TimeUnit.SECONDS))
            assertTrue(slowStarted.await(1, TimeUnit.SECONDS))
            assertTrue(fastCount.get() >= 1)
        } finally {
            releaseSlow.countDown()
            handler.stopConflatedTargetWorkers()
            LiveScreenStreamHandler.mockTargetFramePoster = null
        }
    }

    @Test
    fun androidPeerClipboardBroadcastAndEchoSuppression() = runBlocking {
        val repo = SnowUiRepository.getInstance(context)
        repo.certPinStorageOverrideForTest = InMemoryCertPinStorage()
        repo.tokenStorageOverrideForTest = InMemoryTokenStorage()
        repo.onInboundPeerAuthenticated(
            PeerAuthEvent(
                peerDeviceId = "phone-peer-1",
                peerDeviceName = "Phone Peer 1",
                peerDeviceType = "android",
                peerHost = "192.168.43.10",
                peerPort = 8767,
                transferPort = 8769
            )
        )
        repo.onInboundPeerAuthenticated(
            PeerAuthEvent(
                peerDeviceId = "pc-peer-1",
                peerDeviceName = "Windows Laptop",
                peerDeviceType = "pc",
                peerHost = "192.168.1.9",
                peerPort = 8765,
                transferPort = 8766
            )
        )

        val sentCalls = mutableListOf<Triple<String, String, Map<String, Any?>>>()
        repo.clipboardPeerActionSenderForTest = { targetId, action, payload ->
            sentCalls.add(Triple(targetId, action, payload))
            mapOf("status" to "success") to null
        }
        try {
            val done = CountDownLatch(1)
            repo.pushClipboard("hello multi-peer snow") { ok, _ ->
                if (ok) done.countDown()
            }
            assertTrue(done.await(3, TimeUnit.SECONDS))
            assertTrue(sentCalls.any { it.first == "phone-peer-1" && it.second == "clipboard_push" })
            assertTrue(sentCalls.any { it.first == "phone-peer-1" && it.second == "clipboard_buffer_updated" })
            assertTrue(sentCalls.any { it.first == "pc-peer-1" && it.second == "desktop_clipboard_set" })

            // Duplicate inbound event with same event_id is suppressed cleanly without rebroadcast
            val firstCount = sentCalls.size
            val seenEventId = sentCalls.first().third["event_id"] as String
            repo.onInboundPeerClipboardEvent(
                callerDeviceId = "phone-peer-1",
                action = "clipboard_push",
                data = mapOf("type" to "text", "text" to "echoed", "origin_device_id" to "phone-peer-1", "event_id" to seenEventId)
            )
            kotlinx.coroutines.delay(150L)
            assertEquals(firstCount, sentCalls.size)
        } finally {
            repo.clipboardPeerActionSenderForTest = null
        }
    }

    @Test
    fun androidNativeMcp51ToolsParityUrlGuardPowerApprovalAndVersion710() {
        val devKey = DeviceKeyIdentity.generate()
        val hubHost = "hub.snow.example"
        val resourceUrl = "https://$hubHost/u/${devKey.snowId}/mcp"
        val oauth = AndroidOAuthManager(context, { devKey.snowId }, { "https://$hubHost" }, keyProvider = InMemoryAesKeyProvider())

        val scopes = "snow:read snow:write snow:execute snow:mesh"
        val reg = oauth.handleRegister(
            McpHttpRequest(
                "POST",
                "/oauth/register",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/${devKey.snowId}", "content-type" to "application/json"),
                body = """{"client_name":"Claude Parity Test","redirect_uris":["http://127.0.0.1:9999/cb"],"scope":"$scopes"}""".toByteArray()
            )
        )
        val cid = JSONObject(reg.body.toString(Charsets.UTF_8)).getString("client_id")
        val verifier = "a".repeat(48) + "Z9_-"
        val challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        )
        val authGet = oauth.handleAuthorize(
            McpHttpRequest(
                "GET",
                "/oauth/authorize",
                query = "client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&response_type=code&code_challenge=$challenge&code_challenge_method=S256&scope=${scopes.replace(" ", "%20")}&resource=$resourceUrl",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/${devKey.snowId}")
            )
        )
        val pollTok = Regex("""pollTok="([^"]+)"""").find(authGet.body.toString(Charsets.UTF_8))!!.groupValues[1]
        val consentId = oauth.listPendingConsents().last().requestId
        assertTrue(oauth.approveAuthorization(consentId))
        val statusObj = JSONObject(
            oauth.handleAuthorizeStatus(
                McpHttpRequest(
                    "GET",
                    "/oauth/status",
                    query = "request_id=$consentId&poll_token=$pollTok",
                    headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/${devKey.snowId}")
                )
            ).body.toString(Charsets.UTF_8)
        )
        val redir = statusObj.getString("redirect_url")
        val authCode = AndroidOAuthManager.parseQueryParams(redir.substringAfter('?', ""))["code"]!!
        val tokResp = oauth.handleToken(
            McpHttpRequest(
                "POST",
                "/oauth/token",
                headers = mapOf("content-type" to "application/x-www-form-urlencoded", "x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/${devKey.snowId}"),
                body = "grant_type=authorization_code&code=$authCode&client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&code_verifier=$verifier&resource=$resourceUrl".toByteArray()
            )
        )
        val bearer = JSONObject(tokResp.body.toString(Charsets.UTF_8)).getString("access_token")

        val dispatcher = AndroidCapabilityDispatcher(context) { null }
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "phone-a" },
            localSnowIdProvider = { devKey.snowId },
            localCapabilityDispatcher = dispatcher,
            peerDirectoryProvider = {
                listOf(
                    McpPeerDescriptor("win-pc-1", "SNW-WINP-1111", "Laptop", "windows", "SNW-NET-AAAA1111", true, "lan", false)
                )
            },
            peerActionForwarder = { _, action, params, _ ->
                mapOf("status" to "success", "forwarded_action" to action, "params" to params) to null
            }
        )

        fun post(body: JSONObject, sess: String? = null) = runBlocking {
            val hdrs = linkedMapOf(
                "x-forwarded-proto" to "https",
                "x-forwarded-host" to hubHost,
                "x-forwarded-prefix" to "/u/${devKey.snowId}",
                "content-type" to "application/json",
                "authorization" to "Bearer $bearer"
            )
            if (sess != null) hdrs["mcp-session-id"] = sess
            responder.handleForwardedHttp(McpHttpRequest("POST", "/mcp", headers = hdrs, body = body.toString().toByteArray()))
        }

        val initResp = post(JSONObject().put("jsonrpc", "2.0").put("id", 1).put("method", "initialize").put("params", JSONObject().put("protocolVersion", "2025-11-25")))
        val initJson = JSONObject(initResp.body.toString(Charsets.UTF_8)).getJSONObject("result")
        assertEquals("7.1.0", initJson.getJSONObject("serverInfo").getString("version"))
        val sess = initResp.headers["Mcp-Session-Id"]!!

        val toolsJson = JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 2).put("method", "tools/list"), sess).body.toString(Charsets.UTF_8))
        val toolsArr = toolsJson.getJSONObject("result").getJSONArray("tools")
        val names = (0 until toolsArr.length()).map { toolsArr.getJSONObject(it).getString("name") }.toSet()
        for (expected in listOf(
            "snow_windows_processes", "snow_windows_launch_app", "snow_windows_lock_screen",
            "snow_media_control", "snow_web_open", "snow_youtube_play",
            "snow_clipboard_buffer_list", "snow_mesh_health_summary",
            "snow_device_storage_summary", "snow_windows_network_info",
            "snow_android_open_url", "snow_windows_power_action",
            "snow_connection_diagnostics", "snow_workflow_manage",
            "snow_smart_files", "snow_clipboard_search"
        )) {
            assertTrue("Missing parity tool: $expected", expected in names)
        }

        // snow_android_open_url blocks dangerous schemes
        val badUrlResp = JSONObject(
            post(
                JSONObject().put("jsonrpc", "2.0").put("id", 3).put("method", "tools/call")
                    .put("params", JSONObject().put("name", "snow_android_open_url").put("arguments", JSONObject().put("url", "intent://evil#Intent;end"))),
                sess
            ).body.toString(Charsets.UTF_8)
        )
        assertTrue(badUrlResp.getJSONObject("result").getBoolean("isError"))

        // snow_windows_power_action requires approval & rejects invalid action
        val badPwr = JSONObject(
            post(
                JSONObject().put("jsonrpc", "2.0").put("id", 4).put("method", "tools/call")
                    .put("params", JSONObject().put("name", "snow_windows_power_action").put("arguments", JSONObject().put("action", "wipe"))),
                sess
            ).body.toString(Charsets.UTF_8)
        )
        assertTrue(badPwr.getJSONObject("result").getBoolean("isError"))

        val unapprovedPwr = JSONObject(
            post(
                JSONObject().put("jsonrpc", "2.0").put("id", 5).put("method", "tools/call")
                    .put("params", JSONObject().put("name", "snow_windows_power_action").put("arguments", JSONObject().put("action", "sleep"))),
                sess
            ).body.toString(Charsets.UTF_8)
        ).getJSONObject("result")
        assertTrue(unapprovedPwr.getBoolean("isError"))
        val reqId = JSONObject(unapprovedPwr.getJSONArray("content").getJSONObject(0).getString("text")).getString("approval_request_id")
        assertTrue(responder.approveToolRequest(reqId))

        val approvedPwr = JSONObject(
            post(
                JSONObject().put("jsonrpc", "2.0").put("id", 6).put("method", "tools/call")
                    .put("params", JSONObject().put("name", "snow_windows_power_action").put("arguments", JSONObject().put("action", "sleep").put("approval_id", reqId))),
                sess
            ).body.toString(Charsets.UTF_8)
        ).getJSONObject("result")
        assertFalse(approvedPwr.getBoolean("isError"))

        // Read-only storage summary & mesh health summary succeed cleanly
        val storageRes = JSONObject(
            post(
                JSONObject().put("jsonrpc", "2.0").put("id", 7).put("method", "tools/call")
                    .put("params", JSONObject().put("name", "snow_device_storage_summary").put("arguments", JSONObject())),
                sess
            ).body.toString(Charsets.UTF_8)
        ).getJSONObject("result")
        assertFalse(storageRes.getBoolean("isError"))

        val healthRes = JSONObject(
            post(
                JSONObject().put("jsonrpc", "2.0").put("id", 8).put("method", "tools/call")
                    .put("params", JSONObject().put("name", "snow_mesh_health_summary").put("arguments", JSONObject())),
                sess
            ).body.toString(Charsets.UTF_8)
        ).getJSONObject("result")
        assertFalse(healthRes.getBoolean("isError"))
    }

    @Test
    fun peerHostClipboardCallbacksAssignedBeforeStartAndLivePropagated() {
        val hostManager = AndroidPeerHostManager(InMemoryPeerHostCertStorage())
        val tokens = InMemoryTokenStorage()
        val dispatcher = AndroidCapabilityDispatcher(context) { null }
        val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.IO)
        val initialListProvider: (Int) -> List<Map<String, Any?>> = {
            listOf(mapOf("item_id" to "cb_initial_1", "preview_text" to "initial-text"))
        }
        var inboundEvents = 0
        hostManager.clipboardBufferListProvider = initialListProvider
        hostManager.onInboundClipboardUpdate = { _, _, _ -> inboundEvents++ }
        hostManager.setHostModeSettingEnabled(true)

        val hostPort = freeTcpPort()
        val mediaPort = freeTcpPort()
        try {
            val started = hostManager.enableHostMode(
                port = hostPort,
                tokenStorage = tokens,
                dispatcher = dispatcher,
                localDeviceId = "phone-cb-host",
                parentScope = scope,
                mediaPort = mediaPort,
                snowId = "SNW-CBHT-1111",
                networkId = "SNW-NET-AABB1122"
            )
            assertTrue(started)
            assertEquals(1, hostManager.clipboardBufferListProvider?.invoke(5)?.size)

            // Updating callbacks on running manager must propagate dynamically via custom setter
            val updatedProvider: (Int) -> List<Map<String, Any?>> = {
                listOf(
                    mapOf("item_id" to "cb_live_1", "preview_text" to "live-1"),
                    mapOf("item_id" to "cb_live_2", "preview_text" to "live-2")
                )
            }
            hostManager.clipboardBufferListProvider = updatedProvider
            assertEquals(2, hostManager.clipboardBufferListProvider?.invoke(5)?.size)
            assertEquals(0, inboundEvents)
        } finally {
            hostManager.disableHostMode()
            kotlinx.coroutines.Job(scope.coroutineContext[kotlinx.coroutines.Job]).cancel()
        }
    }

    @Test
    fun androidStandaloneClipboardBufferAndFourCompositeToolsParityAndGates() {
        val devKey = DeviceKeyIdentity.generate()
        val hubHost = "hub.snow.example"
        val resourceUrl = "https://$hubHost/u/${devKey.snowId}/mcp"
        val oauth = AndroidOAuthManager(context, { devKey.snowId }, { "https://$hubHost" }, keyProvider = InMemoryAesKeyProvider())

        val scopes = "snow:read snow:write snow:execute snow:mesh"
        val reg = oauth.handleRegister(
            McpHttpRequest(
                "POST",
                "/oauth/register",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/${devKey.snowId}", "content-type" to "application/json"),
                body = """{"client_name":"Closure Standalone Test","redirect_uris":["http://127.0.0.1:9999/cb"],"scope":"$scopes"}""".toByteArray()
            )
        )
        val cid = JSONObject(reg.body.toString(Charsets.UTF_8)).getString("client_id")
        val verifier = "b".repeat(48) + "Z9_-"
        val challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        )
        val authGet = oauth.handleAuthorize(
            McpHttpRequest(
                "GET",
                "/oauth/authorize",
                query = "client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&response_type=code&code_challenge=$challenge&code_challenge_method=S256&scope=${scopes.replace(" ", "%20")}&resource=$resourceUrl",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/${devKey.snowId}")
            )
        )
        val pollTok = Regex("""pollTok="([^"]+)"""").find(authGet.body.toString(Charsets.UTF_8))!!.groupValues[1]
        val consentId = oauth.listPendingConsents().last().requestId
        assertTrue(oauth.approveAuthorization(consentId))
        val statusObj = JSONObject(
            oauth.handleAuthorizeStatus(
                McpHttpRequest(
                    "GET",
                    "/oauth/status",
                    query = "request_id=$consentId&poll_token=$pollTok",
                    headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/${devKey.snowId}")
                )
            ).body.toString(Charsets.UTF_8)
        )
        val authCode = AndroidOAuthManager.parseQueryParams(statusObj.getString("redirect_url").substringAfter('?', ""))["code"]!!
        val tokResp = oauth.handleToken(
            McpHttpRequest(
                "POST",
                "/oauth/token",
                headers = mapOf("content-type" to "application/x-www-form-urlencoded", "x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/${devKey.snowId}"),
                body = "grant_type=authorization_code&code=$authCode&client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&code_verifier=$verifier&resource=$resourceUrl".toByteArray()
            )
        )
        val bearer = JSONObject(tokResp.body.toString(Charsets.UTF_8)).getString("access_token")

        val ringItems = mutableListOf<MutableMap<String, Any?>>()
        var appliedTarget = ""
        val dispatcher = AndroidCapabilityDispatcher(context) { null }
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "phone-standalone" },
            localSnowIdProvider = { devKey.snowId },
            localCapabilityDispatcher = dispatcher,
            peerDirectoryProvider = {
                listOf(
                    McpPeerDescriptor("phone-peer-2", "SNW-PHON-2222", "Peer Phone", "android", "SNW-NET-AABB1122", true, "peer_host", false)
                )
            },
            peerActionForwarder = { targetId, action, _, _ ->
                if (action == "android_file_search") {
                    mapOf("status" to "success", "matches" to listOf(mapOf("name" to "remote_notes.pdf", "path" to "Docs/remote_notes.pdf", "device_id" to targetId))) to null
                } else {
                    mapOf("status" to "success", "forwarded" to true, "action" to action) to null
                }
            },
            localActionExecutor = { action, params ->
                if (action == "android_file_search") {
                    mapOf("status" to "success", "matches" to listOf(mapOf("name" to "local_notes.txt", "path" to "Notes/local_notes.txt", "q" to params?.get("query")))) to null
                } else {
                    dispatcher.dispatch(action, params)
                }
            },
            localClipboardBufferHandler = { action, params ->
                when (action) {
                    "clipboard_buffer_list" -> mapOf("status" to "success", "items" to ringItems.toList(), "count" to ringItems.size) to null
                    "clipboard_buffer_add" -> {
                        val id = "cb_standalone_${ringItems.size + 1}"
                        val rec = linkedMapOf<String, Any?>("item_id" to id, "preview_text" to params["text"], "is_pinned" to (params["is_pinned"] ?: false), "type" to "text")
                        ringItems.add(0, rec)
                        mapOf("status" to "success", "item_id" to id, "item" to rec) to null
                    }
                    "clipboard_buffer_apply" -> {
                        appliedTarget = params["item_id"]?.toString() ?: ""
                        mapOf("status" to "success", "applied" to true, "item_id" to appliedTarget) to null
                    }
                    "clipboard_search" -> {
                        when (params["action"]) {
                            "search" -> {
                                val q = (params["query"] as? String).orEmpty().lowercase()
                                val hits = ringItems.filter { q.isEmpty() || it["preview_text"].toString().lowercase().contains(q) }
                                mapOf("status" to "success", "action" to "search", "items" to hits, "count" to hits.size) to null
                            }
                            "pin", "unpin" -> {
                                val iid = params["item_id"].toString()
                                val p = params["action"] == "pin"
                                ringItems.firstOrNull { it["item_id"] == iid }?.set("is_pinned", p)
                                mapOf("status" to "success", "action" to params["action"], "item_id" to iid, "is_pinned" to p) to null
                            }
                            "broadcast" -> mapOf("status" to "success", "action" to "broadcast", "peer_count" to 1, "origin_device_id" to "phone-standalone") to null
                            else -> null to "INVALID_PAYLOAD: unknown action"
                        }
                    }
                    else -> null to "UNSUPPORTED"
                }
            }
        )

        fun post(body: JSONObject, sess: String? = null) = runBlocking {
            val hdrs = linkedMapOf(
                "x-forwarded-proto" to "https",
                "x-forwarded-host" to hubHost,
                "x-forwarded-prefix" to "/u/${devKey.snowId}",
                "content-type" to "application/json",
                "authorization" to "Bearer $bearer"
            )
            if (sess != null) hdrs["mcp-session-id"] = sess
            responder.handleForwardedHttp(McpHttpRequest("POST", "/mcp", headers = hdrs, body = body.toString().toByteArray()))
        }

        val initResp = post(JSONObject().put("jsonrpc", "2.0").put("id", 1).put("method", "initialize").put("params", JSONObject().put("protocolVersion", "2025-11-25")))
        val sess = initResp.headers["Mcp-Session-Id"]!!

        fun callTool(id: Int, name: String, args: JSONObject): JSONObject = JSONObject(
            post(JSONObject().put("jsonrpc", "2.0").put("id", id).put("method", "tools/call").put("params", JSONObject().put("name", name).put("arguments", args)), sess).body.toString(Charsets.UTF_8)
        ).getJSONObject("result")

        // 1. Standalone clipboard buffer add (approval-gated) -> list -> apply (approval-gated)
        val addGate = callTool(2, "snow_clipboard_buffer_add", JSONObject().put("text", "standalone-alpha-note"))
        assertTrue(addGate.getBoolean("isError"))
        val addApprId = JSONObject(addGate.getJSONArray("content").getJSONObject(0).getString("text")).getString("approval_request_id")
        assertTrue(responder.approveToolRequest(addApprId))
        val addOk = callTool(3, "snow_clipboard_buffer_add", JSONObject().put("text", "standalone-alpha-note").put("approval_id", addApprId))
        assertFalse(addOk.getBoolean("isError"))

        val listOk = callTool(4, "snow_clipboard_buffer_list", JSONObject().put("limit", 10))
        assertFalse(listOk.getBoolean("isError"))
        val listPayload = JSONObject(listOk.getJSONArray("content").getJSONObject(0).getString("text"))
        assertEquals(1, listPayload.getInt("count"))
        val addedItemId = listPayload.getJSONArray("items").getJSONObject(0).getString("item_id")

        val applyGate = callTool(5, "snow_clipboard_buffer_apply", JSONObject().put("item_id", addedItemId).put("target", "android"))
        assertTrue(applyGate.getBoolean("isError"))
        val applyApprId = JSONObject(applyGate.getJSONArray("content").getJSONObject(0).getString("text")).getString("approval_request_id")
        assertTrue(responder.approveToolRequest(applyApprId))
        val applyOk = callTool(6, "snow_clipboard_buffer_apply", JSONObject().put("item_id", addedItemId).put("target", "android").put("approval_id", applyApprId))
        assertFalse(applyOk.getBoolean("isError"))
        assertEquals(addedItemId, appliedTarget)

        // 2. snow_clipboard_search: search + pin run direct, broadcast requires approval
        val searchOk = callTool(7, "snow_clipboard_search", JSONObject().put("action", "search").put("query", "alpha"))
        assertFalse(searchOk.getBoolean("isError"))
        assertEquals(1, JSONObject(searchOk.getJSONArray("content").getJSONObject(0).getString("text")).getInt("count"))
        assertFalse(callTool(8, "snow_clipboard_search", JSONObject().put("action", "pin").put("item_id", addedItemId)).getBoolean("isError"))
        val bcastGate = callTool(9, "snow_clipboard_search", JSONObject().put("action", "broadcast").put("text", "broadcast-note"))
        assertTrue(bcastGate.getBoolean("isError"))
        val bcastApprId = JSONObject(bcastGate.getJSONArray("content").getJSONObject(0).getString("text")).getString("approval_request_id")
        assertTrue(responder.approveToolRequest(bcastApprId))
        assertFalse(callTool(10, "snow_clipboard_search", JSONObject().put("action", "broadcast").put("text", "broadcast-note").put("approval_id", bcastApprId)).getBoolean("isError"))

        // 3. snow_connection_diagnostics & snow_workflow_manage standalone list & snow_smart_files search_all_devices + organize_apply gate
        val diagOk = callTool(11, "snow_connection_diagnostics", JSONObject())
        assertFalse(diagOk.getBoolean("isError"))

        val wfListOk = callTool(12, "snow_workflow_manage", JSONObject().put("action", "list"))
        assertFalse(wfListOk.getBoolean("isError"))

        val sfSearchOk = callTool(13, "snow_smart_files", JSONObject().put("action", "search_all_devices").put("query", "notes"))
        assertFalse(sfSearchOk.getBoolean("isError"))
        val sfPayload = JSONObject(sfSearchOk.getJSONArray("content").getJSONObject(0).getString("text"))
        assertEquals(2, sfPayload.getInt("total_count"))

        val sfOrgGate = callTool(14, "snow_smart_files", JSONObject().put("action", "organize_apply").put("device_id", "phone-peer-2").put("root_path", "/Downloads"))
        assertTrue(sfOrgGate.getBoolean("isError"))
        val orgApprId = JSONObject(sfOrgGate.getJSONArray("content").getJSONObject(0).getString("text")).getString("approval_request_id")
        assertTrue(responder.approveToolRequest(orgApprId))
        val sfOrgOk = callTool(15, "snow_smart_files", JSONObject().put("action", "organize_apply").put("device_id", "phone-peer-2").put("root_path", "/Downloads").put("approval_id", orgApprId))
        assertFalse(sfOrgOk.getBoolean("isError"))
    }
}
