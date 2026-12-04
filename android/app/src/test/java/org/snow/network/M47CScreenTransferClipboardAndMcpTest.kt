package org.snow.network

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okhttp3.WebSocket
import okhttp3.WebSocketListener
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
import android.view.KeyEvent
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.capabilities.AndroidWorkflowEngine
import org.snow.capabilities.CameraCaptureHandler
import org.snow.capabilities.ClipboardHandler
import org.snow.capabilities.LinkShareHandler
import org.snow.capabilities.LiveScreenStreamHandler
import org.snow.capabilities.MediaControlHandler
import org.snow.capabilities.ScreenCaptureHandler
import org.snow.capabilities.ScreenQualityProfile
import org.snow.capabilities.ScreenTargetEndpoint
import org.snow.mcp.AndroidMcpResponder
import org.snow.mcp.AndroidOAuthManager
import org.snow.mcp.McpHttpRequest
import org.snow.mcp.McpPeerDescriptor
import org.snow.protocol.ErrorCode
import org.snow.protocol.MessageType
import org.snow.protocol.SnowMessage
import org.snow.security.AndroidSelfSignedCertGenerator
import org.snow.security.DeviceKeyIdentity
import org.snow.security.InMemoryAesKeyProvider
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.InMemoryPeerHostCertStorage
import org.snow.security.InMemoryTokenStorage
import org.snow.security.SnowTrustManager
import org.snow.security.TlsConfig
import org.snow.transfer.FileTransferClient
import org.snow.ui.SnowUiRepository
import java.io.ByteArrayInputStream
import java.io.IOException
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
        assertEquals("7.1.2", initJson.getJSONObject("serverInfo").getString("version"))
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

    @Test
    fun androidUnifiedMcpParityDefaultsAmbiguitySafSmartFilesWorkflowsNotifyAndControls() {
        val snowId = "SNW-ANDR-7777"
        val hubHost = "snow-hub.example"
        val resourceUrl = "https://$hubHost/u/$snowId/mcp"
        val oauth = AndroidOAuthManager(context, { snowId }, { "https://$hubHost" }, keyProvider = InMemoryAesKeyProvider())
        val scopes = "snow:read snow:write snow:execute snow:mesh"
        val regJson = oauth.handleRegister(
            McpHttpRequest(
                "POST",
                "/oauth/register",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId", "content-type" to "application/json"),
                body = """{"client_name":"V710Parity","redirect_uris":["http://127.0.0.1:9999/cb"],"scope":"$scopes"}""".toByteArray()
            )
        ).body.toString(Charsets.UTF_8)
        val cid = JSONObject(regJson).getString("client_id")
        val verifier = "a".repeat(48) + "Z9_-"
        val challenge = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
            java.security.MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        )
        val authGet = oauth.handleAuthorize(
            McpHttpRequest(
                "GET",
                "/oauth/authorize",
                query = "client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&response_type=code&code_challenge=$challenge&code_challenge_method=S256&scope=${scopes.replace(" ", "%20")}&resource=$resourceUrl",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId")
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
                    headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId")
                )
            ).body.toString(Charsets.UTF_8)
        )
        val authCode = AndroidOAuthManager.parseQueryParams(statusObj.getString("redirect_url").substringAfter('?', ""))["code"]!!
        val tok = JSONObject(
            oauth.handleToken(
                McpHttpRequest(
                    "POST",
                    "/oauth/token",
                    headers = mapOf("content-type" to "application/x-www-form-urlencoded", "x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId"),
                    body = "grant_type=authorization_code&code=$authCode&client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&code_verifier=$verifier&resource=$resourceUrl".toByteArray()
                )
            ).body.toString(Charsets.UTF_8)
        ).getString("access_token")

        val onlineWindows = java.util.concurrent.atomic.AtomicInteger(2)
        val recordedCalls = mutableListOf<Pair<String, Map<String, Any?>>>()
        val dispatcher = AndroidCapabilityDispatcher(context) { null }.apply {
            notificationCanPostProvider = { true }
            notificationPosterOverride = { _, _, _, _ -> true }
            audioVolumeSetterOverride = { stream, lvl ->
                mapOf("status" to "success", "success" to true, "action" to "set_volume", "stream" to stream, "level" to lvl)
            }
            ringerModeSetterOverride = { mode ->
                mapOf("status" to "success", "success" to true, "action" to "set_ringer_mode", "ringer_mode" to mode)
            }
            dndHandlerFactory = {
                org.snow.capabilities.DndHandler(
                    context = context,
                    hasPolicyAccessProvider = { true },
                    setInterruptionFilterProvider = { true },
                    currentFilterProvider = { android.app.NotificationManager.INTERRUPTION_FILTER_PRIORITY }
                )
            }
        }
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "android-self" },
            localSnowIdProvider = { snowId },
            localDeviceNameProvider = { "Pixel 9" },
            localNetworkIdProvider = { "NET-V710" },
            remoteMcpEnabledProvider = { true },
            localCapabilityDispatcher = dispatcher,
            localActionExecutor = { action, params ->
                recordedCalls.add(action to (params ?: emptyMap()))
                when (action) {
                    "battery_status" -> mapOf("status" to "success", "level" to 88) to null
                    "android_device_info" -> mapOf("status" to "success", "model" to "Pixel 9") to null
                    "android_audio_status" -> mapOf("status" to "success", "dnd_status" to "all") to null
                    "clipboard_pull" -> mapOf("status" to "success", "text" to "clip-from-wf") to null
                    "clipboard_push" -> mapOf("status" to "success", "pushed" to true) to null
                    "media_control" -> mapOf("status" to "success", "action" to (params?.get("action") ?: "pause")) to null
                    "share_link" -> mapOf("status" to "success", "url" to (params?.get("url") ?: ""), "text" to (params?.get("text") ?: "")) to null
                    "notification_reply" -> mapOf("status" to "success", "key" to params?.get("key"), "text" to params?.get("text")) to null
                    "android_file_search" -> mapOf("status" to "success", "matches" to listOf(mapOf("name" to "doc.txt", "path" to "doc.txt"))) to null
                    else -> dispatcher.dispatch(action, params)
                }
            },
            peerDirectoryProvider = {
                when (onlineWindows.get()) {
                    2 -> listOf(
                        McpPeerDescriptor("win-pc-1", "SNW-WIN1-0001", "Workstation", "windows", "NET-V710", true, "lan", false),
                        McpPeerDescriptor("win-pc-2", "SNW-WIN2-0002", "Studio", "windows", "NET-V710", true, "remote_relay", false)
                    )
                    1 -> listOf(
                        McpPeerDescriptor("win-pc-1", "SNW-WIN1-0001", "Workstation", "windows", "NET-V710", false, "offline", false),
                        McpPeerDescriptor("win-pc-2", "SNW-WIN2-0002", "Studio", "windows", "NET-V710", true, "lan", false)
                    )
                    else -> emptyList()
                }
            },
            peerActionForwarder = { targetId, action, params, _ ->
                mapOf("status" to "success", "forwarded_to" to targetId, "action" to action, "params" to params) to null
            },
            localFileTransferHandler = { params ->
                mapOf("status" to "success", "success" to true, "path" to (params["source_path"] ?: params["path"] ?: ""), "direction" to (params["direction"] ?: "send")) to null
            }
        )

        fun post(body: JSONObject, sess: String? = null) = runBlocking {
            val h = linkedMapOf(
                "Authorization" to "Bearer $tok",
                "x-forwarded-proto" to "https",
                "x-forwarded-host" to hubHost,
                "x-forwarded-prefix" to "/u/$snowId"
            )
            if (sess != null) h["Mcp-Session-Id"] = sess
            responder.handleForwardedHttp(McpHttpRequest("POST", "/mcp", headers = h, body = body.toString().toByteArray()))
        }

        // 1. initialize declares tools.listChanged == true
        val initResp = post(JSONObject().put("jsonrpc", "2.0").put("id", 1).put("method", "initialize").put("params", JSONObject().put("protocolVersion", "2025-11-25")))
        val sess = initResp.headers["Mcp-Session-Id"]!!
        val initJson = JSONObject(initResp.bodyText()).getJSONObject("result")
        assertTrue(initJson.getJSONObject("capabilities").getJSONObject("tools").getBoolean("listChanged"))

        // 2. tools/list contains all 9 newly added unified tools
        val toolsArr = JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 2).put("method", "tools/list"), sess).bodyText())
            .getJSONObject("result").getJSONArray("tools")
        val names = (0 until toolsArr.length()).map { toolsArr.getJSONObject(it).getString("name") }.toSet()
        for (expected in listOf(
            "snow_list_devices", "snow_mesh_topology", "snow_share_link",
            "snow_system_volume_set", "snow_sync_clipboard", "snow_transfer_file",
            "snow_workflow_run", "snow_android_notify", "snow_android_device_controls"
        )) {
            assertTrue("Missing tool $expected", expected in names)
        }

        fun call(id: Int, name: String, args: JSONObject): JSONObject =
            JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", id).put("method", "tools/call").put("params", JSONObject().put("name", name).put("arguments", args)), sess).bodyText()).getJSONObject("result")

        // 3. Omitted target/device_id executes locally (even when 2 online Windows peers exist)
        onlineWindows.set(0)
        assertFalse(call(3, "snow_media_control", JSONObject().put("action", "play_pause")).getBoolean("isError"))
        assertFalse(call(4, "snow_web_open", JSONObject().put("url", "https://example.com")).getBoolean("isError"))
        assertFalse(call(5, "snow_youtube_play", JSONObject().put("query", "ambient focus")).getBoolean("isError"))
        assertFalse(call(6, "snow_system_volume_set", JSONObject().put("level", 42)).getBoolean("isError"))
        assertFalse(call(7, "snow_share_link", JSONObject().put("text", "local note")).getBoolean("isError"))

        // 4. notification_reply accepts notification_key + reply_text aliases
        val replyGate = call(8, "snow_android_notification_reply", JSONObject().put("notification_key", "nk-1").put("reply_text", "Sure!"))
        assertTrue(replyGate.getBoolean("isError"))
        val replyApprId = JSONObject(replyGate.getJSONArray("content").getJSONObject(0).getString("text")).getString("approval_request_id")
        assertTrue(responder.approveToolRequest(replyApprId))
        val replyOk = call(9, "snow_android_notification_reply", JSONObject().put("notification_key", "nk-1").put("reply_text", "Sure!").put("approval_id", replyApprId))
        assertFalse(replyOk.getBoolean("isError"))

        // 5. Ambiguous vs sole online Windows peer routing
        onlineWindows.set(2)
        val ambig = call(10, "snow_windows_system_info", JSONObject())
        assertTrue(ambig.getBoolean("isError"))
        val ambigJson = JSONObject(ambig.getJSONArray("content").getJSONObject(0).getString("text"))
        assertEquals("AMBIGUOUS_TARGET", ambigJson.getString("status"))
        assertEquals(2, ambigJson.getJSONArray("candidates").length())

        onlineWindows.set(1)
        val soleOnline = call(11, "snow_windows_system_info", JSONObject())
        assertFalse(soleOnline.getBoolean("isError"))
        assertEquals("win-pc-2", JSONObject(soleOnline.getJSONArray("content").getJSONObject(0).getString("text")).getString("forwarded_to"))

        // 6. snow_smart_files search_all_devices passes both limit & max_results
        call(12, "snow_smart_files", JSONObject().put("action", "search_all_devices").put("query", "doc").put("limit", 7))
        val searchCall = recordedCalls.last { it.first == "android_file_search" }.second
        assertEquals(7, (searchCall["limit"] as? Number)?.toInt())
        assertEquals(7, (searchCall["max_results"] as? Number)?.toInt())

        // 7. snow_list_devices, snow_mesh_topology, snow_sync_clipboard standalone, and snow_android_notify + snow_android_device_controls
        assertFalse(call(13, "snow_list_devices", JSONObject()).getBoolean("isError"))
        assertFalse(call(14, "snow_mesh_topology", JSONObject()).getBoolean("isError"))
        assertFalse(call(15, "snow_sync_clipboard", JSONObject().put("text", "synced-standalone")).getBoolean("isError"))

        assertTrue(call(16, "snow_android_notify", JSONObject().put("title", "Bad").put("message", "No").put("url", "file:///etc/passwd")).getBoolean("isError"))
        assertFalse(call(17, "snow_android_notify", JSONObject().put("title", "Hello").put("message", "World").put("url", "https://example.org")).getBoolean("isError"))

        assertFalse(call(18, "snow_android_device_controls", JSONObject().put("action", "set_volume").put("stream", "alarm").put("level", 65)).getBoolean("isError"))
        val dndGate = call(19, "snow_android_device_controls", JSONObject().put("action", "set_dnd").put("enabled", true))
        assertTrue(dndGate.getBoolean("isError"))
        val dndApprId = JSONObject(dndGate.getJSONArray("content").getJSONObject(0).getString("text")).getString("approval_request_id")
        assertTrue(responder.approveToolRequest(dndApprId))
        assertFalse(call(20, "snow_android_device_controls", JSONObject().put("action", "set_dnd").put("enabled", true).put("approval_id", dndApprId)).getBoolean("isError"))

        // 8. Standalone SAF AndroidSmartFilesHandler (metadata, duplicates, organize, zip, unzip, Zip-Slip & symlink rejection)
        class InMemSafNode(
            override var name: String?,
            override val isDirectory: Boolean,
            bytes: ByteArray = ByteArray(0)
        ) : org.snow.capabilities.AndroidFileHandler.SafNode {
            private var deleted = false
            private var data = bytes
            private val children = linkedMapOf<String, InMemSafNode>()
            override val isFile: Boolean get() = !isDirectory
            override val length: Long get() = data.size.toLong()
            override val lastModified: Long get() = 1_700_000_000_000L
            override val canRead: Boolean get() = true
            override val canWrite: Boolean get() = true
            override val exists: Boolean get() = !deleted
            override fun findChild(displayName: String): org.snow.capabilities.AndroidFileHandler.SafNode? =
                children[displayName]?.takeIf { it.exists }
            override fun listChildren(): List<org.snow.capabilities.AndroidFileHandler.SafNode> =
                children.values.filter { it.exists }
            override fun createChildFile(mimeType: String, displayName: String): org.snow.capabilities.AndroidFileHandler.SafNode {
                val n = InMemSafNode(displayName, isDirectory = false)
                children[displayName] = n
                return n
            }
            override fun createChildDirectory(displayName: String): org.snow.capabilities.AndroidFileHandler.SafNode {
                val n = InMemSafNode(displayName, isDirectory = true)
                children[displayName] = n
                return n
            }
            override fun openInputStream(): java.io.InputStream = java.io.ByteArrayInputStream(data)
            override fun openOutputStream(truncate: Boolean): java.io.OutputStream = object : java.io.ByteArrayOutputStream() {
                override fun close() {
                    super.close()
                    data = toByteArray()
                }
            }
            override fun delete(): Boolean {
                deleted = true
                return true
            }
            fun putFile(name: String, content: ByteArray) { children[name] = InMemSafNode(name, false, content) }
        }

        val safRoot = InMemSafNode("TransferRoot", isDirectory = true).apply {
            putFile("dup1.txt", "identical-payload-123".toByteArray())
            putFile("dup2.txt", "identical-payload-123".toByteArray())
            putFile("photo.png", "png-data".toByteArray())
        }
        // Build malicious Zip-Slip archive in SAF
        val zipSlipBaos = java.io.ByteArrayOutputStream()
        java.util.zip.ZipOutputStream(zipSlipBaos).use { zos ->
            zos.putNextEntry(java.util.zip.ZipEntry("../escape.txt"))
            zos.write("pwn".toByteArray())
            zos.closeEntry()
        }
        safRoot.putFile("evil_slip.zip", zipSlipBaos.toByteArray())

        val fh = org.snow.capabilities.AndroidFileHandler(context, { null }, safNodeProviderOverride = { safRoot })
        val sf = org.snow.capabilities.AndroidSmartFilesHandler(context, fh)
        assertEquals("success", sf.handleSmartFiles("metadata", mapOf("path" to "dup1.txt"))["status"])
        assertEquals(1, sf.handleSmartFiles("find_duplicates", emptyMap())["duplicate_group_count"])
        assertEquals(4, sf.handleSmartFiles("organize_preview", mapOf("strategy" to "by_type"))["planned_count"])
        assertEquals("success", sf.handleSmartFiles("zip", mapOf("source_paths" to listOf("dup1.txt", "photo.png"), "archive_path" to "pack.zip"))["status"])
        assertEquals("ZIP_SLIP_DETECTED", sf.handleSmartFiles("unzip", mapOf("archive_path" to "evil_slip.zip", "dest_dir" to "out"))["status"])

        // Build symlink central directory ZIP and confirm SYMLINK_FORBIDDEN block
        val symBaos = java.io.ByteArrayOutputStream()
        java.util.zip.ZipOutputStream(symBaos).use { zos ->
            zos.putNextEntry(java.util.zip.ZipEntry("link.txt"))
            zos.write("/etc/passwd".toByteArray())
            zos.closeEntry()
        }
        val symBytes = symBaos.toByteArray()
        for (i in 0 until symBytes.size - 42) {
            if (symBytes[i] == 0x50.toByte() && symBytes[i + 1] == 0x4B.toByte() &&
                symBytes[i + 2] == 0x01.toByte() && symBytes[i + 3] == 0x02.toByte()
            ) {
                symBytes[i + 4] = 0x1E.toByte()
                symBytes[i + 5] = 0x03.toByte() // Unix host OS
                symBytes[i + 38] = 0x00.toByte()
                symBytes[i + 39] = 0x00.toByte()
                symBytes[i + 40] = 0xFF.toByte()
                symBytes[i + 41] = 0xA1.toByte() // 0xA1FF0000 -> S_IFLNK
            }
        }
        safRoot.putFile("evil_sym.zip", symBytes)
        assertEquals("SYMLINK_FORBIDDEN", sf.handleSmartFiles("unzip", mapOf("archive_path" to "evil_sym.zip", "dest_dir" to "out"))["status"])

        // Valid unzip succeeds cleanly into dest_dir
        assertEquals("success", sf.handleSmartFiles("unzip", mapOf("archive_path" to "pack.zip", "dest_dir" to "extracted"))["status"])
        org.junit.Assert.assertNotNull(safRoot.findChild("extracted")?.findChild("dup1.txt"))

        assertEquals("success", sf.handleSmartFiles("organize_apply", mapOf("strategy" to "by_type"))["status"])
        org.junit.Assert.assertNotNull(safRoot.findChild("Documents")?.findChild("dup1.txt"))
        org.junit.Assert.assertNotNull(safRoot.findChild("Images")?.findChild("photo.png"))

        // 9. Standalone AndroidWorkflowEngine presets, CRUD, recursive guard, dry_run, PENDING_APPROVAL resume & cancel
        val wfList = JSONObject(call(21, "snow_workflow_manage", JSONObject().put("action", "list")).getJSONArray("content").getJSONObject(0).getString("text"))
        assertEquals(4, wfList.getJSONArray("presets").length())

        val wfRecursive = call(22, "snow_workflow_manage", JSONObject()
            .put("action", "create")
            .put("workflow_id", "bad_rec")
            .put("steps", org.json.JSONArray().put(JSONObject().put("action", "snow_workflow_run"))))
        assertTrue(wfRecursive.getBoolean("isError"))

        val dryRes = call(23, "snow_workflow_run", JSONObject().put("workflow_id", "android_health_snapshot").put("dry_run", true))
        assertFalse(dryRes.getBoolean("isError"))
        assertTrue(JSONObject(dryRes.getJSONArray("content").getJSONObject(0).getString("text")).getBoolean("dry_run"))

        val pausedRes = call(24, "snow_workflow_run", JSONObject().put("workflow_id", "android_focus_mode"))
        assertTrue(pausedRes.getBoolean("isError"))
        val pausedJson = JSONObject(pausedRes.getJSONArray("content").getJSONObject(0).getString("text"))
        assertEquals("PENDING_APPROVAL", pausedJson.getString("status"))
        val wfRunId = pausedJson.getString("run_id")
        val wfApprId = pausedJson.getString("approval_request_id")
        assertTrue(responder.approveToolRequest(wfApprId))

        val resumedRes = call(25, "snow_workflow_run", JSONObject().put("workflow_id", "android_focus_mode").put("run_id", wfRunId).put("approval_id", wfApprId))
        assertFalse(resumedRes.getBoolean("isError"))
        assertEquals("COMPLETED", JSONObject(resumedRes.getJSONArray("content").getJSONObject(0).getString("text")).getJSONObject("run").getString("status"))

        // 10. snow_transfer_file requires owner approval then executes cleanly
        val xferGate = call(26, "snow_transfer_file", JSONObject().put("source_path", "Documents/dup1.txt").put("target_device", "win-pc-2"))
        assertTrue(xferGate.getBoolean("isError"))
        val xferApprId = JSONObject(xferGate.getJSONArray("content").getJSONObject(0).getString("text")).getString("approval_request_id")
        assertTrue(responder.approveToolRequest(xferApprId))
        val xferOk = call(27, "snow_transfer_file", JSONObject().put("source_path", "Documents/dup1.txt").put("target_device", "win-pc-2").put("approval_id", xferApprId))
        assertFalse(xferOk.getBoolean("isError"))
    }

    @Test
    fun track2FileTransferScreenFrame1080pAndUploadUriFallback() = runBlocking {
        assertEquals(1_572_864, FileTransferClient.MAX_SCREEN_FRAME_BYTES)

        val cert = AndroidSelfSignedCertGenerator.loadOrCreate(InMemoryPeerHostCertStorage())
        val tokenStorage = InMemoryTokenStorage().apply {
            saveTokenForDevice("sender-a", "tok-a")
            saveTokenForDevice("viewer-b", "tok-b")
            saveToken("tok-b")
        }
        val mediaServer = AndroidPeerMediaServer(
            requestedPort = freeTcpPort(),
            sslContext = cert.sslContext,
            tokenStorage = tokenStorage,
            storageRootDir = File(tempDir, "media_track2").apply { mkdirs() }
        )
        assertTrue(mediaServer.start())

        val pinStorage = InMemoryCertPinStorage().apply {
            pinFingerprintForDevice("sender-a", cert.fingerprint)
            pinFingerprintForDevice("127.0.0.1", cert.fingerprint)
        }
        val tm = SnowTrustManager(pinStorage, targetDeviceIdProvider = { "sender-a" })
        val sslCtx = TlsConfig.createSslContext(tm)
        val rawOkHttp = OkHttpClient.Builder()
            .sslSocketFactory(sslCtx.socketFactory, tm)
            .hostnameVerifier { _, _ -> true }
            .build()

        try {
            // 1. Post a 1 MiB (1_048_576 bytes) 1080p frame -> getScreenFrame must NOT drop it at 512 KiB
            val oneMibFrame = ByteArray(1_048_576) { idx -> (idx % 251).toByte() }
            rawOkHttp.newCall(
                Request.Builder()
                    .url("https://127.0.0.1:${mediaServer.boundPort}/api/v1/screen/frame")
                    .addHeader("Authorization", "Bearer tok-a")
                    .addHeader("X-Snow-Device-Id", "sender-a")
                    .addHeader("X-Snow-Sender-Name", "1080p Host")
                    .addHeader("X-Snow-Session-Id", "sess-1080p")
                    .addHeader("X-Snow-Target-Device-Ids", "viewer-b")
                    .addHeader("X-Snow-Frame-Seq", "42")
                    .post(oneMibFrame.toRequestBody("image/jpeg".toMediaType()))
                    .build()
            ).execute().use { assertEquals(200, it.code) }

            val ftViewer = FileTransferClient(
                context = context,
                deviceId = "viewer-b",
                certPinStorage = pinStorage,
                tokenStorage = tokenStorage,
                useTls = true,
                customClient = rawOkHttp
            )
            val fetched = ftViewer.getScreenFrame("127.0.0.1", mediaServer.boundPort, "sender-a")
            assertNotNull(fetched)
            assertEquals(1_048_576, fetched!!.bytes.size)
            assertEquals(42L, fetched.frameSeq)
        } finally {
            mediaServer.stop()
        }

        // 2. uploadUriStream switches via fallbackTargetProvider and calls transportOrchestrator.pinTransfer on retry
        val payload = "TRACK2_SAF_URI_FAILOVER_PAYLOAD_0123456789".repeat(8).toByteArray()
        val expectedSha = FileTransferClient.computeSha256(ByteArrayInputStream(payload))
        val uploadHostsSeen = mutableListOf<String>()
        val uploadHintsSeen = mutableListOf<String>()
        val pinnedRoutesDuringUpload = mutableListOf<TransportRoute>()
        val orch = TransportOrchestrator()
        orch.markVerified("pc-uri-1", TransportRoute.WIFI_LAN, host = "192.168.1.50", isActive = true)
        orch.registerDiscovered("pc-uri-1", TransportRoute.USB, host = "127.0.0.1", port = 8766)

        val mockHttp = OkHttpClient.Builder().addInterceptor { chain ->
            val req = chain.request()
            val path = req.url.encodedPath
            val host = req.url.host
            val jsonMime = "application/json; charset=utf-8".toMediaType()
            when {
                path.endsWith("/check_duplicate") -> Response.Builder()
                    .request(req).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                    .body("""{"exists":false}""".toResponseBody(jsonMime)).build()
                path.endsWith("/init") -> Response.Builder()
                    .request(req).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                    .body("""{"transfer_id":"xfer-uri-1","offset":0}""".toResponseBody(jsonMime)).build()
                path.endsWith("/status") -> Response.Builder()
                    .request(req).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                    .body("""{"current_offset":0}""".toResponseBody(jsonMime)).build()
                path.contains("/upload/") -> {
                    uploadHostsSeen.add(host)
                    uploadHintsSeen.add(req.header("X-Snow-Transport-Hint").orEmpty())
                    orch.getPinnedTransfer("xfer-uri-1")?.route?.let { pinnedRoutesDuringUpload.add(it) }
                    if (host == "192.168.1.50") {
                        throw IOException("Simulated Wi-Fi drop during SAF upload")
                    }
                    Response.Builder()
                        .request(req).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                        .body("""{"sha256":"$expectedSha","transport":"usb","transport_badge":"USB • Zero Data"}""".toResponseBody(jsonMime))
                        .build()
                }
                else -> Response.Builder()
                    .request(req).protocol(Protocol.HTTP_1_1).code(404).message("Not Found")
                    .body("{}".toResponseBody(jsonMime)).build()
            }
        }.build()

        val uriClient = FileTransferClient(
            context = context,
            deviceId = "android-uri-sender",
            tokenStorage = InMemoryTokenStorage().apply { saveToken("tok-uri") },
            useTls = false,
            customClient = mockHttp,
            targetDeviceIdProvider = { "pc-uri-1" },
            maxRetryAttempts = 2,
            retryBaseDelayMs = 10L
        ).apply {
            transportOrchestrator = orch
            usbMappingVerifiedProvider = { true }
            fallbackTargetProvider = { failedHost, _ ->
                if (failedHost == "192.168.1.50") "127.0.0.1" to 8766 else null
            }
        }

        val uriRes = uriClient.uploadUriStream(
            serverHost = "192.168.1.50",
            transferPort = 8766,
            fileName = "saf_doc.bin",
            fileSize = payload.size.toLong(),
            streamOpener = { ByteArrayInputStream(payload) }
        )
        assertTrue(uriRes is FileTransferClient.TransferResult.Success)
        val okUri = uriRes as FileTransferClient.TransferResult.Success
        assertEquals("usb", okUri.transportRoute)
        assertEquals(listOf("192.168.1.50", "127.0.0.1"), uploadHostsSeen)
        assertEquals(listOf("wifi_lan", "usb"), uploadHintsSeen)
        assertEquals(listOf(TransportRoute.WIFI_LAN, TransportRoute.USB), pinnedRoutesDuringUpload)
        assertNull(orch.getPinnedTransfer("xfer-uri-1"))
    }

    @Test
    fun track2RelayClientDisconnectOnFailureAndOnClosedUnblockWaitersAndFailPending() = runBlocking {
        class LocalFakeWs(private val req: Request) : WebSocket {
            var onSend: ((String) -> Boolean)? = null
            override fun request(): Request = req
            override fun queueSize(): Long = 0L
            override fun send(text: String): Boolean = onSend?.invoke(text) ?: true
            override fun send(bytes: okio.ByteString): Boolean = true
            override fun close(code: Int, reason: String?): Boolean = true
            override fun cancel() {}
        }

        fun kms(
            store: InMemoryPeerHostCertStorage,
            cert: AndroidSelfSignedCertGenerator.GeneratedCertResult
        ): Pair<Array<javax.net.ssl.KeyManager>, String> {
            val (p12, pass) = store.loadKeyStoreMaterial()!!
            val ks = java.security.KeyStore.getInstance("PKCS12").apply { load(p12.inputStream(), pass) }
            val kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, pass) }
            return kmf.keyManagers to cert.fingerprint.replace(":", "")
        }

        val storeA = InMemoryPeerHostCertStorage()
        val idA = AndroidSelfSignedCertGenerator.loadOrCreate(storeA)
        val (kmA, fpA) = kms(storeA, idA)

        val storeB = InMemoryPeerHostCertStorage()
        val idB = AndroidSelfSignedCertGenerator.loadOrCreate(storeB)
        val (kmB, fpB) = kms(storeB, idB)

        fun runLifecycleCase(trigger: (RelayClient, WebSocketListener, WebSocket) -> Unit) = runBlocking {
            val fwdScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            val pinsA = InMemoryCertPinStorage().apply { pinFingerprintForDevice("peer-ready", fpB) }
            val pinsB = InMemoryCertPinStorage().apply { pinFingerprintForDevice("android-a", fpA) }
            lateinit var wsA: LocalFakeWs
            lateinit var wsB: LocalFakeWs
            lateinit var listenerA: WebSocketListener
            lateinit var listenerB: WebSocketListener
            var allowAppRelay = true

            val relayA = RelayClient(
                relayUrl = "wss://relay.example/v1/relay",
                deviceId = "android-a",
                groupId = "grp-t2",
                ticket = "tick-a",
                targetPeerId = "",
                certPinStorage = pinsA,
                isClientMode = true,
                scope = fwdScope,
                usePublicCaForOuterRelay = true
            ).apply {
                keyManagers = kmA
                standbyPairingAllowedProvider = { true }
                webSocketFactory = { req, listener ->
                    listenerA = listener
                    wsA = LocalFakeWs(req).apply {
                        onSend = { txt ->
                            val obj = JSONObject(txt)
                            if (obj.optString("type") == "relay_frame" && obj.optString("target") == "peer-ready" && allowAppRelay) {
                                val fwd = JSONObject()
                                    .put("type", "relay_frame")
                                    .put("source", "android-a")
                                    .put("payload_b64", obj.getString("payload_b64"))
                                    .toString()
                                fwdScope.launch { listenerB.onMessage(wsB, fwd) }
                            }
                            true
                        }
                    }
                    wsA
                }
            }

            val relayB = RelayClient(
                relayUrl = "wss://relay.example/v1/relay",
                deviceId = "peer-ready",
                groupId = "grp-t2",
                ticket = "tick-b",
                targetPeerId = "android-a",
                certPinStorage = pinsB,
                expectedPeerFingerprint = fpA,
                isClientMode = false,
                scope = fwdScope,
                usePublicCaForOuterRelay = true
            ).apply {
                keyManagers = kmB
                standbyPairingAllowedProvider = { true }
                webSocketFactory = { req, listener ->
                    listenerB = listener
                    wsB = LocalFakeWs(req).apply {
                        onSend = { txt ->
                            val obj = JSONObject(txt)
                            if (obj.optString("type") == "relay_frame" && obj.optString("target") == "android-a" && allowAppRelay) {
                                val fwd = JSONObject()
                                    .put("type", "relay_frame")
                                    .put("source", "peer-ready")
                                    .put("payload_b64", obj.getString("payload_b64"))
                                    .toString()
                                fwdScope.launch { listenerA.onMessage(wsA, fwd) }
                            }
                            true
                        }
                    }
                    wsB
                }
            }

            relayA.connect()
            relayB.connect()
            val okResp = Response.Builder().request(wsA.request()).protocol(Protocol.HTTP_1_1).code(101).message("OK").build()
            listenerA.onOpen(wsA, okResp)
            listenerB.onOpen(wsB, okResp)
            listenerA.onMessage(wsA, """{"type":"hello_ack","success":true}""")
            listenerB.onMessage(wsB, """{"type":"hello_ack","success":true}""")

            assertTrue("Tunnel must establish (${relayA.lastErrorMessage})", relayA.ensurePeerTunnel("peer-ready", timeoutMs = 4_000L))

            // Freeze relay forwarding so pendingRequest stays pending in pendingRequests, and start an unresponsive peer tunnel waiter
            allowAppRelay = false
            val pendingReply = CompletableDeferred<SnowMessage>()
            assertTrue(relayA.sendRequest("peer-ready", "battery_status", emptyMap()) { resp ->
                if (!pendingReply.isCompleted) pendingReply.complete(resp)
            })
            val waiterJob = async { relayA.ensurePeerTunnel("peer-unresponsive", timeoutMs = 15_000L) }
            delay(50)

            val startNs = System.nanoTime()
            trigger(relayA, listenerA, wsA)

            val waiterRes = waiterJob.await()
            val errMsg = pendingReply.await()
            val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs)

            assertFalse("Tunnel waiter must complete false immediately on disconnect/failure/close", waiterRes)
            assertTrue("Waiter/pending must unblock immediately without waiting 15s (took ${elapsedMs}ms)", elapsedMs < 3_000L)
            assertEquals(MessageType.ERROR, errMsg.type)
            assertEquals(ErrorCode.INTERNAL_ERROR, errMsg.error?.code)
            assertEquals(ReachabilityState.UNREACHABLE_OFFLINE, relayA.reachabilityState.value)
            assertFalse(relayA.tunnelEstablished.value)
            assertTrue(relayA.establishedPeers.value.isEmpty())

            relayB.disconnect()
        }

        runLifecycleCase { r, _, _ -> r.disconnect() }
        runLifecycleCase { _, l, ws -> l.onFailure(ws, IOException("Socket reset"), null) }
        runLifecycleCase { _, l, ws -> l.onClosed(ws, 1006, "Abnormal closure") }
    }

    @Test
    fun track2WorkflowEngineCapabilityStepIdTemplatingContinueOnErrorAndMediaKeyCodes() = runBlocking {
        // 1. MediaControlHandler dispatches distinct KEYCODE_MEDIA_PAUSE / KEYCODE_MEDIA_PLAY / KEYCODE_MEDIA_PLAY_PAUSE
        val dispatchedKeys = mutableListOf<Pair<Int, String>>()
        val mediaHandler = MediaControlHandler(context).apply {
            keyDispatcherOverride = { keyCode, actionName ->
                dispatchedKeys.add(keyCode to actionName)
                mapOf("status" to "success", "action" to actionName, "key_code" to keyCode)
            }
        }
        assertEquals("success", mediaHandler.handleMediaControl("pause")["status"])
        assertEquals("success", mediaHandler.handleMediaControl("play")["status"])
        assertEquals("success", mediaHandler.handleMediaControl("play_pause")["status"])
        assertEquals(
            listOf(
                KeyEvent.KEYCODE_MEDIA_PAUSE to "pause",
                KeyEvent.KEYCODE_MEDIA_PLAY to "play",
                KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE to "play_pause"
            ),
            dispatchedKeys
        )

        // 2. AndroidWorkflowEngine capability alias, step_id, ${step_id.field.subfield} data piping, and continue_on_error -> PARTIAL
        val engine = AndroidWorkflowEngine(context, storageFileOverride = File(tempDir, "wf_track2.json"))
        val createRes = engine.createOrUpdateWorkflow(
            mapOf(
                "workflow_id" to "pipe_and_partial",
                "name" to "Pipe & Partial",
                "steps" to listOf(
                    mapOf(
                        "step_id" to "find_docs",
                        "capability" to "android_file_search",
                        "params" to mapOf("query" to "notes")
                    ),
                    mapOf(
                        "capability" to "android_file_read",
                        "params" to mapOf(
                            "path" to "\${find_docs.matches.0.path}",
                            "expected_size" to "\${step_1.matches.0.size_bytes}",
                            "summary" to "Read \${find_docs.matches.0.path} bytes=\${step_1.matches.0.size_bytes}"
                        )
                    ),
                    mapOf(
                        "step_id" to "optional_step",
                        "capability" to "media_control",
                        "continue_on_error" to true,
                        "params" to mapOf("action" to "pause")
                    ),
                    mapOf(
                        "step_id" to "final_step",
                        "capability" to "battery_status"
                    )
                )
            ),
            isUpdate = false
        )
        assertEquals("success", createRes["status"])

        val seenStep2Params = mutableMapOf<String, Any?>()
        val runRes = engine.runWorkflow(
            params = mapOf("workflow_id" to "pipe_and_partial"),
            approvalGate = { _, _, _, _, _ -> null },
            stepExecutor = { action, params, _ ->
                when (action) {
                    "android_file_search" -> mapOf(
                        "status" to "success",
                        "matches" to listOf(mapOf("path" to "Notes/readme.md", "size_bytes" to 128))
                    ) to null
                    "android_file_read" -> {
                        seenStep2Params.putAll(params)
                        mapOf("status" to "success", "content" to "hello") to null
                    }
                    "media_control" -> null to "MEDIA_SESSION_MISSING: no active player"
                    "battery_status" -> mapOf("status" to "success", "level" to 92) to null
                    else -> null to "UNKNOWN"
                }
            }
        )
        assertEquals("PARTIAL", runRes["status"])
        assertEquals(true, runRes["success"])
        assertEquals(3, runRes["completed_steps"])
        assertEquals(1, runRes["failed_steps"])
        @Suppress("UNCHECKED_CAST")
        val runObj = runRes["run"] as Map<String, Any?>
        assertEquals("PARTIAL", runObj["status"])
        assertEquals("Notes/readme.md", seenStep2Params["path"])
        assertEquals(128, seenStep2Params["expected_size"]) // Native typed Int preserved!
        assertEquals("Read Notes/readme.md bytes=128", seenStep2Params["summary"])

        // 3. Invalid template reference returns INVALID_TEMPLATE_REF cleanly
        val badPipeCreate = engine.createOrUpdateWorkflow(
            mapOf(
                "workflow_id" to "bad_pipe_wf",
                "steps" to listOf(
                    mapOf("step_id" to "s1", "capability" to "battery_status"),
                    mapOf("capability" to "android_notify", "params" to mapOf("title" to "T", "message" to "\${s1.nonexistent.field}"))
                )
            ),
            isUpdate = false
        )
        assertEquals("success", badPipeCreate["status"])
        val badPipeRun = engine.runWorkflow(
            params = mapOf("workflow_id" to "bad_pipe_wf"),
            approvalGate = { _, _, _, _, _ -> null },
            stepExecutor = { _, _, _ -> mapOf("status" to "success", "level" to 80) to null }
        )
        assertEquals("INVALID_TEMPLATE_REF", badPipeRun["status"])
        assertEquals(false, badPipeRun["success"])
    }

    @Test
    fun track2McpResponderWorkflowBindingApprovalNextActionCompactJsonResourcesAndParallelFanout() {
        val snowId = "SNW-TRK2-5555"
        val hubHost = "hub.snow.example"
        val resourceUrl = "https://$hubHost/u/$snowId/mcp"
        val oauth = AndroidOAuthManager(context, { snowId }, { "https://$hubHost" }, keyProvider = InMemoryAesKeyProvider())
        val scopes = "snow:read snow:write snow:execute snow:mesh"
        val regJson = oauth.handleRegister(
            McpHttpRequest(
                "POST", "/oauth/register",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId", "content-type" to "application/json"),
                body = """{"client_name":"Track2Mcp","redirect_uris":["http://127.0.0.1:9999/cb"],"scope":"$scopes"}""".toByteArray()
            )
        ).body.toString(Charsets.UTF_8)
        val cid = JSONObject(regJson).getString("client_id")
        val verifier = "c".repeat(48) + "Z9_-"
        val challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        )
        val authGet = oauth.handleAuthorize(
            McpHttpRequest(
                "GET", "/oauth/authorize",
                query = "client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&response_type=code&code_challenge=$challenge&code_challenge_method=S256&scope=${scopes.replace(" ", "%20")}&resource=$resourceUrl",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId")
            )
        )
        val pollTok = Regex("""pollTok="([^"]+)"""").find(authGet.body.toString(Charsets.UTF_8))!!.groupValues[1]
        val consentId = oauth.listPendingConsents().last().requestId
        assertTrue(oauth.approveAuthorization(consentId))
        val statusObj = JSONObject(
            oauth.handleAuthorizeStatus(
                McpHttpRequest(
                    "GET", "/oauth/status",
                    query = "request_id=$consentId&poll_token=$pollTok",
                    headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId")
                )
            ).body.toString(Charsets.UTF_8)
        )
        val authCode = AndroidOAuthManager.parseQueryParams(statusObj.getString("redirect_url").substringAfter('?', ""))["code"]!!
        val bearer = JSONObject(
            oauth.handleToken(
                McpHttpRequest(
                    "POST", "/oauth/token",
                    headers = mapOf("content-type" to "application/x-www-form-urlencoded", "x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId"),
                    body = "grant_type=authorization_code&code=$authCode&client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&code_verifier=$verifier&resource=$resourceUrl".toByteArray()
                )
            ).body.toString(Charsets.UTF_8)
        ).getString("access_token")

        val dispatcher = AndroidCapabilityDispatcher(context) { null }
        // Seed a custom workflow containing a secret key to verify redaction in snow://workflows/catalog
        assertEquals(
            "success",
            dispatcher.workflowEngine.createOrUpdateWorkflow(
                mapOf(
                    "workflow_id" to "secret_catalog_wf",
                    "name" to "Catalog Secret Check",
                    "steps" to listOf(
                        mapOf("capability" to "android_notify", "params" to mapOf("title" to "Hi", "message" to "Yo", "token" to "raw-secret-token"))
                    )
                ),
                isUpdate = false
            )["status"]
        )
        // Create two gated workflows to test cryptographic approval binding against cross-workflow replay
        assertEquals(
            "success",
            dispatcher.workflowEngine.createOrUpdateWorkflow(
                mapOf(
                    "workflow_id" to "wf_bind_a",
                    "steps" to listOf(mapOf("capability" to "android_dnd_toggle", "params" to mapOf("enabled" to true)))
                ),
                isUpdate = false
            )["status"]
        )
        assertEquals(
            "success",
            dispatcher.workflowEngine.createOrUpdateWorkflow(
                mapOf(
                    "workflow_id" to "wf_bind_b",
                    "steps" to listOf(mapOf("capability" to "android_dnd_toggle", "params" to mapOf("enabled" to false)))
                ),
                isUpdate = false
            )["status"]
        )

        val dndExecutions = mutableListOf<Pair<String, Boolean?>>()
        val parallelStartedCount = AtomicInteger(0)
        val bothPeersStarted = CompletableDeferred<Unit>()
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "android-t2" },
            localSnowIdProvider = { snowId },
            localCapabilityDispatcher = dispatcher,
            localActionExecutor = { action, params ->
                when (action) {
                    "android_dnd_toggle" -> {
                        dndExecutions.add(action to (params?.get("enabled") as? Boolean))
                        mapOf("status" to "success", "enabled" to params?.get("enabled")) to null
                    }
                    "android_file_search" -> mapOf("status" to "success", "matches" to listOf(mapOf("name" to "local.txt", "path" to "local.txt"))) to null
                    else -> dispatcher.dispatch(action, params)
                }
            },
            peerDirectoryProvider = {
                listOf(
                    McpPeerDescriptor("win-p1", "SNW-WINP-0001", "PC1", "windows", "NET-T2", true, "lan", false),
                    McpPeerDescriptor("phone-p2", "SNW-PHNP-0002", "Phone2", "android", "NET-T2", true, "lan", false)
                )
            },
            peerActionForwarder = { targetId, action, _, _ ->
                if (action == "windows_file_search" || action == "android_file_search") {
                    if (parallelStartedCount.incrementAndGet() >= 2 && !bothPeersStarted.isCompleted) {
                        bothPeersStarted.complete(Unit)
                    }
                    val joined = withTimeoutOrNull(2_000L) { bothPeersStarted.await() }
                    assertNotNull("Peer fan-out must run in parallel across peers", joined)
                    mapOf("status" to "success", "matches" to listOf(mapOf("name" to "$targetId.txt", "path" to "$targetId.txt"))) to null
                } else {
                    mapOf("status" to "success") to null
                }
            },
            localClipboardBufferHandler = { action, _ ->
                if (action == "clipboard_buffer_list") {
                    mapOf(
                        "status" to "success",
                        "device_id" to "android-t2",
                        "items" to listOf(
                            mapOf(
                                "item_id" to "cb_meta_1",
                                "type" to "text",
                                "source_device" to "Pixel",
                                "text" to "DO_NOT_LEAK_FULL_TEXT",
                                "preview_text" to "DO_NOT_LEAK_PREVIEW",
                                "size_bytes" to 21L,
                                "timestamp" to 1700000000.0,
                                "is_pinned" to true
                            )
                        )
                    ) to null
                } else {
                    null to "UNSUPPORTED"
                }
            }
        )

        fun post(body: JSONObject, sess: String? = null) = runBlocking {
            val h = linkedMapOf(
                "Authorization" to "Bearer $bearer",
                "x-forwarded-proto" to "https",
                "x-forwarded-host" to hubHost,
                "x-forwarded-prefix" to "/u/$snowId"
            )
            if (sess != null) h["Mcp-Session-Id"] = sess
            responder.handleForwardedHttp(McpHttpRequest("POST", "/mcp", headers = h, body = body.toString().toByteArray()))
        }

        val sess = post(JSONObject().put("jsonrpc", "2.0").put("id", 1).put("method", "initialize").put("params", JSONObject().put("protocolVersion", "2025-11-25")))
            .headers["Mcp-Session-Id"]!!

        // 1. resources/list & resources/read for snow://clipboard/recent and snow://workflows/catalog
        val resList = JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 2).put("method", "resources/list"), sess).bodyText())
            .getJSONObject("result").getJSONArray("resources")
        val uris = (0 until resList.length()).map { resList.getJSONObject(it).getString("uri") }.toSet()
        assertTrue(AndroidMcpResponder.TOPOLOGY_RESOURCE_URI in uris)
        assertTrue(AndroidMcpResponder.CLIPBOARD_RECENT_RESOURCE_URI in uris)
        assertTrue(AndroidMcpResponder.WORKFLOWS_CATALOG_RESOURCE_URI in uris)

        val clipResJson = JSONObject(
            JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 3).put("method", "resources/read").put("params", JSONObject().put("uri", "snow://clipboard/recent")), sess).bodyText())
                .getJSONObject("result").getJSONArray("contents").getJSONObject(0).getString("text")
        )
        assertTrue(clipResJson.getBoolean("metadata_only"))
        val clipItem0 = clipResJson.getJSONArray("items").getJSONObject(0)
        assertEquals("cb_meta_1", clipItem0.getString("item_id"))
        assertFalse(clipItem0.has("text"))
        assertFalse(clipItem0.has("preview_text"))

        val wfCatalogText = JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 4).put("method", "resources/read").put("params", JSONObject().put("uri", "snow://workflows/catalog")), sess).bodyText())
            .getJSONObject("result").getJSONArray("contents").getJSONObject(0).getString("text")
        assertFalse("Secret token must be redacted in workflows catalog", wfCatalogText.contains("raw-secret-token"))
        assertTrue(wfCatalogText.contains("[REDACTED]"))

        // 2. Overlapping tool descriptions contain disambiguation hints
        val toolsArr = JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 5).put("method", "tools/list"), sess).bodyText())
            .getJSONObject("result").getJSONArray("tools")
        val descByName = (0 until toolsArr.length()).associate {
            val o = toolsArr.getJSONObject(it)
            o.getString("name") to o.getString("description")
        }
        assertTrue(descByName["snow_web_open"]!!.contains("snow_share_link"))
        assertTrue(descByName["snow_share_link"]!!.contains("snow_web_open"))
        assertTrue(descByName["snow_android_open_url"]!!.contains("snow_web_open"))
        assertTrue(descByName["snow_clipboard_search"]!!.contains("snow_clipboard_buffer_list"))
        assertTrue(descByName["snow_clipboard_buffer_list"]!!.contains("snow_clipboard_search"))
        assertTrue(descByName["snow_workflow_manage"]!!.contains("snow_workflow_run"))
        assertTrue(descByName["snow_workflow_run"]!!.contains("snow_workflow_manage"))

        // 3. Compact JSON (no pretty-printed indentation) + request_id/approval_request_id/next_action on APPROVAL_REQUIRED
        val writeGate = JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 6).put("method", "tools/call").put("params", JSONObject().put("name", "snow_android_file_write").put("arguments", JSONObject().put("path", "a.txt").put("content", "x"))), sess).bodyText())
            .getJSONObject("result")
        val writeGateText = writeGate.getJSONArray("content").getJSONObject(0).getString("text")
        assertFalse("toolErrorResult must emit compact JSON", writeGateText.contains("\n  "))
        val writeGateJson = JSONObject(writeGateText)
        assertEquals("APPROVAL_REQUIRED", writeGateJson.getString("status"))
        assertEquals(writeGateJson.getString("approval_request_id"), writeGateJson.getString("request_id"))
        assertTrue(writeGateJson.getString("next_action").contains("approval_id='${writeGateJson.getString("request_id")}'"))

        // 4. Workflow step cryptographic binding: PENDING_APPROVAL emits request_id/approval_request_id/next_action & blocks wrong-workflow replay
        val pauseA = JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 7).put("method", "tools/call").put("params", JSONObject().put("name", "snow_workflow_run").put("arguments", JSONObject().put("workflow_id", "wf_bind_a"))), sess).bodyText())
            .getJSONObject("result")
        val pauseAText = pauseA.getJSONArray("content").getJSONObject(0).getString("text")
        assertFalse(pauseAText.contains("\n  "))
        val pauseAJson = JSONObject(pauseAText)
        assertEquals("PENDING_APPROVAL", pauseAJson.getString("status"))
        val runIdA = pauseAJson.getString("run_id")
        val apprIdA = pauseAJson.getString("approval_request_id")
        assertEquals(apprIdA, pauseAJson.getString("request_id"))
        assertTrue(pauseAJson.getString("next_action").contains("approval_id='$apprIdA'"))
        assertTrue(responder.approveToolRequest(apprIdA))

        // Replay apprIdA against wf_bind_b -> MUST NOT execute wf_bind_b and MUST NOT consume apprIdA!
        val replayB = JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 8).put("method", "tools/call").put("params", JSONObject().put("name", "snow_workflow_run").put("arguments", JSONObject().put("workflow_id", "wf_bind_b").put("approval_id", apprIdA))), sess).bodyText())
            .getJSONObject("result")
        assertTrue(replayB.getBoolean("isError"))
        val replayBJson = JSONObject(replayB.getJSONArray("content").getJSONObject(0).getString("text"))
        assertNotEquals(apprIdA, replayBJson.optString("approval_request_id"))
        assertTrue(dndExecutions.isEmpty())

        // Original wf_bind_a still succeeds with apprIdA and emits compact JSON
        val resumeA = JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 9).put("method", "tools/call").put("params", JSONObject().put("name", "snow_workflow_run").put("arguments", JSONObject().put("workflow_id", "wf_bind_a").put("run_id", runIdA).put("approval_id", apprIdA))), sess).bodyText())
            .getJSONObject("result")
        assertFalse(resumeA.getBoolean("isError"))
        val resumeAText = resumeA.getJSONArray("content").getJSONObject(0).getString("text")
        assertFalse("toolSuccessResult must emit compact JSON", resumeAText.contains("\n  "))
        assertEquals(listOf("android_dnd_toggle" to true), dndExecutions)

        // 5. Parallel smart_files search_all_devices fan-out succeeds concurrently
        val sfRes = JSONObject(post(JSONObject().put("jsonrpc", "2.0").put("id", 10).put("method", "tools/call").put("params", JSONObject().put("name", "snow_smart_files").put("arguments", JSONObject().put("action", "search_all_devices").put("query", "txt"))), sess).bodyText())
            .getJSONObject("result")
        assertFalse(sfRes.getBoolean("isError"))
        val sfJson = JSONObject(sfRes.getJSONArray("content").getJSONObject(0).getString("text"))
        assertEquals(3, sfJson.getInt("total_count"))
    }

    @Test
    fun track2CapabilityDispatcherClipboardWorkflowSyncClipboardSnowIdAndEncryptedZipGuard() = runBlocking {
        // 1. AndroidCapabilityDispatcher routes clipboard_* & workflow_manage/workflow_run + enforces profile tiers
        val executedClipCalls = mutableListOf<String>()
        val dispatcher = AndroidCapabilityDispatcher(context) { null }.apply {
            clipboardBufferExecutor = { action, params ->
                executedClipCalls.add(action)
                mapOf("status" to "success", "success" to true, "action" to action, "echo_q" to params["query"]) to null
            }
        }
        assertTrue(dispatcher.isActionAllowedByProfile("workflow_manage"))
        assertTrue(dispatcher.isActionAllowedByProfile("workflow_run"))
        dispatcher.activePermissionProfile = "clipboard_only"
        assertFalse(dispatcher.isActionAllowedByProfile("workflow_manage"))
        assertFalse(dispatcher.isActionAllowedByProfile("workflow_run"))
        assertTrue(dispatcher.isActionAllowedByProfile("clipboard_search"))
        dispatcher.activePermissionProfile = "full_control"

        val (cbRes, cbErr) = dispatcher.dispatch("clipboard_search", mapOf("action" to "search", "query" to "abc"))
        assertNull(cbErr)
        assertEquals("success", cbRes?.get("status"))
        assertEquals(listOf("clipboard_search"), executedClipCalls)

        val (wfRes, wfErr) = dispatcher.dispatch("workflow_manage", mapOf("action" to "list"))
        assertNull(wfErr)
        assertEquals("success", wfRes?.get("status"))

        val (wfRunRes, wfRunErr) = dispatcher.dispatch("workflow_run", mapOf("workflow_id" to "android_health_snapshot"))
        assertNull(wfRunErr)
        assertEquals("success", wfRunRes?.get("status"))

        // 2. SnowUiRepository sync_clipboard matches target_device by snowId without failing on KeyStore
        val repo = SnowUiRepository.getInstance(context)
        repo.certPinStorageOverrideForTest = InMemoryCertPinStorage()
        repo.tokenStorageOverrideForTest = InMemoryTokenStorage()
        val savedField = SnowUiRepository::class.java.getDeclaredField("_savedDevices").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        val savedFlow = savedField.get(repo) as kotlinx.coroutines.flow.MutableStateFlow<List<org.snow.ui.SavedDevice>>
        savedFlow.value = listOf(
            org.snow.ui.SavedDevice(
                deviceId = "pc-snow-target",
                deviceName = "Workstation",
                host = "192.168.1.44",
                port = 8765,
                deviceType = "pc",
                snowId = "SNW-SYNC-8888"
            )
        )
        repo.onInboundPeerAuthenticated(
            PeerAuthEvent(
                peerDeviceId = "pc-snow-target",
                peerDeviceName = "Workstation",
                peerDeviceType = "pc",
                peerHost = "192.168.1.44",
                peerPort = 8765,
                transferPort = 8766
            )
        )
        val syncSentTo = mutableListOf<String>()
        repo.clipboardPeerActionSenderForTest = { targetId, _, _ ->
            syncSentTo.add(targetId)
            mapOf("status" to "success") to null
        }
        val (syncRes, syncErr) = repo.executeLocalClipboardBufferAction(
            "sync_clipboard",
            mapOf("text" to "sync-via-snow-id", "target_device" to "SNW-SYNC-8888")
        )
        assertNull(syncErr)
        assertEquals("success", syncRes?.get("status"))
        assertEquals(1, syncRes?.get("synced_peers"))
        assertEquals(listOf("pc-snow-target"), syncSentTo)

        // 3. AndroidSmartFilesHandler rejects encrypted ZIP (CD general-purpose bit 0) BEFORE creating any SAF files
        class MemSafNode(
            override var name: String?,
            override val isDirectory: Boolean,
            private var data: ByteArray = ByteArray(0)
        ) : org.snow.capabilities.AndroidFileHandler.SafNode {
            private val children = linkedMapOf<String, MemSafNode>()
            override val isFile: Boolean get() = !isDirectory
            override val length: Long get() = data.size.toLong()
            override val lastModified: Long get() = 1_700_000_000_000L
            override val canRead: Boolean get() = true
            override val canWrite: Boolean get() = true
            override val exists: Boolean get() = true
            override fun findChild(displayName: String): org.snow.capabilities.AndroidFileHandler.SafNode? = children[displayName]
            override fun listChildren(): List<org.snow.capabilities.AndroidFileHandler.SafNode> = children.values.toList()
            override fun createChildFile(mimeType: String, displayName: String): org.snow.capabilities.AndroidFileHandler.SafNode {
                val n = MemSafNode(displayName, false)
                children[displayName] = n
                return n
            }
            override fun createChildDirectory(displayName: String): org.snow.capabilities.AndroidFileHandler.SafNode {
                val n = MemSafNode(displayName, true)
                children[displayName] = n
                return n
            }
            override fun openInputStream() = ByteArrayInputStream(data)
            override fun openOutputStream(truncate: Boolean) = object : java.io.ByteArrayOutputStream() {
                override fun close() { super.close(); data = toByteArray() }
            }
            override fun delete(): Boolean = true
            fun putFile(n: String, b: ByteArray) { children[n] = MemSafNode(n, false, b) }
        }

        val safRoot = MemSafNode("Root", true)
        val encBaos = java.io.ByteArrayOutputStream()
        java.util.zip.ZipOutputStream(encBaos).use { zos ->
            zos.putNextEntry(java.util.zip.ZipEntry("secret.txt"))
            zos.write("cipher".toByteArray())
            zos.closeEntry()
        }
        val encBytes = encBaos.toByteArray()
        for (i in 0 until encBytes.size - 42) {
            if (encBytes[i] == 0x50.toByte() && encBytes[i + 1] == 0x4B.toByte() &&
                encBytes[i + 2] == 0x01.toByte() && encBytes[i + 3] == 0x02.toByte()
            ) {
                encBytes[i + 8] = (encBytes[i + 8].toInt() or 0x01).toByte()
            }
        }
        safRoot.putFile("encrypted.zip", encBytes)
        val fh = org.snow.capabilities.AndroidFileHandler(context, { null }, safNodeProviderOverride = { safRoot })
        val sf = org.snow.capabilities.AndroidSmartFilesHandler(context, fh)
        val encOut = sf.handleSmartFiles("unzip", mapOf("archive_path" to "encrypted.zip", "dest_dir" to "enc_out"))
        assertEquals("ENCRYPTED_ARCHIVE_UNSUPPORTED", encOut["status"])
        assertNull("No SAF destination dir/files may be created on encrypted archive", safRoot.findChild("enc_out"))
    }

    @Test
    fun track2WorkflowEngineUnclosedTemplateAndCaseInsensitiveSuccess() = runBlocking {
        val engine = AndroidWorkflowEngine(context, storageFileOverride = File(tempDir, "wf_bugfixes.json"))

        // 1. Unclosed template "${step_1.foo" must be rejected with INVALID_TEMPLATE_REF
        assertEquals(
            "success",
            engine.createOrUpdateWorkflow(
                mapOf(
                    "workflow_id" to "unclosed_tpl_wf",
                    "steps" to listOf(
                        mapOf("step_id" to "step_1", "capability" to "battery_status"),
                        mapOf(
                            "capability" to "android_notify",
                            "params" to mapOf("title" to "Hi", "message" to "hi \${step_1.foo")
                        )
                    )
                ),
                isUpdate = false
            )["status"]
        )
        val unclosedRun = engine.runWorkflow(
            params = mapOf("workflow_id" to "unclosed_tpl_wf"),
            approvalGate = { _, _, _, _, _ -> null },
            stepExecutor = { _, _, _ -> mapOf("status" to "success", "foo" to "bar") to null }
        )
        assertEquals("INVALID_TEMPLATE_REF", unclosedRun["status"])
        assertEquals(false, unclosedRun["success"])

        // Also reject valid template followed by unclosed template
        assertEquals(
            "success",
            engine.createOrUpdateWorkflow(
                mapOf(
                    "workflow_id" to "mixed_unclosed_tpl_wf",
                    "steps" to listOf(
                        mapOf("step_id" to "step_1", "capability" to "battery_status"),
                        mapOf(
                            "capability" to "android_notify",
                            "params" to mapOf("title" to "Hi", "message" to "\${step_1.foo} and \${step_1.bar")
                        )
                    )
                ),
                isUpdate = false
            )["status"]
        )
        val mixedUnclosedRun = engine.runWorkflow(
            params = mapOf("workflow_id" to "mixed_unclosed_tpl_wf"),
            approvalGate = { _, _, _, _, _ -> null },
            stepExecutor = { _, _, _ -> mapOf("status" to "success", "foo" to "ok", "bar" to "nope") to null }
        )
        assertEquals("INVALID_TEMPLATE_REF", mixedUnclosedRun["status"])
        assertEquals(false, mixedUnclosedRun["success"])

        // 2. Uppercase "status" = "SUCCESS" (without explicit boolean "success") succeeds cleanly
        assertEquals(
            "success",
            engine.createOrUpdateWorkflow(
                mapOf(
                    "workflow_id" to "upper_status_wf",
                    "steps" to listOf(
                        mapOf("step_id" to "win_step", "capability" to "windows_system_info")
                    )
                ),
                isUpdate = false
            )["status"]
        )
        val upperRun = engine.runWorkflow(
            params = mapOf("workflow_id" to "upper_status_wf"),
            approvalGate = { _, _, _, _, _ -> null },
            stepExecutor = { _, _, _ -> mapOf("status" to "SUCCESS", "cpu" to 12) to null }
        )
        assertEquals("success", upperRun["status"])
        assertEquals(true, upperRun["success"])
        assertEquals(1, upperRun["completed_steps"])
    }

    @Test
    fun track2CanonicalJsonAndWorkflowStepReorderedKeysApproval() {
        val mapOrderA = linkedMapOf<String, Any?>(
            "z" to 1,
            "a" to linkedMapOf("d" to true, "b" to "hello \"world\"", "c" to listOf(1, null, linkedMapOf("y" to 2, "x" to 1)))
        )
        val mapOrderB = linkedMapOf<String, Any?>(
            "a" to linkedMapOf("c" to listOf(1, null, linkedMapOf("x" to 1, "y" to 2)), "b" to "hello \"world\"", "d" to true),
            "z" to 1
        )
        val jsonOrderB = JSONObject("""{"a":{"c":[1,null,{"x":1,"y":2}],"b":"hello \"world\"","d":true},"z":1}""")
        val canonA = AndroidMcpResponder.canonicalJsonString(mapOrderA)
        val canonB = AndroidMcpResponder.canonicalJsonString(mapOrderB)
        val canonJson = AndroidMcpResponder.canonicalJsonString(jsonOrderB)
        assertEquals(canonA, canonB)
        assertEquals(canonA, canonJson)
        assertEquals(
            """{"a":{"b":"hello \"world\"","c":[1,null,{"x":1,"y":2}],"d":true},"z":1}""",
            canonA
        )

        val snowId = "SNW-CNON-7777"
        val hubHost = "hub.snow.example"
        val resourceUrl = "https://$hubHost/u/$snowId/mcp"
        val oauth = AndroidOAuthManager(context, { snowId }, { "https://$hubHost" }, keyProvider = InMemoryAesKeyProvider())
        val scopes = "snow:read snow:write snow:execute snow:mesh"
        val regJson = oauth.handleRegister(
            McpHttpRequest(
                "POST", "/oauth/register",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId", "content-type" to "application/json"),
                body = """{"client_name":"CanonMcp","redirect_uris":["http://127.0.0.1:9999/cb"],"scope":"$scopes"}""".toByteArray()
            )
        ).body.toString(Charsets.UTF_8)
        val cid = JSONObject(regJson).getString("client_id")
        val verifier = "k".repeat(48) + "Z9_-"
        val challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        )
        val authGet = oauth.handleAuthorize(
            McpHttpRequest(
                "GET", "/oauth/authorize",
                query = "client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&response_type=code&code_challenge=$challenge&code_challenge_method=S256&scope=${scopes.replace(" ", "%20")}&resource=$resourceUrl",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId")
            )
        )
        val pollTok = Regex("""pollTok="([^"]+)"""").find(authGet.body.toString(Charsets.UTF_8))!!.groupValues[1]
        val consentId = oauth.listPendingConsents().last().requestId
        assertTrue(oauth.approveAuthorization(consentId))
        val statusObj = JSONObject(
            oauth.handleAuthorizeStatus(
                McpHttpRequest(
                    "GET", "/oauth/status",
                    query = "request_id=$consentId&poll_token=$pollTok",
                    headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId")
                )
            ).body.toString(Charsets.UTF_8)
        )
        val authCode = AndroidOAuthManager.parseQueryParams(statusObj.getString("redirect_url").substringAfter('?', ""))["code"]!!
        val bearer = JSONObject(
            oauth.handleToken(
                McpHttpRequest(
                    "POST", "/oauth/token",
                    headers = mapOf("content-type" to "application/x-www-form-urlencoded", "x-forwarded-proto" to "https", "x-forwarded-host" to hubHost, "x-forwarded-prefix" to "/u/$snowId"),
                    body = "grant_type=authorization_code&code=$authCode&client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&code_verifier=$verifier&resource=$resourceUrl".toByteArray()
                )
            ).body.toString(Charsets.UTF_8)
        ).getString("access_token")

        val dispatcher = AndroidCapabilityDispatcher(context) { null }
        assertEquals(
            "success",
            dispatcher.workflowEngine.createOrUpdateWorkflow(
                mapOf(
                    "workflow_id" to "wf_canon_order",
                    "steps" to listOf(mapOf("capability" to "android_dnd_toggle", "params" to mapOf("enabled" to true)))
                ),
                isUpdate = false
            )["status"]
        )
        val seenParams = mutableListOf<Map<String, Any?>>()
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "android-canon" },
            localSnowIdProvider = { snowId },
            localCapabilityDispatcher = dispatcher,
            localActionExecutor = { _, params ->
                seenParams.add(params ?: emptyMap())
                mapOf("status" to "SUCCESS", "enabled" to params?.get("enabled")) to null
            }
        )

        fun postRaw(rawBody: String, sess: String? = null) = runBlocking {
            val h = linkedMapOf(
                "Authorization" to "Bearer $bearer",
                "x-forwarded-proto" to "https",
                "x-forwarded-host" to hubHost,
                "x-forwarded-prefix" to "/u/$snowId"
            )
            if (sess != null) h["Mcp-Session-Id"] = sess
            responder.handleForwardedHttp(McpHttpRequest("POST", "/mcp", headers = h, body = rawBody.toByteArray()))
        }

        val sess = postRaw("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}""")
            .headers["Mcp-Session-Id"]!!

        // Initial run passes nested params with keys in order {z, meta:{d, b}}
        val pauseResp = JSONObject(
            postRaw(
                """{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"snow_workflow_run","arguments":{"workflow_id":"wf_canon_order","params":{"z":"last","meta":{"d":2,"b":1}}}}}""",
                sess
            ).bodyText()
        ).getJSONObject("result")
        val pauseJson = JSONObject(pauseResp.getJSONArray("content").getJSONObject(0).getString("text"))
        assertEquals("PENDING_APPROVAL", pauseJson.getString("status"))
        val runId = pauseJson.getString("run_id")
        val apprId = pauseJson.getString("approval_request_id")
        assertTrue(responder.approveToolRequest(apprId))

        // Resume passes identical params with completely reordered keys {meta:{b, d}, z}
        val resumeResp = JSONObject(
            postRaw(
                """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"snow_workflow_run","arguments":{"workflow_id":"wf_canon_order","run_id":"$runId","approval_id":"$apprId","params":{"meta":{"b":1,"d":2},"z":"last"}}}}""",
                sess
            ).bodyText()
        ).getJSONObject("result")
        assertFalse("Reordered parameter keys must match canonical workflow_step approval hash", resumeResp.getBoolean("isError"))
        val resumeJson = JSONObject(resumeResp.getJSONArray("content").getJSONObject(0).getString("text"))
        assertEquals("success", resumeJson.getString("status"))
        assertEquals(1, seenParams.size)
    }

    @Test
    fun track2LinkShareHandlerRejectsBlankHostUrl() {
        val handler = LinkShareHandler(context)
        val res = handler.handleShareLink("https:///bad", null)
        assertEquals("error", res["status"])
        assertEquals("MALFORMED_URL", res["error"])

        val resMissingHostPort = handler.handleShareLink("http://:8080/bad", null)
        assertEquals("error", resMissingHostPort["status"])
        assertEquals("MALFORMED_URL", resMissingHostPort["error"])
    }

    @Test
    fun track2OneTimeCapturesSupportMultiplexedOnlineRelayedTransport() = runBlocking {
        class LocalFakeWs(private val req: Request) : WebSocket {
            var onSend: ((String) -> Boolean)? = null
            override fun request(): Request = req
            override fun queueSize(): Long = 0L
            override fun send(text: String): Boolean = onSend?.invoke(text) ?: true
            override fun send(bytes: okio.ByteString): Boolean = true
            override fun close(code: Int, reason: String?): Boolean = true
            override fun cancel() {}
        }

        fun kms(
            store: InMemoryPeerHostCertStorage,
            cert: AndroidSelfSignedCertGenerator.GeneratedCertResult
        ): Pair<Array<javax.net.ssl.KeyManager>, String> {
            val (p12, pass) = store.loadKeyStoreMaterial()!!
            val ks = java.security.KeyStore.getInstance("PKCS12").apply { load(p12.inputStream(), pass) }
            val kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, pass) }
            return kmf.keyManagers to cert.fingerprint.replace(":", "")
        }

        val permContext = object : ContextWrapper(context) {
            override fun checkPermission(permission: String, pid: Int, uid: Int): Int =
                PackageManager.PERMISSION_GRANTED
        }

        val storeA = InMemoryPeerHostCertStorage()
        val idA = AndroidSelfSignedCertGenerator.loadOrCreate(storeA)
        val (kmA, fpA) = kms(storeA, idA)

        val storeB = InMemoryPeerHostCertStorage()
        val idB = AndroidSelfSignedCertGenerator.loadOrCreate(storeB)
        val (kmB, fpB) = kms(storeB, idB)

        val fwdScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val receivedKinds = java.util.Collections.synchronizedList(mutableListOf<String>())
        var relayA: RelayClient? = null
        var relayA2: RelayClient? = null
        var relayB: RelayClient? = null

        try {
            suspend fun createConnectedPair(senderDeviceId: String): Pair<RelayClient, RelayClient> {
                val pinsSender = InMemoryCertPinStorage().apply { pinFingerprintForDevice("peer-ready", fpB) }
                val pinsPeer = InMemoryCertPinStorage().apply { pinFingerprintForDevice(senderDeviceId, fpA) }
                lateinit var wsS: LocalFakeWs
                lateinit var wsP: LocalFakeWs
                lateinit var listenerS: WebSocketListener
                lateinit var listenerP: WebSocketListener

                val sender = RelayClient(
                    relayUrl = "wss://relay.example/v1/relay",
                    deviceId = senderDeviceId,
                    groupId = "grp-cap",
                    ticket = "tick-s",
                    targetPeerId = "",
                    certPinStorage = pinsSender,
                    isClientMode = true,
                    scope = fwdScope,
                    usePublicCaForOuterRelay = true
                ).apply {
                    keyManagers = kmA
                    standbyPairingAllowedProvider = { true }
                    webSocketFactory = { req, listener ->
                        listenerS = listener
                        wsS = LocalFakeWs(req).apply {
                            onSend = { txt ->
                                val obj = JSONObject(txt)
                                if (obj.optString("type") == "relay_frame" && obj.optString("target") == "peer-ready") {
                                    val fwd = JSONObject()
                                        .put("type", "relay_frame")
                                        .put("source", senderDeviceId)
                                        .put("payload_b64", obj.getString("payload_b64"))
                                        .toString()
                                    fwdScope.launch { listenerP.onMessage(wsP, fwd) }
                                }
                                true
                            }
                        }
                        wsS
                    }
                }

                val peer = RelayClient(
                    relayUrl = "wss://relay.example/v1/relay",
                    deviceId = "peer-ready",
                    groupId = "grp-cap",
                    ticket = "tick-p",
                    targetPeerId = senderDeviceId,
                    certPinStorage = pinsPeer,
                    expectedPeerFingerprint = fpA,
                    isClientMode = false,
                    scope = fwdScope,
                    usePublicCaForOuterRelay = true
                ).apply {
                    keyManagers = kmB
                    standbyPairingAllowedProvider = { true }
                    cacheStagingDir = File(tempDir, "relay_cap_stage_$senderDeviceId").apply { mkdirs() }
                    fileReceiveHandler = { _, meta, stagedFile ->
                        receivedKinds.add(meta["kind"]?.toString().orEmpty())
                        assertTrue(stagedFile.isFile && stagedFile.length() > 0L)
                        mapOf("saved_path" to stagedFile.absolutePath)
                    }
                    webSocketFactory = { req, listener ->
                        listenerP = listener
                        wsP = LocalFakeWs(req).apply {
                            onSend = { txt ->
                                val obj = JSONObject(txt)
                                if (obj.optString("type") == "relay_frame" && obj.optString("target") == senderDeviceId) {
                                    val fwd = JSONObject()
                                        .put("type", "relay_frame")
                                        .put("source", "peer-ready")
                                        .put("payload_b64", obj.getString("payload_b64"))
                                        .toString()
                                    fwdScope.launch { listenerS.onMessage(wsS, fwd) }
                                }
                                true
                            }
                        }
                        wsP
                    }
                }

                sender.connect()
                peer.connect()
                val okResp = Response.Builder().request(wsS.request()).protocol(Protocol.HTTP_1_1).code(101).message("OK").build()
                listenerS.onOpen(wsS, okResp)
                listenerP.onOpen(wsP, okResp)
                listenerS.onMessage(wsS, """{"type":"hello_ack","success":true}""")
                listenerP.onMessage(wsP, """{"type":"hello_ack","success":true}""")
                return sender to peer
            }

            // 1. ScreenCaptureHandler with cold ONLINE_RELAYED (no pre-warmed peerTunnels)
            val pair1 = createConnectedPair("android-scr")
            val rA1 = pair1.first
            val rB1 = pair1.second
            relayA = rA1
            relayB = rB1
            assertEquals(ReachabilityState.ONLINE_RELAYED, rA1.reachabilityState.value)
            assertFalse("Cold multiplexed relay must have no pre-warmed peerTunnels", rA1.isSessionAndTunnelVerified())

            val screenHandler = ScreenCaptureHandler(permContext) { null }.apply {
                relayClientProvider = { rA1 }
            }
            assertTrue("ScreenCaptureHandler must treat ONLINE_RELAYED as available", screenHandler.isRelayAvailable())
            assertFalse(screenHandler.isRelayAvailable(null))
            assertEquals("peer-ready", screenHandler.resolveRelayTargetPeer("  peer-ready  ", rA1))
            assertEquals("", screenHandler.resolveRelayTargetPeer(null, rA1))

            ScreenCaptureHandler.isConsentGranted = true
            ScreenCaptureHandler.mockBitmapWriter = { f -> f.writeBytes(byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A)) }
            val scrRes = screenHandler.captureScreen(serverHost = "relay", relayMode = true, targetPeerId = "peer-ready")
            assertEquals("Screen capture over cold ONLINE_RELAYED failed: $scrRes", true, scrRes["success"])
            assertEquals("SUCCESS", scrRes["status"])
            assertEquals("remote_relay", scrRes["transport"])

            // 2. CameraCaptureHandler with its own cold ONLINE_RELAYED (no pre-warmed peerTunnels)
            rB1.disconnect()
            val pair2 = createConnectedPair("android-cam")
            val rA2 = pair2.first
            val rB2 = pair2.second
            relayA2 = rA2
            relayB = rB2
            assertEquals(ReachabilityState.ONLINE_RELAYED, rA2.reachabilityState.value)
            assertFalse("Cold multiplexed relay must have no pre-warmed peerTunnels", rA2.isSessionAndTunnelVerified())

            val cameraHandler = CameraCaptureHandler(permContext) { null }.apply {
                relayClientProvider = { rA2 }
            }
            assertTrue("CameraCaptureHandler must treat ONLINE_RELAYED as available", cameraHandler.isRelayAvailable())
            assertFalse(cameraHandler.isRelayAvailable(null))
            assertEquals("peer-ready", cameraHandler.resolveRelayTargetPeer("  peer-ready  ", rA2))
            assertEquals("", cameraHandler.resolveRelayTargetPeer(null, rA2))

            ClipboardHandler.isAppInForeground = true
            CameraCaptureHandler.isUserInteractionActive = true
            CameraCaptureHandler.mockPhotoWriter = { f -> f.writeBytes(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x11, 0x22, 0xFF.toByte(), 0xD9.toByte())) }
            val camRes = cameraHandler.capturePhoto(serverHost = "relay", relayMode = true, targetPeerId = "peer-ready")
            assertEquals("Camera capture over cold ONLINE_RELAYED failed: $camRes", true, camRes["success"])
            assertEquals("SUCCESS", camRes["status"])
            assertEquals("remote_relay", camRes["transport"])
            assertEquals(listOf("screenshot", "camera_photo"), receivedKinds.toList())
        } finally {
            ScreenCaptureHandler.resetConsent()
            CameraCaptureHandler.resetInteraction()
            ClipboardHandler.isAppInForeground = false
            relayA?.disconnect()
            relayA2?.disconnect()
            relayB?.disconnect()
            fwdScope.cancel()
        }
    }
}
