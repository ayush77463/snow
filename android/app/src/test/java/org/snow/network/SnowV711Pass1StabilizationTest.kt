package org.snow.network

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import okhttp3.OkHttpClient
import okhttp3.RequestBody.Companion.toRequestBody
import org.java_websocket.WebSocket
import org.java_websocket.handshake.ClientHandshake
import org.java_websocket.server.WebSocketServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.capabilities.AndroidFileHandler
import org.snow.mcp.AndroidMcpResponder
import org.snow.mcp.AndroidOAuthManager
import org.snow.mcp.McpHttpRequest
import org.snow.security.AndroidSelfSignedCertGenerator
import org.snow.security.DeviceIdentity
import org.snow.security.DeviceKeyIdentity
import org.snow.security.InMemoryAesKeyProvider
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.InMemoryPeerHostCertStorage
import org.snow.security.InMemoryTokenStorage
import org.snow.service.SnowForegroundService
import org.snow.transfer.FileTransferClient
import org.snow.ui.ConnectedPeerSession
import org.snow.ui.SavedDevice
import org.snow.ui.SnowUiRepository
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

@OptIn(ExperimentalCoroutinesApi::class)
class SnowV711Pass1StabilizationTest {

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

    private fun newStubContext(): Context {
        val prefsMap = mutableMapOf<String, MemPrefs>()
        val dir = java.nio.file.Files.createTempDirectory("snow_v711_pass1_").toFile()
        return object : ContextWrapper(null) {
            override fun getApplicationContext(): Context = this
            override fun getFilesDir(): File = dir
            override fun getCacheDir(): File = dir
            override fun getPackageName(): String = "org.snow"
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences =
                prefsMap.getOrPut(name ?: "default") { MemPrefs() }
        }
    }

    private fun freeTcpPort(): Int = ServerSocket(0).use { it.localPort }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun resolveModuleFile(rel: String): File {
        val cands = listOf(File(rel), File("app/$rel"), File("android/app/$rel"))
        return cands.first { it.exists() }
    }

    private fun pkcePair(): Pair<String, String> {
        val verifier = "v711-pass1-pkce-verifier-0123456789abcdef0123456789abcdef"
        val challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        )
        return verifier to challenge
    }

    private inline fun <T> withTempRepo(block: (SnowUiRepository, Context) -> T): T {
        val ctx = newStubContext()
        val mainExec = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainExec.asCoroutineDispatcher())
        val instField = SnowUiRepository::class.java.getDeclaredField("instance").apply { isAccessible = true }
        instField.set(null, null)
        return try {
            val repo = SnowUiRepository.getInstance(ctx)
            block(repo, ctx)
        } finally {
            instField.set(null, null)
            Dispatchers.resetMain()
            mainExec.shutdownNow()
        }
    }

    // -------------------------------------------------------------------------
    // FIX 1: Infinite Clipboard Loop Elimination & Cross-Platform Parity
    // -------------------------------------------------------------------------

    @Test
    fun fix1_broadcastPreRecordsEcho_dropsPermanentErrors_capsRetriesAndTtl() {
        withTempRepo { repo, _ ->
            val sessionsField = SnowUiRepository::class.java.getDeclaredField("_connectedPeerSessions").apply { isAccessible = true }
            val savedField = SnowUiRepository::class.java.getDeclaredField("_savedDevices").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            val sessFlow = sessionsField.get(repo) as kotlinx.coroutines.flow.MutableStateFlow<Map<String, ConnectedPeerSession>>
            @Suppress("UNCHECKED_CAST")
            val savedFlow = savedField.get(repo) as kotlinx.coroutines.flow.MutableStateFlow<List<SavedDevice>>

            savedFlow.value = listOf(
                SavedDevice("pc-1", "Desktop", "192.168.1.10", 8765, deviceType = "pc"),
                SavedDevice("phn-2", "Pixel", "192.168.1.20", 8767, deviceType = "android", transferPort = 8769)
            )
            sessFlow.value = mapOf(
                "pc-1" to ConnectedPeerSession("pc-1", "Desktop", "pc", null, "192.168.1.10", 8765, 8766),
                "phn-2" to ConnectedPeerSession("phn-2", "Pixel", "android", null, "192.168.1.20", 8767, 8769, isInbound = true)
            )

            val dispatched = mutableListOf<Triple<String, String, String>>()
            repo.clipboardPeerActionSenderForTest = { targetId, action, payload ->
                dispatched.add(Triple(targetId, action, (payload["event_id"] as? String).orEmpty()))
                if (targetId == "pc-1" && action == "desktop_clipboard_set") {
                    null to "UNSUPPORTED_ACTION: disabled"
                } else {
                    mapOf("status" to "success") to null
                }
            }

            runBlocking {
                repo.broadcastClipboardToAllPeers(
                    mapOf("type" to "text", "text" to "Hello v7.1.1", "event_id" to "ev-pre-1")
                )
            }

            assertTrue(dispatched.any { it.first == "pc-1" && it.second == "desktop_clipboard_set" })
            assertTrue(dispatched.any { it.first == "phn-2" && it.second == "clipboard_push" })
            assertTrue("seenClipboardEventIds must be recorded BEFORE inbound echo arrives", repo.hasSeenClipboardEventId("ev-pre-1"))

            // Permanent error on pc-1 MUST NOT enqueue offline retry
            val pendingField = SnowUiRepository::class.java.getDeclaredField("pendingOfflineClipboardByPeer").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            val pendingMap = pendingField.get(repo) as MutableMap<String, *>
            assertFalse("Permanent error must NOT be queued for pc-1", pendingMap.containsKey("pc-1"))

            // Transient failure retries max 3 times total, then drops cleanly
            var nowMs = 1_000_000L
            repo.clipboardClockMsProvider = { nowMs }
            repo.clipboardRetryBackoffBaseMs = 0L
            val retryCounter = AtomicInteger(0)
            repo.clipboardPeerActionSenderForTest = { _, _, _ ->
                retryCounter.incrementAndGet()
                null to "NETWORK_TIMEOUT: simulated transient drop"
            }
            repo.queueOfflineClipboardForPeerInternal(
                peerId = "phn-2",
                payload = mapOf("type" to "text", "text" to "transient", "event_id" to "ev-retry-cap"),
                attemptCount = 0,
                queuedAtMs = nowMs
            )
            repeat(5) {
                repo.replayOfflineClipboardForPeer("phn-2")
                Thread.sleep(60)
            }
            assertEquals("Transient retries must stop strictly at max 3 attempts", 3, retryCounter.get())
            assertFalse("Exhausted retry entry must be removed", pendingMap.containsKey("phn-2"))

            // Stale items older than 60s TTL are pruned before replay
            val ttlCounter = AtomicInteger(0)
            repo.clipboardPeerActionSenderForTest = { _, _, _ ->
                ttlCounter.incrementAndGet()
                mapOf("status" to "success") to null
            }
            repo.queueOfflineClipboardForPeerInternal(
                peerId = "phn-2",
                payload = mapOf("type" to "text", "text" to "expired", "event_id" to "ev-ttl-old"),
                attemptCount = 0,
                queuedAtMs = nowMs
            )
            nowMs += SnowUiRepository.CLIPBOARD_OFFLINE_TTL_MS + 5_000L
            repo.replayOfflineClipboardForPeer("phn-2")
            Thread.sleep(40)
            assertEquals("Expired >60s clipboard event must not replay", 0, ttlCounter.get())
        }
    }

    @Test
    fun fix1_peerHostAndDispatcherWireAllClipboardBufferActionsAndTextContent() {
        withTempRepo { repo, ctx ->
            val bufField = SnowUiRepository::class.java.getDeclaredField("_clipboardBufferItems").apply { isAccessible = true }
            val fullTextField = SnowUiRepository::class.java.getDeclaredField("localClipboardFullTextById").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            val bufFlow = bufField.get(repo) as kotlinx.coroutines.flow.MutableStateFlow<List<SnowUiRepository.ClipboardItemDto>>
            @Suppress("UNCHECKED_CAST")
            val fullMap = fullTextField.get(repo) as MutableMap<String, String>

            bufFlow.value = listOf(
                SnowUiRepository.ClipboardItemDto("cb-42", "text", "Android", "Short preview", 24L, 100.0, false, "cb-42", 1L, "self")
            )
            fullMap["cb-42"] = "Full untruncated clipboard text"

            val dispatcher = AndroidCapabilityDispatcher(ctx) { null }.apply {
                activePermissionProfile = "full_control"
                clipboardBufferExecutor = { act, params ->
                    repo.executeLocalClipboardBufferAction(act, params)
                }
            }

            runBlocking {
                val (getMap, getErr) = dispatcher.dispatch("clipboard_buffer_get", mapOf("item_id" to "cb-42"))
                assertNull(getErr)
                assertEquals("Full untruncated clipboard text", getMap?.get("text_content"))
                assertNotNull(getMap?.get("item"))

                val (pinMap, pinErr) = dispatcher.dispatch("clipboard_buffer_pin", mapOf("item_id" to "cb-42", "is_pinned" to true))
                assertNull(pinErr)
                assertEquals(true, pinMap?.get("is_pinned"))
                assertTrue(repo.clipboardBufferItems.value.first().isPinned)

                val (clrMap, clrErr) = dispatcher.dispatch("clipboard_buffer_clear", emptyMap())
                assertNull(clrErr)
                assertEquals(true, clrMap?.get("cleared"))
                assertTrue(repo.clipboardBufferItems.value.isEmpty())
            }

            val hostSrc = resolveModuleFile("src/main/java/org/snow/network/AndroidPeerHostServer.kt").readText()
            for (action in listOf("clipboard_buffer_get", "clipboard_buffer_pin", "clipboard_buffer_clear", "clipboard_buffer_apply")) {
                assertTrue("AndroidPeerHostServer must route $action", hostSrc.contains("\"$action\""))
            }
        }
    }

    // -------------------------------------------------------------------------
    // FIX 2: Render Hub Routing Refresh & High-RTT Resilience
    // -------------------------------------------------------------------------

    @Test
    fun fix2_relayClientInBandRoutingRefresh_andCanonicalPeerSnowIds_andRendezvousRetry() {
        // 1. Live WebSocket test for RelayClient hello_ack + needsRoutingRefresh + update_routing -> routing_updated
        val wsPort = freeTcpPort()
        val routingFrameLatch = CountDownLatch(1)
        val serverStartedLatch = CountDownLatch(1)
        val server = object : WebSocketServer(InetSocketAddress("127.0.0.1", wsPort)) {
            override fun onOpen(conn: WebSocket, handshake: ClientHandshake) {}
            override fun onClose(conn: WebSocket, code: Int, reason: String, remote: Boolean) {}
            override fun onMessage(conn: WebSocket, message: String) {
                val obj = JSONObject(message)
                when (obj.optString("type")) {
                    "hello" -> {
                        val ack = JSONObject()
                            .put("type", "hello_ack")
                            .put("success", true)
                            .put("device_id", "self-dev")
                            .put("network_id", "SNW-NET-AAAA")
                            .put("network_ids", JSONArray(listOf("SNW-NET-AAAA")))
                            .put("peer_snow_ids", JSONArray(listOf("SNW-PEER-1111")))
                        conn.send(ack.toString())
                    }
                    "update_routing" -> {
                        val upd = JSONObject()
                            .put("type", "routing_updated")
                            .put("success", true)
                            .put("network_ids", obj.optJSONArray("network_ids") ?: JSONArray())
                            .put("peer_snow_ids", obj.optJSONArray("peer_snow_ids") ?: JSONArray())
                        conn.send(upd.toString())
                        routingFrameLatch.countDown()
                    }
                }
            }
            override fun onError(conn: WebSocket?, ex: Exception?) {}
            override fun onStart() { serverStartedLatch.countDown() }
        }
        server.start()
        assertTrue(serverStartedLatch.await(3, TimeUnit.SECONDS))
        val scope = kotlinx.coroutines.CoroutineScope(Dispatchers.IO + SupervisorJob())
        val rc = RelayClient(
            relayUrl = "ws://127.0.0.1:$wsPort/v1/tunnel",
            deviceId = "self-dev",
            groupId = "SNW-NET-AAAA",
            ticket = "tok",
            targetPeerId = "",
            certPinStorage = InMemoryCertPinStorage(),
            expectedPeerFingerprint = null,
            isClientMode = true,
            scope = scope,
            hubToken = "hub-tok-1",
            networkId = "SNW-NET-AAAA",
            networkIds = listOf("SNW-NET-AAAA"),
            peerSnowIds = listOf("SNW-PEER-1111")
        )
        try {
            rc.connect()
            assertTrue(runBlocking { rc.awaitHubAuthenticated(5_000L) })
            assertFalse(rc.needsRoutingRefresh(listOf("SNW-NET-AAAA"), listOf("SNW-PEER-1111")))
            assertTrue("New direct_peer Snow ID must trigger routing refresh", rc.needsRoutingRefresh(listOf("SNW-NET-AAAA"), listOf("SNW-PEER-1111", "SNW-PEER-2222")))

            val updated = runBlocking {
                rc.refreshRoutingOnHub(
                    HubSessionAuthMaterial(
                        hubToken = "hub-tok-2",
                        networkId = "SNW-NET-AAAA",
                        networkIds = listOf("SNW-NET-AAAA"),
                        peerSnowIds = listOf("SNW-PEER-1111", "SNW-PEER-2222")
                    ),
                    timeoutMs = 5_000L
                )
            }
            assertTrue(updated)
            assertTrue(routingFrameLatch.await(3, TimeUnit.SECONDS))
            assertFalse("After routing_updated ack, needsRoutingRefresh must clear", rc.needsRoutingRefresh(listOf("SNW-NET-AAAA"), listOf("SNW-PEER-1111", "SNW-PEER-2222")))
        } finally {
            rc.disconnect()
            scope.cancel()
            runCatching { server.stop(500) }
        }

        // 2. Canonical Snow IDs include BOTH federated and direct_peer saved devices
        withTempRepo { repo, _ ->
            val savedField = SnowUiRepository::class.java.getDeclaredField("_savedDevices").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            val savedFlow = savedField.get(repo) as kotlinx.coroutines.flow.MutableStateFlow<List<SavedDevice>>
            savedFlow.value = listOf(
                SavedDevice("d1", "Fed", "10.0.0.2", 8765, snowId = "snw-fed1-aaaa", relationship = "member"),
                SavedDevice("d2", "Direct", "10.0.0.3", 8765, snowId = "snw-dir2-bbbb", relationship = "direct_peer")
            )
            val allPeers = repo.getAllEffectivePeerSnowIds()
            assertTrue("SNW-FED1-AAAA" in allPeers)
            assertTrue("SNW-DIR2-BBBB" in allPeers)
        }

        // 3. AndroidPeerHostManager retries transient 503 during Hub rendezvous registration
        val httpPort = freeTcpPort()
        val rdvHits = AtomicInteger(0)
        val running = AtomicBoolean(true)
        val srvSock = ServerSocket(httpPort)
        val httpThread = Thread {
            while (running.get()) {
                try {
                    val clientSock = srvSock.accept()
                    clientSock.use { sock ->
                        val reader = BufferedReader(InputStreamReader(sock.getInputStream()))
                        val reqLine = reader.readLine().orEmpty()
                        var contentLen = 0
                        while (true) {
                            val h = reader.readLine() ?: break
                            if (h.isEmpty()) break
                            if (h.lowercase().startsWith("content-length:")) {
                                contentLen = h.substringAfter(':').trim().toIntOrNull() ?: 0
                            }
                        }
                        if (contentLen > 0) {
                            val buf = CharArray(contentLen)
                            reader.read(buf, 0, contentLen)
                        }
                        val (code, statusText, bodyStr) = when {
                            reqLine.contains("/v1/hub/challenge") -> Triple(
                                200,
                                "OK",
                                JSONObject().put("challenge_id", "ch-1").put("nonce", "n-1").put("expires_at", 9_999_999_999L).toString()
                            )
                            reqLine.contains("/v1/hub/session") -> Triple(
                                200,
                                "OK",
                                JSONObject().put("token", "hub-jwt-1").put("expires_in", 300).toString()
                            )
                            reqLine.contains("/v1/rendezvous") -> {
                                val hit = rdvHits.incrementAndGet()
                                if (hit == 1) {
                                    Triple(503, "Service Unavailable", "temporary 503")
                                } else {
                                    Triple(200, "OK", JSONObject().put("rendezvous_id", "rdv-retry-ok").toString())
                                }
                            }
                            else -> Triple(404, "Not Found", "{}")
                        }
                        val bodyBytes = bodyStr.toByteArray()
                        val resp = "HTTP/1.1 $code $statusText\r\nContent-Type: application/json\r\nContent-Length: ${bodyBytes.size}\r\nConnection: close\r\n\r\n"
                        sock.getOutputStream().write(resp.toByteArray())
                        sock.getOutputStream().write(bodyBytes)
                        sock.getOutputStream().flush()
                    }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }.apply { isDaemon = true; start() }

        try {
            val mgr = AndroidPeerHostManager(InMemoryPeerHostCertStorage()).apply {
                hubHttpUrlProvider = { "http://127.0.0.1:$httpPort" }
                deviceKeyIdentityProvider = { DeviceKeyIdentity.generate() }
                localDeviceIdProvider = { "host-dev-1" }
            }
            AndroidPeerHostManager::class.java.getDeclaredField("configuredSnowId").apply { isAccessible = true }
                .set(mgr, "SNW-HOST-1234")
            val rdvId = mgr.registerRendezvousSlotSync(pin = "654321")
            assertEquals("rdv-retry-ok", rdvId)
            assertEquals(2, rdvHits.get())
        } finally {
            running.set(false)
            runCatching { srvSock.close() }
            runCatching { httpThread.interrupt() }
        }
    }

    // -------------------------------------------------------------------------
    // FIX 3: Sub-Second USB Detection & Single-Source Transport Badges
    // -------------------------------------------------------------------------

    @Test
    fun fix3_usbCooldownLowered_atomicTransportSyncUpdatesSessionsAndBadges() {
        assertEquals(1500L, SnowForegroundService.USB_PROMOTION_COOLDOWN_MS)
        assertFalse(
            SnowForegroundService.shouldProbeUsbPromotion(
                connectionMode = "auto",
                userDisconnected = false,
                isConnected = true,
                isAuthenticated = true,
                currentHost = "192.168.1.20",
                nowMs = 11_000L,
                lastAttemptMs = 10_000L
            )
        )
        assertTrue(
            SnowForegroundService.shouldProbeUsbPromotion(
                connectionMode = "auto",
                userDisconnected = false,
                isConnected = true,
                isAuthenticated = true,
                currentHost = "192.168.1.20",
                nowMs = 11_600L,
                lastAttemptMs = 10_000L
            )
        )

        withTempRepo { repo, _ ->
            val savedField = SnowUiRepository::class.java.getDeclaredField("_savedDevices").apply { isAccessible = true }
            val sessField = SnowUiRepository::class.java.getDeclaredField("_connectedPeerSessions").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            val savedFlow = savedField.get(repo) as kotlinx.coroutines.flow.MutableStateFlow<List<SavedDevice>>
            @Suppress("UNCHECKED_CAST")
            val sessFlow = sessField.get(repo) as kotlinx.coroutines.flow.MutableStateFlow<Map<String, ConnectedPeerSession>>

            savedFlow.value = listOf(SavedDevice("peer-usb-1", "Desk", "192.168.1.55", 8765, deviceType = "pc"))
            sessFlow.value = mapOf("peer-usb-1" to ConnectedPeerSession("peer-usb-1", "Desk", "pc", null, "192.168.1.55", 8765, 8766))

            repo.syncActiveTransportState("peer-usb-1", "127.0.0.1", 8765, isPrimaryClient = true)
            assertEquals("127.0.0.1:8765", repo.connectedEndpoint.value)
            assertEquals("127.0.0.1", repo.connectedPeerSessions.value["peer-usb-1"]?.host)
            assertEquals("usb", repo.connectedPeerSessions.value["peer-usb-1"]?.transportKind)
            assertEquals(TransportRoute.USB, repo.transportSnapshots.value["peer-usb-1"]?.activeRoute)
            assertEquals("USB • Zero Data", repo.resolveConsistentTransportBadge("peer-usb-1", shortLabel = false))
            assertEquals("USB", repo.resolveConsistentTransportBadge("peer-usb-1", shortLabel = true))

            repo.onClientRouteFallback("peer-usb-1", TransportRoute.USB, "192.168.1.55", 8765)
            assertEquals("192.168.1.55:8765", repo.connectedEndpoint.value)
            assertEquals(TransportRoute.WIFI_LAN, repo.transportSnapshots.value["peer-usb-1"]?.activeRoute)
            assertEquals("Wi-Fi", repo.resolveConsistentTransportBadge("peer-usb-1", shortLabel = true))
        }
    }

    // -------------------------------------------------------------------------
    // FIX 4: Claude Mobile OAuth 2.1 + Streamable HTTP MCP Parity
    // -------------------------------------------------------------------------

    @Test
    fun fix4_claudeCustomSchemeOAuth_oidcScopes_htmlAutoReturn_andMcp405AllowHeader() {
        val ctx = newStubContext()
        val devKey = DeviceKeyIdentity.generate()
        val hubHost = "hub.snow.example"
        val oauth = AndroidOAuthManager(
            context = ctx,
            deviceSnowIdProvider = { devKey.snowId },
            defaultPublicBaseUrlProvider = { "https://$hubHost" },
            keyProvider = InMemoryAesKeyProvider()
        )
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "android-dev" },
            localSnowIdProvider = { devKey.snowId },
            localCapabilityDispatcher = AndroidCapabilityDispatcher(ctx) { null },
            localActionExecutor = { _, _ -> mapOf("status" to "success") to null }
        )

        // Custom RFC 8252 mobile URI schemes allowed, unsafe URIs blocked
        assertTrue(AndroidOAuthManager.validateRedirectUri("claude://oauth/callback"))
        assertTrue(AndroidOAuthManager.validateRedirectUri("com.anthropic.claude://auth/cb"))
        assertFalse(AndroidOAuthManager.validateRedirectUri("javascript:alert(1)"))
        assertFalse(AndroidOAuthManager.validateRedirectUri("file:///etc/passwd"))
        assertFalse(AndroidOAuthManager.validateRedirectUri("intent://scan/#Intent;end"))
        assertFalse(AndroidOAuthManager.validateRedirectUri("https://user:pass@evil.example/cb"))
        assertFalse(AndroidOAuthManager.validateRedirectUri("https://*.evil.example/cb"))
        assertFalse(AndroidOAuthManager.validateRedirectUri("https://evil.example/cb#frag"))
        assertFalse(AndroidOAuthManager.validateRedirectUri("http://192.168.1.5:8080/cb"))

        // DCR + Authorize accepting Claude scheme + benign OIDC scopes alongside MCP scopes
        val reg = oauth.handleRegister(
            McpHttpRequest(
                method = "POST",
                subpath = "/oauth/register",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost),
                body = """{"client_name":"Claude Mobile","redirect_uris":["claude://oauth/callback"],"scope":"openid profile email mcp:tools"}""".toByteArray()
            )
        )
        assertEquals(201, reg.status)
        val cid = JSONObject(reg.bodyText()).getString("client_id")
        val (verifier, challenge) = pkcePair()
        val canonicalResource = "https://$hubHost/u/${devKey.snowId}/mcp"
        val authHtmlResp = oauth.handleAuthorize(
            McpHttpRequest(
                method = "GET",
                subpath = "/oauth/authorize",
                query = "client_id=$cid&redirect_uri=claude://oauth/callback&response_type=code&code_challenge=$challenge&code_challenge_method=S256&scope=openid%20profile%20email%20mcp:tools&resource=$canonicalResource",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost)
            )
        )
        assertEquals(200, authHtmlResp.status)
        val html = authHtmlResp.bodyText()
        assertTrue(html.contains("snow://oauth/approve?request_id="))
        assertTrue(html.contains("Open SNOW App to Approve"))
        assertTrue(html.contains("I Approved"))
        assertTrue(html.contains("visibilitychange"))
        assertTrue(html.contains("pageshow"))
        assertTrue(html.contains("focus"))

        val pollTok = Regex("""pollTok="([^"]+)"""").find(html)!!.groupValues[1]
        val reqId = oauth.listPendingConsents().first().requestId
        assertTrue(oauth.approveAuthorization(reqId))
        val statusObj = JSONObject(
            oauth.handleAuthorizeStatus(
                McpHttpRequest(
                    method = "GET",
                    subpath = "/oauth/status",
                    query = "request_id=$reqId&poll_token=$pollTok",
                    headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost)
                )
            ).bodyText()
        )
        val authCode = AndroidOAuthManager.parseQueryParams(statusObj.getString("redirect_url").substringAfter('?'))["code"]!!
        val tokResp = oauth.handleToken(
            McpHttpRequest(
                method = "POST",
                subpath = "/oauth/token",
                headers = mapOf(
                    "x-forwarded-proto" to "https",
                    "x-forwarded-host" to hubHost,
                    "content-type" to "application/x-www-form-urlencoded"
                ),
                body = "grant_type=authorization_code&client_id=$cid&code=$authCode&redirect_uri=claude://oauth/callback&code_verifier=$verifier&resource=$canonicalResource".toByteArray()
            )
        )
        assertEquals(200, tokResp.status)
        val accessToken = JSONObject(tokResp.bodyText()).getString("access_token")

        // Alone OIDC scopes still succeed gracefully
        val oidcOnly = oauth.handleAuthorize(
            McpHttpRequest(
                method = "GET",
                subpath = "/oauth/authorize",
                query = "client_id=$cid&redirect_uri=claude://oauth/callback&response_type=code&code_challenge=$challenge&code_challenge_method=S256&scope=openid%20email",
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost)
            )
        )
        assertEquals(200, oidcOnly.status)

        // Unauthenticated GET /mcp remains 401; authenticated GET /mcp returns 405 with Allow header
        val unauthGetMcp = runBlocking {
            responder.handleForwardedHttp(
                McpHttpRequest(
                    method = "GET",
                    subpath = "/mcp",
                    headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to hubHost)
                )
            )
        }
        assertEquals(401, unauthGetMcp.status)

        val getMcpResp = runBlocking {
            responder.handleForwardedHttp(
                McpHttpRequest(
                    method = "GET",
                    subpath = "/mcp",
                    headers = mapOf(
                        "x-forwarded-proto" to "https",
                        "x-forwarded-host" to hubHost,
                        "authorization" to "Bearer $accessToken"
                    )
                )
            )
        }
        assertEquals(405, getMcpResp.status)
        assertEquals("POST, DELETE, OPTIONS", getMcpResp.headers["Allow"])

        // Manifest & MainActivity deep link intact
        val manifestText = resolveModuleFile("src/main/AndroidManifest.xml").readText()
        assertTrue(manifestText.contains("""android:scheme="snow""""))
        assertTrue(manifestText.contains("""android:host="oauth""""))
        assertTrue(manifestText.contains("""android:pathPrefix="/approve""""))
        assertTrue(manifestText.contains("android.intent.category.LAUNCHER"))
        val mainActivitySrc = resolveModuleFile("src/main/java/org/snow/ui/MainActivity.kt").readText()
        assertTrue(mainActivitySrc.contains("requestOpenApprovalsSheet"))
    }

    // -------------------------------------------------------------------------
    // FIX 5: Android <-> Android Files, Apps & Peer Host Reliability
    // -------------------------------------------------------------------------

    @Test
    fun fix5_stageDownloadOverRelay_mediaServerCommitDestination_andPeerDeviceTypeAndroid() {
        val ctx = newStubContext()
        val mgr = AndroidPeerHostManager(InMemoryPeerHostCertStorage())
        val sharedRoot = File(ctx.filesDir, "shared_test").apply { mkdirs() }
        val sampleFile = File(sharedRoot, "report.txt").apply { writeText("hello-relay-stage") }
        fun wrapFileNode(f: File): AndroidFileHandler.SafNode = object : AndroidFileHandler.SafNode {
            override val name: String? get() = f.name
            override val isDirectory: Boolean get() = f.isDirectory
            override val isFile: Boolean get() = f.isFile
            override val length: Long get() = f.length()
            override val lastModified: Long get() = f.lastModified()
            override val canRead: Boolean get() = f.canRead()
            override val canWrite: Boolean get() = f.canWrite()
            override val exists: Boolean get() = f.exists()
            override fun findChild(displayName: String): AndroidFileHandler.SafNode? =
                f.listFiles()?.firstOrNull { it.name == displayName }?.let { wrapFileNode(it) }
            override fun listChildren(): List<AndroidFileHandler.SafNode> =
                f.listFiles()?.map { wrapFileNode(it) } ?: emptyList()
            override fun createChildFile(mimeType: String, displayName: String): AndroidFileHandler.SafNode? = null
            override fun createChildDirectory(displayName: String): AndroidFileHandler.SafNode? = null
            override fun openInputStream() = if (f.exists() && f.isFile) f.inputStream() else null
            override fun openOutputStream(truncate: Boolean) = null
        }
        val dispatcher = AndroidCapabilityDispatcher(ctx) { null }.apply {
            activePermissionProfile = "full_control"
            val fhField = AndroidCapabilityDispatcher::class.java.getDeclaredField("fileHandler").apply { isAccessible = true }
            fhField.set(
                this,
                AndroidFileHandler(
                    context = ctx,
                    transferClientProvider = { null },
                    storageRootDirProvider = { sharedRoot },
                    allFilesAccessProvider = { true },
                    safNodeProviderOverride = { wrapFileNode(sharedRoot) }
                )
            )
        }
        mgr.capabilityDispatcherProvider = { dispatcher }

        // 1. desktop_file_stage_download in relay_mode works cleanly without mediaServer
        val stagedResp = mgr.handleRelayedControlAction(
            sourceDeviceId = "peer-android-x",
            action = "desktop_file_stage_download",
            data = mapOf("path" to "report.txt", "principal" to "OWNER_MANUAL", "relay_mode" to true)
        )
        assertNotNull(stagedResp)
        val (stagedPayload, stagedErr) = stagedResp!!
        assertNull(stagedErr)
        val dataMap = stagedPayload?.get("data") as? Map<*, *>
        assertNotNull(dataMap)
        assertEquals(false, dataMap?.get("relay_staged"))
        assertEquals("report.txt", dataMap?.get("file_name"))
        assertEquals(sampleFile.length(), (dataMap?.get("file_size") as? Number)?.toLong())
        assertEquals(sha256Hex(sampleFile.readBytes()), dataMap?.get("sha256"))

        // 2. AndroidPeerMediaServer commits finalized upload via committer (Downloads/SAF)
        val certData = AndroidSelfSignedCertGenerator.loadOrCreate(InMemoryPeerHostCertStorage())
        val serverSslCtx = SSLContext.getInstance("TLS").apply { init(certData.keyManagers, null, null) }
        val tokenStore = InMemoryTokenStorage().apply { saveTokenForDevice("peer-uploader", "tok-upload-1") }
        val transfersRoot = File(ctx.filesDir, "transfers_tmp").apply { mkdirs() }
        val finalDestDir = File(ctx.filesDir, "committed_downloads").apply { mkdirs() }
        val committedNames = mutableListOf<String>()
        val mediaServer = AndroidPeerMediaServer(
            requestedPort = freeTcpPort(),
            sslContext = serverSslCtx,
            tokenStorage = tokenStore,
            storageRootDir = transfersRoot,
            uploadCommitter = { staged, name, _ ->
                val out = File(finalDestDir, name)
                staged.copyTo(out, overwrite = true)
                committedNames.add(out.absolutePath)
                Result.success(out.absolutePath to "saf_transfer_folder")
            }
        )
        val bodyBytes = "media-upload-payload-123".toByteArray()
        val expectedSha = sha256Hex(bodyBytes)
        val started = mediaServer.start()
        assertTrue(started)
        try {
            val trustAll = arrayOf<javax.net.ssl.TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(c: Array<java.security.cert.X509Certificate>, a: String) {}
                override fun checkServerTrusted(c: Array<java.security.cert.X509Certificate>, a: String) {}
                override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
            })
            val clientSslCtx = SSLContext.getInstance("TLSv1.2").apply { init(null, trustAll, null) }
            val client = OkHttpClient.Builder()
                .sslSocketFactory(clientSslCtx.socketFactory, trustAll[0] as X509TrustManager)
                .hostnameVerifier { _, _ -> true }
                .build()
            val initBody = JSONObject()
                .put("file_name", "note.txt")
                .put("file_size", bodyBytes.size.toLong())
                .put("sha256", expectedSha)
                .put("direction", "UPLOAD")
                .toString()
            val initReq = okhttp3.Request.Builder()
                .url("https://127.0.0.1:${mediaServer.boundPort}/api/v1/transfers/init")
                .header("Authorization", "Bearer tok-upload-1")
                .header("X-Snow-Device-Id", "peer-uploader")
                .header("Content-Type", "application/json")
                .post(initBody.toRequestBody(null))
                .build()
            val tid = client.newCall(initReq).execute().use { initResp ->
                assertEquals(200, initResp.code)
                JSONObject(initResp.body?.string().orEmpty()).getString("transfer_id")
            }
            val req = okhttp3.Request.Builder()
                .url("https://127.0.0.1:${mediaServer.boundPort}/api/v1/transfers/upload/$tid")
                .header("Authorization", "Bearer tok-upload-1")
                .header("X-Snow-Device-Id", "peer-uploader")
                .post(bodyBytes.toRequestBody(null))
                .build()
            client.newCall(req).execute().use { resp ->
                assertEquals(200, resp.code)
                val json = JSONObject(resp.body?.string().orEmpty())
                assertTrue(json.optString("saved_path").contains("committed_downloads"))
                assertEquals("saf_transfer_folder", json.optString("storage_mode"))
                assertTrue(committedNames.any { File(it).exists() && File(it).readText() == "media-upload-payload-123" })
            }
        } finally {
            mediaServer.stop()
        }

        // 3. Android peer deviceType saved as "android"
        withTempRepo { repo, _ ->
            repo.recordSuccessfulConnection(
                host = "192.168.1.90",
                port = 8767,
                sessionId = "s-and",
                tier = "peer",
                peerDeviceName = "Galaxy",
                peerDeviceType = "phone",
                peerDeviceId = "and-peer-90"
            )
            val dev = repo.savedDevices.value.first { it.deviceId == "and-peer-90" }
            assertEquals("android", dev.deviceType)
            assertTrue(dev.isPhone)
            assertEquals(8769, dev.transferPort)
        }
    }

    // -------------------------------------------------------------------------
    // FIX 6: Live Screen Sharing Stability & Cleanup
    // -------------------------------------------------------------------------

    @Test
    fun fix6_shortScreenClientTimeouts_relayScreen8sExpiry_andStopBroadcastsAllTargets() {
        val ctx = newStubContext()
        val ftc = FileTransferClient(
            context = ctx,
            deviceId = DeviceIdentity.getOrCreate(ctx).deviceId,
            certPinStorage = InMemoryCertPinStorage(),
            tokenStorage = InMemoryTokenStorage()
        )
        val screenCli = ftc.screenClientForHost("192.168.1.50")
        assertEquals(1_500, screenCli.connectTimeoutMillis)
        assertEquals(2_500, screenCli.readTimeoutMillis)
        assertEquals(2_500, screenCli.writeTimeoutMillis)

        withTempRepo { repo, _ ->
            val profField = SnowUiRepository::class.java.getDeclaredField("_permissionProfileState").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            (profField.get(repo) as kotlinx.coroutines.flow.MutableStateFlow<String>).value = "full_control"

            var nowMs = 5_000_000L
            repo.screenClockMsProvider = { nowMs }
            repo.onIncomingRelayScreenFrame(
                sourceId = "relay-sender-1",
                meta = mapOf("sender_device_id" to "relay-sender-1", "session_id" to "scr-1", "frame_seq" to 1L),
                jpegBytes = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x00)
            )
            assertTrue(repo.incomingScreenStreams.value.containsKey("relay-sender-1"))
            nowMs += SnowUiRepository.RELAY_SCREEN_STALE_MS + 1L
            val remains = repo.pruneStaleRelayScreenStreams(nowMs)
            assertFalse(remains)
            assertTrue(repo.incomingScreenStreams.value.isEmpty())
            repo.closeIncomingViewer()
        }

        val svcSrc = resolveModuleFile("src/main/java/org/snow/service/SnowForegroundService.kt").readText()
        assertTrue(svcSrc.contains("stopScreenShareAndBroadcastToAllTargets"))
        assertTrue(svcSrc.contains("screen_stream_stop"))
        assertTrue(svcSrc.contains("STREAM_STOPPED"))
        assertTrue(svcSrc.contains("postScreenStreamStop"))
    }
}
