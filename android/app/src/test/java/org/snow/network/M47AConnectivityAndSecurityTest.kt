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
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.java_websocket.handshake.ClientHandshake
import org.java_websocket.server.WebSocketServer
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.mcp.AndroidMcpRelayForwarder
import org.snow.mcp.AndroidMcpResponder
import org.snow.mcp.AndroidOAuthManager
import org.snow.protocol.ErrorCode
import org.snow.protocol.JsonSerialization
import org.snow.protocol.SnowError
import org.snow.protocol.SnowMessage
import org.snow.security.AndroidSelfSignedCertGenerator
import org.snow.security.DeviceIdentity
import org.snow.security.DeviceKeyIdentity
import org.snow.security.InMemoryAesKeyProvider
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.InMemoryPeerHostCertStorage
import org.snow.security.InMemoryTokenStorage
import org.snow.security.PairingFlow
import org.snow.security.PairingState
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@OptIn(ExperimentalCoroutinesApi::class)
class M47AConnectivityAndSecurityTest {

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
                for (r in removals) map.remove(r)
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

    private lateinit var mainExecutor: java.util.concurrent.ExecutorService
    private lateinit var mainDispatcher: kotlinx.coroutines.CoroutineDispatcher
    private val prefsByName = mutableMapOf<String, MemPrefs>()
    private lateinit var tempDir: File
    private lateinit var context: Context
    private lateinit var scope: CoroutineScope

    private fun freeTcpPort(): Int = ServerSocket(0).use { it.localPort }

    @Before
    fun setUp() {
        mainExecutor = Executors.newSingleThreadExecutor()
        mainDispatcher = mainExecutor.asCoroutineDispatcher()
        Dispatchers.setMain(mainDispatcher)
        prefsByName.clear()
        tempDir = File(System.getProperty("java.io.tmpdir"), "snow_m47a_${UUID.randomUUID()}").apply { mkdirs() }
        context = object : ContextWrapper(null) {
            override fun getApplicationContext(): Context = this
            override fun getFilesDir(): File = tempDir
            override fun getCacheDir(): File = tempDir
            override fun getPackageName(): String = "org.snow"
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences {
                return prefsByName.getOrPut(name ?: "default") { MemPrefs() }
            }
            override fun startForegroundService(service: Intent?): ComponentName? = null
            override fun startService(service: Intent?): ComponentName? = null
        }
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }

    @After
    fun tearDown() {
        scope.cancel()
        tempDir.deleteRecursively()
        Dispatchers.resetMain()
        mainExecutor.shutdownNow()
    }

    @Test
    fun androidPeerHostStripsForgedMergeApprovalAndClientTrustTier() {
        val certStore = InMemoryPeerHostCertStorage()
        val hostMgr = AndroidPeerHostManager(certStore)
        val tokens = InMemoryTokenStorage()
        val dispatcher = AndroidCapabilityDispatcher(context, transferClientProvider = { null })
        hostMgr.setHostModeSettingEnabled(true)
        assertTrue(
            hostMgr.enableHostMode(
                port = freeTcpPort(),
                tokenStorage = tokens,
                dispatcher = dispatcher,
                localDeviceId = "android-host-sec",
                parentScope = scope,
                mediaPort = freeTcpPort(),
                snowId = "SNW-HOST-SEC1",
                networkId = "SNW-NET-HOST1111"
            )
        )
        try {
            val pin = hostMgr.generatePairingPin()
            val (payload, err) = hostMgr.handleRelayedPairRequest(
                mapOf(
                    "device_id" to "forger-peer-1",
                    "device_name" to "Forger Phone",
                    "pin" to pin,
                    "pairing_mode" to "join_network",
                    "client_network_id" to "SNW-NET-EVIL9999",
                    "network_decision" to "merge",
                    "client_merge_approved" to true,
                    "host_owner_approved" to true,
                    "trust_tier" to "owner"
                ),
                remoteSourceId = "forger-peer-1"
            )
            assertEquals(null, err)
            assertNotNull(payload)
            assertEquals("peer", payload!!["trust_tier"])
            assertEquals("DECISION_REQUIRED", payload["network_action"])
            assertEquals(true, payload["network_conflict"])
            assertNotEquals("MERGED", payload["network_action"])
            assertEquals("SNW-NET-HOST1111", hostMgr.hostState.value.networkId)
        } finally {
            hostMgr.disableHostMode()
        }
    }

    @Test
    fun pairingFlowAndWebSocketClientPropagateFullPeerMetadata() {
        val sentJsons = CopyOnWriteArrayList<JSONObject>()
        var capturedListener: WebSocketListener? = null
        val wsConn = object : WebSocket {
            override fun request() = okhttp3.Request.Builder().url("wss://127.0.0.1:8765").build()
            override fun queueSize() = 0L
            override fun send(text: String): Boolean {
                sentJsons.add(JSONObject(text))
                return true
            }
            override fun send(bytes: okio.ByteString) = true
            override fun close(code: Int, reason: String?) = true
            override fun cancel() {}
        }

        val pinStore = InMemoryCertPinStorage()
        val tokStore = InMemoryTokenStorage().apply { saveTokenForDevice("win-1", "tok-123456") }
        val devIdentity = DeviceIdentity("4b8b8e21-1111-4111-8111-111111111111", "Realme P4", "2026-01-01T00:00:00Z")
        val client = SnowWebSocketClient(
            scope = scope,
            certPinStorage = pinStore,
            tokenStorage = tokStore,
            identity = devIdentity,
            useTls = false
        ).apply {
            autoReconnectEnabled = false
            expectedTargetDeviceId = "win-1"
            localSnowIdProvider = { "SNW-PHON-E123" }
            localPeerHostFingerprintProvider = { "aa:bb:cc:dd:".plus("ee".repeat(28)) }
            localTransferPortProvider = { 8769 }
            webSocketFactory = { _, listener ->
                capturedListener = listener
                mainExecutor.execute {
                    listener.onOpen(
                        wsConn,
                        Response.Builder()
                            .request(wsConn.request())
                            .protocol(okhttp3.Protocol.HTTP_1_1)
                            .code(101)
                            .message("Switching")
                            .build()
                    )
                }
                wsConn
            }
        }

        val pairingFlow = PairingFlow(devIdentity, tokStore).apply {
            localSnowIdProvider = { "SNW-PHON-E123" }
            localPeerHostFingerprintProvider = { "AB".repeat(32) }
            localTransferPortProvider = { 8769 }
            localNetworkIdProvider = { "SNW-NET-1234ABCD" }
        }

        // First trigger connected unauthenticated state via EXPLICIT_PAIRING_INITIATOR
        client.connect("127.0.0.1", 8765, "win-1", ConnectionHandshakeMode.EXPLICIT_PAIRING_INITIATOR)
        val deadline = System.currentTimeMillis() + 3000L
        while (client.connectionState.value != ConnectionState.CONNECTED && System.currentTimeMillis() < deadline) {
            Thread.sleep(20)
        }
        assertEquals(ConnectionState.CONNECTED, client.connectionState.value)
        assertTrue(pairingFlow.submitPin("123456", client, "win-1"))
        val pinReq = sentJsons.first {
            val pl = it.optJSONObject("payload")
            pl?.optString("action") == "pair_request" && pl.optJSONObject("data")?.has("pin") == true
        }.getJSONObject("payload").getJSONObject("data")
        assertEquals("Realme P4", pinReq.getString("device_name"))
        assertEquals("android", pinReq.getString("device_type"))
        assertEquals(8769, pinReq.getInt("transfer_port"))
        assertEquals("SNW-PHON-E123", pinReq.getString("snow_id"))
        assertEquals("AB".repeat(32), pinReq.getString("cert_fingerprint"))

        // Reset lock cleanly and check submitHandshakeToken
        pairingFlow.resetSubmitting()
        sentJsons.clear()
        assertTrue(pairingFlow.submitHandshakeToken("htok_1234567890abcdef", "SNW-NET-1234ABCD", client, "win-1"))
        val htokReq = sentJsons.first {
            it.optJSONObject("payload")?.optString("action") == "pair_request"
        }.getJSONObject("payload").getJSONObject("data")
        assertEquals("android", htokReq.getString("device_type"))
        assertEquals(8769, htokReq.getInt("transfer_port"))
        assertEquals("SNW-PHON-E123", htokReq.getString("snow_id"))
        assertEquals("AB".repeat(32), htokReq.getString("cert_fingerprint"))

        // Now connect in AUTHENTICATED_RECONNECT and inspect auth_request
        sentJsons.clear()
        client.disconnect()
        client.connect("127.0.0.1", 8765, "win-1", ConnectionHandshakeMode.AUTHENTICATED_RECONNECT)
        val deadline2 = System.currentTimeMillis() + 3000L
        while (sentJsons.none { it.optJSONObject("payload")?.optString("action") == "auth_request" } &&
            System.currentTimeMillis() < deadline2
        ) {
            Thread.sleep(20)
        }
        assertNotNull(capturedListener)
        val authReq = sentJsons.first {
            it.optJSONObject("payload")?.optString("action") == "auth_request"
        }.getJSONObject("payload").getJSONObject("data")
        assertEquals("Realme P4", authReq.getString("device_name"))
        assertEquals("android", authReq.getString("device_type"))
        assertEquals(8769, authReq.getInt("transfer_port"))
        assertEquals("SNW-PHON-E123", authReq.getString("snow_id"))
        assertEquals("AABBCCDDEE" + "EE".repeat(27), authReq.getString("cert_fingerprint"))
        client.disconnect()
    }

    @Test
    fun androidMcpForwarderAndRelayClientSendJsonKeepalivePingsAndOmitDefaultGroup() {
        // Verify buildHelloPayload omits default_group for standalone hub_token & includes snow_id
        val helloJson = RelayClient.buildHelloPayload(
            deviceId = "phone-dev-1",
            groupId = "default_group",
            hubToken = "hub-tok-123",
            networkId = "",
            snowId = "SNW-ANDR-1122"
        )
        assertFalse(helloJson.has("network_id"))
        assertEquals("SNW-ANDR-1122", helloJson.getString("snow_id"))
        assertEquals("hub-tok-123", helloJson.getString("hub_token"))

        // Spin up local HTTP hub challenge/session endpoint using pure ServerSocket
        val serverSock = ServerSocket(0)
        val hubPort = serverSock.localPort
        val httpRunning = java.util.concurrent.atomic.AtomicBoolean(true)
        val httpThread = Thread {
            while (httpRunning.get()) {
                val sock = try { serverSock.accept() } catch (_: Exception) { break }
                try {
                    sock.use { s ->
                        val reader = s.getInputStream().bufferedReader()
                        val reqLine = reader.readLine().orEmpty()
                        var contentLength = 0
                        while (true) {
                            val hdr = reader.readLine() ?: break
                            if (hdr.isEmpty()) break
                            if (hdr.startsWith("Content-Length:", ignoreCase = true)) {
                                contentLength = hdr.substringAfter(":").trim().toIntOrNull() ?: 0
                            }
                        }
                        if (contentLength > 0) {
                            val buf = CharArray(contentLength)
                            var read = 0
                            while (read < contentLength) {
                                val r = reader.read(buf, read, contentLength - read)
                                if (r < 0) break
                                read += r
                            }
                        }
                        val jsonStr = if (reqLine.contains("/v1/hub/challenge")) {
                            JSONObject().apply {
                                put("challenge_id", "ch-1")
                                put("nonce", "nonce-1")
                                put("expires_at", (System.currentTimeMillis() / 1000L) + 60L)
                                put("audience", "render-hub-tunnel")
                            }.toString()
                        } else {
                            JSONObject().apply {
                                put("token", "hub-session-tok-1")
                                put("expires_in", 300)
                            }.toString()
                        }
                        val bodyBytes = jsonStr.toByteArray(Charsets.UTF_8)
                        val header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${bodyBytes.size}\r\nConnection: close\r\n\r\n"
                        s.getOutputStream().write(header.toByteArray(Charsets.UTF_8))
                        s.getOutputStream().write(bodyBytes)
                        s.getOutputStream().flush()
                    }
                } catch (_: Exception) {}
            }
        }.apply { isDaemon = true; start() }

        val pingLatch = CountDownLatch(1)
        val devKey = DeviceKeyIdentity.generate()
        val oauth = AndroidOAuthManager(context, { devKey.snowId }, { "http://127.0.0.1:$hubPort" }, keyProvider = InMemoryAesKeyProvider())
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "local-uuid" },
            localSnowIdProvider = { devKey.snowId },
            localCapabilityDispatcher = AndroidCapabilityDispatcher(context) { null }
        )
        var capturedListener: WebSocketListener? = null
        val ws = object : WebSocket {
            override fun request() = okhttp3.Request.Builder().url("ws://127.0.0.1:$hubPort/v1/tunnel").build()
            override fun queueSize() = 0L
            override fun send(text: String): Boolean {
                val obj = JSONObject(text)
                when (obj.optString("type")) {
                    "hello" -> capturedListener?.onMessage(
                        this,
                        JSONObject().put("type", "hello_ack").put("success", true).put("snow_id", devKey.snowId).toString()
                    )
                    "ping" -> pingLatch.countDown()
                }
                return true
            }
            override fun send(bytes: okio.ByteString) = true
            override fun close(code: Int, reason: String?) = true
            override fun cancel() {}
        }

        val fwd = AndroidMcpRelayForwarder(
            hubHttpUrlProvider = { "http://127.0.0.1:$hubPort" },
            deviceIdProvider = { "local-uuid" },
            deviceKeyProvider = { devKey },
            responder = responder,
            enabledProvider = { true },
            allowInsecureLocalhostForTest = true,
            autoReconnect = false,
            webSocketFactory = { _, listener ->
                capturedListener = listener
                listener.onOpen(ws, Response.Builder().request(ws.request()).protocol(okhttp3.Protocol.HTTP_1_1).code(101).message("OK").build())
                ws
            },
            heartbeatIntervalMs = 500L
        )
        try {
            fwd.start()
            assertTrue("AndroidMcpRelayForwarder must emit JSON ping heartbeat", pingLatch.await(4, TimeUnit.SECONDS))
            assertTrue(fwd.isConnected())
        } finally {
            fwd.stop()
            httpRunning.set(false)
            try { serverSock.close() } catch (_: Exception) {}
            try { httpThread.join(1000) } catch (_: Exception) {}
        }
    }

    @Test
    fun standaloneStandbyRendezvousEnforcesUnpinnedPairOnlyAndAllowsPinPairingOverRelay() {
        val hostCertStore = InMemoryPeerHostCertStorage()
        val hostCert = AndroidSelfSignedCertGenerator.loadOrCreate(hostCertStore)
        val hostFp = hostCert.fingerprint.replace(":", "")
        val (p12Bytes, p12Pass) = hostCertStore.loadKeyStoreMaterial()!!
        val ks = java.security.KeyStore.getInstance("PKCS12").apply { load(p12Bytes.inputStream(), p12Pass) }
        val kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, p12Pass) }

        val hostMgr = AndroidPeerHostManager(hostCertStore)
        val dispatcher = AndroidCapabilityDispatcher(context, transferClientProvider = { null })
        val registeredNetIdRef = AtomicReference<String?>()
        val rdvLatch = CountDownLatch(1)
        hostMgr.rendezvousRegistrar = { _, _, _, netId, _ ->
            registeredNetIdRef.set(netId)
            rdvLatch.countDown()
        }
        hostMgr.setHostModeSettingEnabled(true)
        assertTrue(
            hostMgr.enableHostMode(
                port = freeTcpPort(),
                tokenStorage = InMemoryTokenStorage(),
                dispatcher = dispatcher,
                localDeviceId = "8b8b8e21-3333-4333-8333-333333333333",
                parentScope = scope,
                mediaPort = freeTcpPort(),
                snowId = "SNW-HOST-SOLO",
                networkId = null
            )
        )
        val pin = hostMgr.generatePairingPin()
        assertTrue(rdvLatch.await(3, TimeUnit.SECONDS))
        // Standalone rendezvous must NOT synthesize fake SNW-NET-XXXXXXXX network ID!
        assertEquals("", registeredNetIdRef.get())

        val relayPort = freeTcpPort()
        val conns = ConcurrentHashMap<String, org.java_websocket.WebSocket>()
        val pingsSeen = CountDownLatch(1)
        val relayServer = object : WebSocketServer(InetSocketAddress("127.0.0.1", relayPort)) {
            override fun onStart() {}
            override fun onOpen(conn: org.java_websocket.WebSocket, handshake: ClientHandshake) {}
            override fun onClose(conn: org.java_websocket.WebSocket, code: Int, reason: String?, remote: Boolean) {
                conns.entries.removeIf { it.value == conn }
            }
            override fun onMessage(conn: org.java_websocket.WebSocket, message: String) {
                val json = JSONObject(message)
                when (json.optString("type")) {
                    "hello" -> {
                        val dev = json.getString("device_id")
                        conns[dev] = conn
                        conn.send(JSONObject().put("type", "hello_ack").put("success", true).put("device_id", dev).toString())
                    }
                    "ping" -> {
                        pingsSeen.countDown()
                        conn.send(JSONObject().put("type", "pong").toString())
                    }
                    "relay_frame" -> {
                        val target = json.getString("target")
                        val src = conns.entries.firstOrNull { it.value == conn }?.key ?: ""
                        conns[target]?.send(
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
        }.apply {
            isReuseAddr = true
            start()
        }
        Thread.sleep(200)

        val hostRelay = RelayClient(
            relayUrl = "ws://127.0.0.1:$relayPort/v1/tunnel",
            deviceId = "8b8b8e21-3333-4333-8333-333333333333",
            groupId = "",
            ticket = "",
            targetPeerId = "",
            certPinStorage = InMemoryCertPinStorage(),
            expectedPeerFingerprint = null,
            isClientMode = false,
            scope = scope,
            hubToken = "host-hub-tok",
            networkId = "",
            snowId = "SNW-HOST-SOLO",
            heartbeatIntervalMs = 500L
        ).apply {
            keyManagers = kmf.keyManagers
            standbyPairingAllowedProvider = { hostMgr.isHostModeActive() && hostMgr.hasActivePairingCredential() }
            pairingRequestDispatcher = { action, data, sourceId ->
                if (action == "pair_request") hostMgr.handleRelayedPairRequest(data ?: emptyMap(), sourceId)
                else null to SnowError(ErrorCode.UNAUTHORIZED, "Auth required")
            }
            requestDispatcher = { action, _ ->
                mapOf("status" to "should_not_run", "action" to action) to null
            }
        }

        val clientRelay = RelayClient(
            relayUrl = "ws://127.0.0.1:$relayPort/v1/tunnel",
            deviceId = "4b8b8e21-2222-4222-8222-222222222222",
            groupId = "8b8b8e21-3333-4333-8333-333333333333",
            ticket = "",
            targetPeerId = "8b8b8e21-3333-4333-8333-333333333333",
            certPinStorage = InMemoryCertPinStorage(),
            expectedPeerFingerprint = hostFp,
            isClientMode = true,
            scope = scope,
            bootstrapToken = "bs-tok-solo",
            networkId = ""
        ).apply {
            keyManagers = kmf.keyManagers
        }

        try {
            val tunnelUpLatch = CountDownLatch(1)
            clientRelay.onTunnelEstablished = { tunnelUpLatch.countDown() }
            hostRelay.connect()
            Thread.sleep(150)
            clientRelay.connect()
            assertTrue("E2E tunnel should establish between standby host and rendezvous client", tunnelUpLatch.await(5, TimeUnit.SECONDS))
            assertTrue("RelayClient should send JSON ping heartbeat", pingsSeen.await(3, TimeUnit.SECONDS))

            // 1) Capability invocation on unpinned standby tunnel MUST be rejected
            val capErrRef = AtomicReference<SnowMessage>()
            val capLatch = CountDownLatch(1)
            assertTrue(clientRelay.sendRequest("battery_status", emptyMap()) { msg ->
                capErrRef.set(msg)
                capLatch.countDown()
            })
            assertTrue(capLatch.await(4, TimeUnit.SECONDS))
            assertFalse(capErrRef.get().isSuccess)
            assertEquals(ErrorCode.UNAUTHORIZED, capErrRef.get().error?.code)

            // 2) Legitimate pair_request over unpinned standby tunnel MUST succeed cleanly
            val pairRespRef = AtomicReference<SnowMessage>()
            val pairLatch = CountDownLatch(1)
            assertTrue(
                clientRelay.sendRequest(
                    "pair_request",
                    mapOf(
                        "device_id" to "4b8b8e21-2222-4222-8222-222222222222",
                        "device_name" to "Peer Phone",
                        "pin" to pin,
                        "trust_tier" to "owner",
                        "pairing_mode" to "join_network"
                    )
                ) { msg ->
                    pairRespRef.set(msg)
                    pairLatch.countDown()
                }
            )
            assertTrue(pairLatch.await(4, TimeUnit.SECONDS))
            val pairFlow = PairingFlow(DeviceIdentity("4b8b8e21-2222-4222-8222-222222222222", "Peer Phone", "2026-01-01T00:00:00Z"))
            val parsed = pairFlow.handlePairingResponse(pairRespRef.get(), "8b8b8e21-3333-4333-8333-333333333333") as PairingState.Paired
            assertEquals("peer", parsed.trustTier)
            assertEquals("CONSENT_PENDING", parsed.networkAction)
            assertEquals("direct_peer", parsed.relationship)
        } finally {
            clientRelay.disconnect()
            hostRelay.disconnect()
            relayServer.stop(500)
            hostMgr.disableHostMode()
        }
    }

    @Test
    fun settingsScreenExposesHonestRemoteMcpStatesWithoutRawErrorDump() {
        val candidate0 = File("src/main/java/org/snow/ui/settings/SettingsScreen.kt")
        val candidate1 = File("app/src/main/java/org/snow/ui/settings/SettingsScreen.kt")
        val candidate2 = File("android/app/src/main/java/org/snow/ui/settings/SettingsScreen.kt")
        val file = listOf(candidate0, candidate1, candidate2).first { it.exists() }
        val src = file.readText()
        assertFalse(src.contains("ignoredMcpError"))
        assertFalse(src.contains("text = androidMcpError"))
        assertTrue(src.contains("\"CONNECTING\""))
        assertTrue(src.contains("\"ACTIVE\""))
        assertTrue(src.contains("\"OFFLINE\""))
        assertTrue(src.contains("mcpStatusHint"))
    }
}
