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
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.java_websocket.handshake.ClientHandshake
import org.java_websocket.server.WebSocketServer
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
import org.snow.capabilities.AndroidFileHandler
import org.snow.protocol.ErrorCode
import org.snow.protocol.JsonSerialization
import org.snow.protocol.SnowMessage
import org.snow.security.AndroidSelfSignedCertGenerator
import org.snow.security.DeviceIdentity
import org.snow.security.DeviceKeyIdentity
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.InMemoryPeerHostCertStorage
import org.snow.security.InMemoryTokenStorage
import org.snow.service.SnowForegroundService
import org.snow.transfer.FileTransferClient
import org.snow.ui.SavedDevice
import org.snow.ui.SnowUiRepository
import java.io.ByteArrayInputStream
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

@OptIn(ExperimentalCoroutinesApi::class)
class M47BRemoteMeshAndHandoverTest {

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
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply { if (key != null) pending[key] = values?.toSet() }
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) removals.add(key) }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean {
                if (clearAll) map.clear()
                removals.forEach { map.remove(it) }
                pending.forEach { (k, v) -> if (v == null) map.remove(k) else map[k] = v }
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
        tempDir = File(System.getProperty("java.io.tmpdir"), "snow_m47b_${UUID.randomUUID()}").apply { mkdirs() }
        context = object : ContextWrapper(null) {
            override fun getApplicationContext(): Context = this
            override fun getFilesDir(): File = tempDir
            override fun getCacheDir(): File = tempDir
            override fun getPackageName(): String = "org.snow"
            override fun getExternalFilesDir(type: String?): File = File(tempDir, "ext_${type ?: "default"}").apply { mkdirs() }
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
    fun deviceKeyIdentityCanonicalizesMultiNetworkAndPeerSnowIds() {
        val normNets = DeviceKeyIdentity.normalizeNetworkIds(
            listOf("snw-net-bbbb2222", "SNW-NET-AAAA1111", "SNW-NET-AAAA1111", "bad-id")
        )
        assertEquals(listOf("SNW-NET-AAAA1111", "SNW-NET-BBBB2222"), normNets)

        val normPeers = DeviceKeyIdentity.normalizePeerSnowIds(
            listOf("snw-peer-2222", "SNW-1111-2222", "SNW-1111-2222", "bad")
        )
        assertEquals(listOf("SNW-1111-2222", "SNW-PEER-2222"), normPeers)

        val dk = DeviceKeyIdentity.generate()
        val msgBytes = DeviceKeyIdentity.canonicalDeviceHubChallengeMessage(
            challengeId = "ch-1",
            nonce = "n-1",
            expiresAt = 1700000000L,
            snowId = dk.snowId,
            publicKeyB64 = dk.publicKeyB64,
            deviceId = "dev-a",
            networkId = "SNW-NET-AAAA1111",
            audience = "render-hub-tunnel",
            networkIds = normNets,
            peerSnowIds = normPeers
        )
        val txt = msgBytes.toString(Charsets.UTF_8)
        assertTrue(txt.contains("SNW-NET-AAAA1111,SNW-NET-BBBB2222"))
        assertTrue(txt.contains("SNW-1111-2222,SNW-PEER-2222"))
        assertTrue(
            dk.signDeviceHubChallenge(
                challengeId = "ch-1",
                nonce = "n-1",
                expiresAt = 1700000000L,
                deviceId = "dev-a",
                networkId = "SNW-NET-AAAA1111",
                networkIds = normNets,
                peerSnowIds = normPeers
            ).isNotBlank()
        )
    }

    @Test
    fun relayClientMultiplexesMultiPeersStreamsChunksAndRefreshesToken() {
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

        val storeC = InMemoryPeerHostCertStorage()
        val idC = AndroidSelfSignedCertGenerator.loadOrCreate(storeC)
        val (kmC, fpC) = kms(storeC, idC)

        val relayPort = freeTcpPort()
        val conns = ConcurrentHashMap<String, org.java_websocket.WebSocket>()
        val hellosSeen = CopyOnWriteArrayList<JSONObject>()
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
                        hellosSeen.add(json)
                        conns[dev] = conn
                        conn.send(JSONObject().put("type", "hello_ack").put("success", true).put("device_id", dev).toString())
                    }
                    "ping" -> conn.send(JSONObject().put("type", "pong").toString())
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

        val pinsA = InMemoryCertPinStorage().apply {
            pinFingerprintForDevice("peer-b", fpB)
            pinFingerprintForDevice("peer-c", fpC)
        }
        val pinsB = InMemoryCertPinStorage().apply { pinFingerprintForDevice("peer-a", fpA) }
        val pinsC = InMemoryCertPinStorage().apply { pinFingerprintForDevice("peer-a", fpA) }

        val receivedOnB = CopyOnWriteArrayList<Pair<Map<String, Any?>, File>>()
        val refreshCount = AtomicInteger(0)

        val clientA = RelayClient(
            relayUrl = "ws://127.0.0.1:$relayPort/v1/tunnel",
            deviceId = "peer-a",
            groupId = "SNW-NET-11112222",
            ticket = "",
            targetPeerId = "",
            certPinStorage = pinsA,
            expectedPeerFingerprint = null,
            isClientMode = true,
            scope = scope,
            hubToken = "tok-a-1",
            networkId = "SNW-NET-11112222",
            snowId = "SNW-PEER-AAAA",
            networkIds = listOf("SNW-NET-11112222", "SNW-NET-33334444"),
            peerSnowIds = listOf("SNW-PEER-CCCC")
        ).apply {
            keyManagers = kmA
            hubTokenRefresher = {
                refreshCount.incrementAndGet()
                HubSessionAuthMaterial(
                    hubToken = "tok-a-refreshed-${refreshCount.get()}",
                    networkId = "SNW-NET-11112222",
                    networkIds = listOf("SNW-NET-11112222", "SNW-NET-33334444"),
                    peerSnowIds = listOf("SNW-PEER-CCCC")
                )
            }
            cacheStagingDir = File(tempDir, "stageA").apply { mkdirs() }
            requestDispatcherWithSource = { _: String, action: String, _: Map<String, Any?>? ->
                mapOf("from" to "a", "action" to action) to null
            }
        }

        val clientB = RelayClient(
            relayUrl = "ws://127.0.0.1:$relayPort/v1/tunnel",
            deviceId = "peer-b",
            groupId = "SNW-NET-11112222",
            ticket = "",
            targetPeerId = "peer-a",
            certPinStorage = pinsB,
            expectedPeerFingerprint = fpA,
            isClientMode = false,
            scope = scope,
            hubToken = "tok-b",
            networkId = "SNW-NET-11112222",
            networkIds = listOf("SNW-NET-11112222")
        ).apply {
            keyManagers = kmB
            cacheStagingDir = File(tempDir, "stageB").apply { mkdirs() }
            fileReceiveHandler = { _: String, meta: Map<String, Any?>, stagedFile: File ->
                val kept = File(tempDir, "kept_${stagedFile.name}")
                stagedFile.copyTo(kept, overwrite = true)
                receivedOnB.add(meta to kept)
                mapOf("status" to "ok", "saved_path" to kept.absolutePath)
            }
            requestDispatcherWithSource = { _: String, action: String, _: Map<String, Any?>? ->
                mapOf("from" to "peer-b", "action" to action) to null
            }
        }

        val clientC = RelayClient(
            relayUrl = "ws://127.0.0.1:$relayPort/v1/tunnel",
            deviceId = "peer-c",
            groupId = "SNW-NET-33334444",
            ticket = "",
            targetPeerId = "peer-a",
            certPinStorage = pinsC,
            expectedPeerFingerprint = fpA,
            isClientMode = false,
            scope = scope,
            hubToken = "tok-c",
            networkId = "SNW-NET-33334444",
            networkIds = listOf("SNW-NET-33334444")
        ).apply {
            keyManagers = kmC
            cacheStagingDir = File(tempDir, "stageC").apply { mkdirs() }
            requestDispatcherWithSource = { _: String, action: String, _: Map<String, Any?>? ->
                mapOf("from" to "peer-c", "action" to action) to null
            }
        }

        try {
            clientB.connect()
            clientC.connect()
            clientA.connect()
            val deadline = System.currentTimeMillis() + 5_000L
            while (System.currentTimeMillis() < deadline &&
                (clientA.reachabilityState.value != org.snow.network.ReachabilityState.ONLINE_RELAYED ||
                    clientB.reachabilityState.value != org.snow.network.ReachabilityState.ONLINE_RELAYED ||
                    clientC.reachabilityState.value != org.snow.network.ReachabilityState.ONLINE_RELAYED)
            ) {
                Thread.sleep(50)
            }
            assertEquals(org.snow.network.ReachabilityState.ONLINE_RELAYED, clientA.reachabilityState.value)
            assertEquals(org.snow.network.ReachabilityState.ONLINE_RELAYED, clientB.reachabilityState.value)
            assertEquals(org.snow.network.ReachabilityState.ONLINE_RELAYED, clientC.reachabilityState.value)

            runBlocking {
                // Establish multiplexed E2E tunnels to BOTH peer-b and peer-c simultaneously!
                val okB = clientA.ensurePeerTunnel("peer-b", 5_000L)
                val okC = clientA.ensurePeerTunnel("peer-c", 5_000L)
                assertTrue("Tunnel A->B must establish (errA=${clientA.lastErrorMessage}, errB=${clientB.lastErrorMessage}, stateA=${clientA.reachabilityState.value})", okB)
                assertTrue("Tunnel A->C must establish (errA=${clientA.lastErrorMessage}, errC=${clientC.lastErrorMessage})", okC)
                assertTrue(clientA.isPeerTunnelEstablished("peer-b"))
                assertTrue(clientA.isPeerTunnelEstablished("peer-c"))

                // Unknown unpinned peer must fail closed!
                assertFalse(clientA.ensurePeerTunnel("rogue-peer", 500L))

                val respB = clientA.sendRequestAwait("peer-b", "ping_test", emptyMap(), 4_000L)
                val respC = clientA.sendRequestAwait("peer-c", "ping_test", emptyMap(), 4_000L)
                val fromB = (respB?.payload?.get("data") as? Map<*, *>)?.get("from") ?: respB?.payload?.get("from")
                val fromC = (respC?.payload?.get("data") as? Map<*, *>)?.get("from") ?: respC?.payload?.get("from")
                assertEquals("peer-b", fromB)
                assertEquals("peer-c", fromC)

                // Multi-chunk 200 KiB file streaming via SNOW_FILE_CHUNK\0
                val payload = ByteArray(200 * 1024) { (it % 251).toByte() }
                val bigFile = File(tempDir, "chunked_200k.bin").apply { writeBytes(payload) }
                val sha = FileTransferClient.computeSha256(bigFile)
                val progressSeen = AtomicInteger(0)
                val upRes = clientA.sendFileViaRelay(
                    targetPeerId = "peer-b",
                    sourceFile = bigFile,
                    transferId = "tx-m47b-1",
                    kind = "file",
                    fileName = "chunked_200k.bin",
                    sha256 = sha,
                    progressCb = { _, _ -> progressSeen.incrementAndGet() }
                )
                assertEquals(true, upRes["success"])
                assertEquals("SUCCESS", upRes["status"])
                assertTrue(progressSeen.get() >= 1)
                assertEquals(1, receivedOnB.size)
                assertTrue(payload.contentEquals(receivedOnB[0].second.readBytes()))

                // 0-byte file streaming
                val emptyFile = File(tempDir, "empty.txt").apply { writeBytes(ByteArray(0)) }
                val emptySha = FileTransferClient.computeSha256(emptyFile)
                val emptyRes = clientA.sendFileViaRelay(
                    targetPeerId = "peer-b",
                    sourceFile = emptyFile,
                    transferId = "tx-m47b-empty",
                    kind = "file",
                    fileName = "empty.txt",
                    sha256 = emptySha
                )
                assertEquals(true, emptyRes["success"])
                assertEquals("SUCCESS", emptyRes["status"])
                assertEquals(2, receivedOnB.size)

                // > 100 MiB relay stream must reject upfront
                val overRes = clientA.sendStreamViaRelay(
                    targetPeerId = "peer-b",
                    streamOpener = { ByteArrayInputStream(ByteArray(0)) },
                    totalSize = RelayClient.MAX_RELAY_TRANSFER_BYTES + 1024L,
                    transferId = "tx-m47b-huge",
                    fileName = "huge.bin",
                    sha256 = "0".repeat(64)
                )
                assertEquals(false, overRes["success"])
                assertEquals("RELAY_QUOTA_EXCEEDED", overRes["status"])
            }

            // Trigger server close 4001 and verify hubTokenRefresher runs automatically on reconnect
            val preCount = refreshCount.get()
            conns["peer-a"]?.close(4001, "hub token expired")
            val waitRefreshEnd = System.currentTimeMillis() + 5_000L
            while (refreshCount.get() == preCount && System.currentTimeMillis() < waitRefreshEnd) {
                Thread.sleep(80)
            }
            assertTrue("Expected hubTokenRefresher invocation after 4001 close", refreshCount.get() > preCount)
        } finally {
            clientA.disconnect()
            clientB.disconnect()
            clientC.disconnect()
            relayServer.stop(400)
        }
    }

    @Test
    fun qrFastFailoverPairOnlyHostAndUsbHandover() {
        // 1) USB loopback fallback helper on RECONNECTING state
        val fallback = SnowForegroundService.resolveUsbFallbackTarget(
            lastWifiHost = "192.168.1.44",
            lastWifiPort = 8765,
            savedHost = "127.0.0.1",
            savedPort = 8765
        )
        assertNotNull(fallback)
        assertEquals("192.168.1.44", fallback!!.first)

        // 2) AndroidPeerHostServer honors pairing_mode=pair_only without forming network
        val hostCertStore = InMemoryPeerHostCertStorage()
        val hostMgr = AndroidPeerHostManager(hostCertStore)
        val dispatcher = AndroidCapabilityDispatcher(context) { null }
        hostMgr.setHostModeSettingEnabled(true)
        assertTrue(
            hostMgr.enableHostMode(
                port = freeTcpPort(),
                tokenStorage = InMemoryTokenStorage(),
                dispatcher = dispatcher,
                localDeviceId = "host-paironly",
                parentScope = scope,
                mediaPort = freeTcpPort(),
                snowId = "SNW-HOST-PAIR",
                networkId = "SNW-NET-AAAA5555"
            )
        )
        try {
            val pin = hostMgr.generatePairingPin()
            val (payload, err) = hostMgr.handleRelayedPairRequest(
                mapOf(
                    "device_id" to "guest-peer-1",
                    "device_name" to "Guest",
                    "pin" to pin,
                    "pairing_mode" to "pair_only"
                ),
                remoteSourceId = "guest-peer-1"
            )
            assertNull(err)
            assertNotNull(payload)
            assertEquals("PAIR_ONLY", payload!!["network_action"])
            assertEquals("direct_peer", payload["relationship"])
            assertFalse(payload.containsKey("network_id"))
        } finally {
            hostMgr.disableHostMode()
        }

        // 3) AndroidFileHandler commits relay_staged files with Remote • Uses Data and skips HTTP
        val handler = AndroidFileHandler(context = context, transferClientProvider = { null })
        val dataBytes = "relay staged m47b content".toByteArray()
        val stagedFile = File(tempDir, "staged_m47b.txt").apply { writeBytes(dataBytes) }
        val sha = FileTransferClient.computeSha256(stagedFile)
        handler.registerStagedRelayFile("tx-staged-1", stagedFile, sha, "peer-src")
        val commitRes = runBlocking {
            handler.handleFileSendRequest(
                mapOf(
                    "transfer_id" to "tx-staged-1",
                    "file_name" to "staged_m47b.txt",
                    "sha256" to sha,
                    "relay_staged" to true,
                    "relay_mode" to true
                ),
                serverHost = "relay",
                defaultTransferPort = 8766
            )
        }
        assertEquals("success", commitRes["status"])
        assertEquals("remote_relay", commitRes["transport"])
        assertEquals("Remote • Uses Data", commitRes["route_badge"])
    }
}
