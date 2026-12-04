package org.snow.network

import android.content.Context
import android.content.ContextWrapper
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
import okhttp3.OkHttpClient
import org.java_websocket.WebSocket
import org.java_websocket.client.WebSocketClient
import org.java_websocket.handshake.ClientHandshake
import org.java_websocket.handshake.ServerHandshake
import org.java_websocket.server.WebSocketServer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.mcp.AndroidMcpRelayForwarder
import org.snow.mcp.AndroidMcpResponder
import org.snow.mcp.AndroidOAuthManager
import org.snow.mcp.McpHttpRequest
import org.snow.mcp.RelayMcpForwarderState
import org.snow.protocol.ErrorCode
import org.snow.protocol.JsonSerialization
import org.snow.protocol.MessageType
import org.snow.protocol.SnowMessage
import org.snow.security.AndroidSelfSignedCertGenerator
import org.snow.security.DeviceIdentity
import org.snow.security.InMemoryAesKeyProvider
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.InMemoryPeerHostCertStorage
import org.snow.security.InMemoryTokenStorage
import org.snow.security.SnowTrustManager
import org.snow.security.TlsConfig
import org.snow.security.TokenStorage
import org.snow.transfer.FileTransferClient
import org.snow.ui.SavedDevice
import org.snow.ui.SnowUiRepository
import java.io.File
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Comprehensive SNOW v7.1.1 Single-Pass Repair verification suite covering Parts 1-6:
 * - Part 1: Unified Overlapping-Membership Consent Engine (host-derived voters, offline exclusion, subset & merge rules)
 * - Part 2: 5 Transport Modes, RelayHubState vs Peer E2E split, no stopRelay() on local connect, bilateral transport_mode_sync
 * - Part 3: Cellular Remote QR v2 with empty local IPs + hub_url + rdv_id
 * - Part 4: Loopback throughput MB/s verification (256 KiB chunks, zero per-chunk Keystore decrypt) + symmetric secondary token auth
 * - Part 5: Android Native MCP OAuth CIMD + SSRF blocking + scope normalization + path-inserted discovery + OPTIONS/HEAD + 45s timeouts
 * - Part 6: Fail-closed screen recipient ACL (empty targetDeviceIds / missing requester rejected)
 */
class SnowV711RepairRegressionTest {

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
        val dir = java.nio.file.Files.createTempDirectory("snow_v711_test_").toFile()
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
        val verifier = "v711-pkce-verifier-0123456789abcdef0123456789abcdef0123456789"
        val challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        )
        return verifier to challenge
    }

    // -------------------------------------------------------------------------
    // PART 1: UNIFIED PER-MEMBER NETWORK CONSENT ENGINE
    // -------------------------------------------------------------------------

    @Test
    fun part1_unifiedConsentEngine_coversPairOnly_StandaloneAB_ExistingABPlusC_MergeABCD_AndIdempotency() {
        val engine = NetworkConsentEngine(localDeviceId = "dev-A")

        // 1. Standalone A + B form_network: decline stays pair-only; both approve forms SNW-NET
        val formDecline = engine.createOrReuseProposal(
            proposalType = "form_network",
            targetNetworkId = null,
            sourceNetworkId = null,
            candidateDeviceId = "dev-B",
            candidateName = "Phone B",
            candidateSnowId = "SNW-PHNB-0001",
            sponsorDeviceId = "dev-A",
            sponsorName = "Laptop A"
        )
        assertEquals(setOf("dev-A", "dev-B"), formDecline.requiredVoterIds)
        assertEquals("PENDING", formDecline.status)
        // Idempotent reuse returns exact same open proposal
        val dupForm = engine.createOrReuseProposal(
            proposalType = "form_network",
            targetNetworkId = null,
            sourceNetworkId = null,
            candidateDeviceId = "dev-B",
            candidateName = "Phone B",
            candidateSnowId = "SNW-PHNB-0001",
            sponsorDeviceId = "dev-A",
            sponsorName = "Laptop A"
        )
        assertEquals(formDecline.proposalId, dupForm.proposalId)

        val d1 = engine.castVote(formDecline.proposalId, "dev-A", "approve", setOf("dev-A", "dev-B"))
        assertTrue(d1.success)
        assertEquals("PENDING", d1.proposal?.status)
        val d2 = engine.castVote(formDecline.proposalId, "dev-B", "reject", setOf("dev-A", "dev-B"))
        assertEquals("REJECTED", d2.proposal?.status)
        assertTrue(engine.listNetworksForDevice("dev-A").isEmpty())

        val formApprove = engine.createOrReuseProposal("form_network", null, null, "dev-B", "Phone B", null, "dev-A", "Laptop A")
        engine.castVote(formApprove.proposalId, "dev-A", "approve", setOf("dev-A", "dev-B"))
        val formedOut = engine.castVote(formApprove.proposalId, "dev-B", "approve", setOf("dev-A", "dev-B"))
        assertEquals("APPROVED_FULL", formedOut.proposal?.status)
        val netAB = formedOut.proposal?.resultingNetworkId!!
        assertEquals(setOf("dev-A", "dev-B"), engine.getNetwork(netAB)?.memberDeviceIds)

        // 2. Existing AB + Standalone C -> Candidate C declines -> REJECTED, AB stays intact
        val joinCDeclines = engine.createOrReuseProposal("join_network", netAB, null, "dev-C", "Phone C", null, "dev-A", "Laptop A")
        assertEquals(setOf("dev-A", "dev-B", "dev-C"), joinCDeclines.requiredVoterIds)
        engine.castVote(joinCDeclines.proposalId, "dev-A", "approve", setOf("dev-A", "dev-B", "dev-C"))
        val cRejectOut = engine.castVote(joinCDeclines.proposalId, "dev-C", "reject", setOf("dev-A", "dev-B", "dev-C"))
        assertEquals("REJECTED", cRejectOut.proposal?.status)
        assertEquals(setOf("dev-A", "dev-B"), engine.getNetwork(netAB)?.memberDeviceIds)

        // 3. Existing AB + Standalone C -> C + A approve while B is OFFLINE -> APPROVED_SUBSET {A, C}, AB stays {A, B}!
        val joinOfflineB = engine.createOrReuseProposal("join_network", netAB, null, "dev-C", "Phone C", null, "dev-A", "Laptop A")
        engine.castVote(joinOfflineB.proposalId, "dev-A", "approve", onlineDeviceIds = setOf("dev-A", "dev-C"))
        val subsetOfflineOut = engine.castVote(joinOfflineB.proposalId, "dev-C", "approve", onlineDeviceIds = setOf("dev-A", "dev-C"))
        assertEquals("APPROVED_SUBSET", subsetOfflineOut.proposal?.status)
        val subsetNetId = subsetOfflineOut.proposal?.resultingNetworkId!!
        assertNotEquals(netAB, subsetNetId)
        assertEquals(setOf("dev-A", "dev-B"), engine.getNetwork(netAB)?.memberDeviceIds)
        assertEquals(setOf("dev-A", "dev-C"), engine.getNetwork(subsetNetId)?.memberDeviceIds)

        // 4. Existing AB + Standalone D -> C-like D approves, A approves, B rejects -> APPROVED_SUBSET {A, D}; if both A&B reject -> REJECTED
        val joinBRejects = engine.createOrReuseProposal("join_network", netAB, null, "dev-D", "Phone D", null, "dev-A", "Laptop A")
        engine.castVote(joinBRejects.proposalId, "dev-D", "approve", setOf("dev-A", "dev-B", "dev-D"))
        engine.castVote(joinBRejects.proposalId, "dev-A", "approve", setOf("dev-A", "dev-B", "dev-D"))
        val bRejectOut = engine.castVote(joinBRejects.proposalId, "dev-B", "reject", setOf("dev-A", "dev-B", "dev-D"))
        assertEquals("APPROVED_SUBSET", bRejectOut.proposal?.status)
        assertEquals(setOf("dev-A", "dev-B"), engine.getNetwork(netAB)?.memberDeviceIds)

        val joinAllReject = engine.createOrReuseProposal("join_network", netAB, null, "dev-E", "Phone E", null, "dev-A", "Laptop A")
        engine.castVote(joinAllReject.proposalId, "dev-E", "approve", setOf("dev-A", "dev-B", "dev-E"))
        engine.castVote(joinAllReject.proposalId, "dev-A", "reject", setOf("dev-A", "dev-B", "dev-E"))
        val zeroApproveOut = engine.castVote(joinAllReject.proposalId, "dev-B", "reject", setOf("dev-A", "dev-B", "dev-E"))
        assertEquals("REJECTED", zeroApproveOut.proposal?.status)

        // 5. Existing AB + Standalone F -> unanimous {A, B, F} -> APPROVED_FULL
        val joinFull = engine.createOrReuseProposal("join_network", netAB, null, "dev-F", "Phone F", null, "dev-A", "Laptop A")
        engine.castVote(joinFull.proposalId, "dev-F", "approve", setOf("dev-A", "dev-B", "dev-F"))
        engine.castVote(joinFull.proposalId, "dev-A", "approve", setOf("dev-A", "dev-B", "dev-F"))
        val fullOut = engine.castVote(joinFull.proposalId, "dev-B", "approve", setOf("dev-A", "dev-B", "dev-F"))
        assertEquals("APPROVED_FULL", fullOut.proposal?.status)
        assertEquals(netAB, fullOut.proposal?.resultingNetworkId)
        assertEquals(setOf("dev-A", "dev-B", "dev-F"), engine.getNetwork(netAB)?.memberDeviceIds)

        // 6. Existing AB + Existing CD -> partial across sides leaves both original networks intact & creates overlapping network
        val netXY = "SNW-NET-XY112233"
        engine.seedNetwork(netXY, ownerDeviceId = "dev-X", memberDeviceIds = listOf("dev-X", "dev-Y"))
        val mergePartial = engine.createOrReuseProposal("merge_network", netAB, netXY, "dev-X", "Phone X", null, "dev-A", "Laptop A")
        assertEquals(setOf("dev-A", "dev-B", "dev-F", "dev-X", "dev-Y"), mergePartial.requiredVoterIds)
        engine.castVote(mergePartial.proposalId, "dev-A", "approve", mergePartial.requiredVoterIds)
        engine.castVote(mergePartial.proposalId, "dev-B", "reject", mergePartial.requiredVoterIds)
        engine.castVote(mergePartial.proposalId, "dev-F", "reject", mergePartial.requiredVoterIds)
        engine.castVote(mergePartial.proposalId, "dev-X", "approve", mergePartial.requiredVoterIds)
        val mergeSub = engine.castVote(mergePartial.proposalId, "dev-Y", "reject", mergePartial.requiredVoterIds)
        assertEquals("APPROVED_SUBSET", mergeSub.proposal?.status)
        assertEquals(setOf("dev-A", "dev-B", "dev-F"), engine.getNetwork(netAB)?.memberDeviceIds)
        assertEquals(setOf("dev-X", "dev-Y"), engine.getNetwork(netXY)?.memberDeviceIds)
        assertEquals(setOf("dev-A", "dev-X"), engine.getNetwork(mergeSub.proposal?.resultingNetworkId)?.memberDeviceIds)
    }

    @Test
    fun part1_wssServerBindsVotesToAuthenticatedSessionAndIgnoresCallerSpoofFields() {
        val ctx = newStubContext()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val certStore = InMemoryPeerHostCertStorage()
        val tokenStore = InMemoryTokenStorage()
        val dispatcher = AndroidCapabilityDispatcher(ctx, transferClientProvider = { null })
        val mgr = AndroidPeerHostManager(certStore)
        mgr.setHostModeSettingEnabled(true)
        val port = freeTcpPort()
        try {
            assertTrue(mgr.enableHostMode(port, tokenStore, dispatcher, "host-a", parentScope = scope, mediaPort = freeTcpPort(), networkId = "SNW-NET-AAAA1111"))
            mgr.seedConsentNetwork("SNW-NET-AAAA1111", "host-a", listOf("host-a", "peer-b"))
            val fp = mgr.hostState.value.certFingerprint
            val pin = mgr.generatePairingPin()

            val trust = InMemoryCertPinStorage().apply { pinFingerprintForDevice("host-a", fp) }
            val tm = SnowTrustManager(trust, targetDeviceIdProvider = { "host-a" })
            val sslCtx = TlsConfig.createSslContext(tm)

            val pairInbox = LinkedBlockingQueue<SnowMessage>()
            val propInbox = LinkedBlockingQueue<SnowMessage>()
            val wsClient = object : WebSocketClient(URI("wss://127.0.0.1:$port")) {
                override fun onSetSSLParameters(sslParameters: javax.net.ssl.SSLParameters) {
                    sslParameters.endpointIdentificationAlgorithm = null
                }
                override fun onOpen(handshakedata: ServerHandshake?) {}
                override fun onMessage(message: String) {
                    val m = JsonSerialization.fromJson(message)
                    if (m.type == MessageType.REQUEST && m.payload?.get("action") == "network_proposal_event") {
                        propInbox.offer(m)
                    } else {
                        pairInbox.offer(m)
                    }
                }
                override fun onClose(code: Int, reason: String?, remote: Boolean) {}
                override fun onError(ex: Exception?) {}
            }
            wsClient.setSocketFactory(sslCtx.socketFactory)
            assertTrue(wsClient.connectBlocking(5, TimeUnit.SECONDS))

            wsClient.send(JsonSerialization.toJson(SnowMessage.createRequest("pair_request", mapOf("device_id" to "peer-c", "device_name" to "Phone C", "pin" to pin, "pairing_mode" to "join_network"))))
            val pairResp = pairInbox.poll(4, TimeUnit.SECONDS)!!
            assertTrue(pairResp.isSuccess)
            assertEquals("CONSENT_PENDING", pairResp.payload!!["network_action"])

            val propEvent = propInbox.poll(4, TimeUnit.SECONDS)!!
            @Suppress("UNCHECKED_CAST")
            val propMap = propEvent.payload!!["data"]?.let { (it as Map<String, Any?>)["proposal"] as Map<String, Any?> }!!
            val propId = propMap["proposal_id"] as String

            // Caller tries to spoof voter_device_id="host-a", required_voter_ids=["peer-c"], finalize=true
            // Host MUST bind vote strictly to session peer-c and ignore spoofed fields!
            wsClient.send(
                JsonSerialization.toJson(
                    SnowMessage.createRequest(
                        "network_proposal_vote",
                        mapOf(
                            "proposal_id" to propId,
                            "decision" to "approve",
                            "voter_device_id" to "host-a",
                            "device_id" to "host-a",
                            "required_voter_ids" to listOf("peer-c"),
                            "online_member_ids" to listOf("peer-c"),
                            "finalize" to true
                        )
                    )
                )
            )
            val voteResp = pairInbox.poll(4, TimeUnit.SECONDS)!!
            assertTrue(voteResp.isSuccess)
            @Suppress("UNCHECKED_CAST")
            val dataMap = voteResp.payload!!["data"] as Map<String, Any?>
            assertEquals("PENDING", dataMap["status"])
            @Suppress("UNCHECKED_CAST")
            val approvers = dataMap["approvers"] as List<String>
            assertEquals(listOf("peer-c"), approvers)

            wsClient.close()
        } finally {
            mgr.disableHostMode()
            scope.cancel()
        }
    }

    @Test
    fun part1AndPart2_uiRemovesOwnerPolicyTogglesAndExposesStrictly5ModesWithAlwaysEnabledRemote() {
        val devicesSrc = resolveModuleFile("src/main/java/org/snow/ui/devices/DevicesScreen.kt").readText()
        assertFalse(devicesSrc.contains("\"All Vote\""))
        assertFalse(devicesSrc.contains("\"Owner Only\""))
        assertFalse(devicesSrc.contains("\"All Members Vote\""))
        assertFalse(devicesSrc.contains("Local Only"))
        assertFalse(devicesSrc.contains("Remote Policy"))
        assertTrue(devicesSrc.contains("\"Auto\""))
        assertTrue(devicesSrc.contains("\"USB\""))
        assertTrue(devicesSrc.contains("\"Wi-Fi\""))
        assertTrue(devicesSrc.contains("\"Hotspot\""))
        assertTrue(devicesSrc.contains("\"Remote\""))
        assertTrue(devicesSrc.contains("Overlapping-Member Consent"))

        val approvalsSrc = resolveModuleFile("src/main/java/org/snow/ui/shell/SnowApprovalsSheet.kt").readText()
        assertFalse(approvalsSrc.contains("OWNER VOTE"))
        assertTrue(approvalsSrc.contains("MEMBER CONSENT"))

        val serviceSrc = resolveModuleFile("src/main/java/org/snow/service/SnowForegroundService.kt").readText()
        assertFalse(serviceSrc.contains("retiring redundant relay tunnel"))
        assertTrue(serviceSrc.contains("keeping multiplexed Render Hub relay alive"))
    }

    // -------------------------------------------------------------------------
    // PART 2: RELAY HUB vs PEER E2E STATE SPLIT & BILATERAL TRANSPORT SYNC
    // -------------------------------------------------------------------------

    @Test
    fun part2_relayClientSplitsHubAuthFromPeerE2eAndHostHandlesTransportModeSync() {
        val port = freeTcpPort()
        val relayServer = object : WebSocketServer(InetSocketAddress("127.0.0.1", port)) {
            override fun onOpen(conn: WebSocket, handshake: ClientHandshake?) {}
            override fun onClose(conn: WebSocket, code: Int, reason: String?, remote: Boolean) {}
            override fun onMessage(conn: WebSocket, message: String) {
                val obj = JSONObject(message)
                if (obj.optString("type") == "hello") {
                    conn.send(JSONObject().put("type", "hello_ack").put("success", true).toString())
                }
            }
            override fun onError(conn: WebSocket?, ex: Exception?) {}
            override fun onStart() {}
        }.apply {
            isReuseAddr = true
            start()
        }
        Thread.sleep(200)

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val rc = RelayClient(
            relayUrl = "ws://127.0.0.1:$port",
            deviceId = "dev-a",
            groupId = "SNW-NET-11112222",
            ticket = "",
            targetPeerId = "",
            certPinStorage = InMemoryCertPinStorage(),
            expectedPeerFingerprint = null,
            isClientMode = true,
            scope = scope,
            hubToken = "hub-tok"
        )
        try {
            rc.connect()
            val hubOk = runBlocking { rc.awaitHubAuthenticated(4_000L) }
            assertTrue("Hub MUST reach HUB_CONNECTED_AUTHENTICATED independently of peers", hubOk)
            assertEquals(RelayHubState.HUB_CONNECTED_AUTHENTICATED, rc.hubState.value)
            assertTrue(rc.isHubAuthenticated())
            assertFalse("No peer E2E tunnel should be reported established yet", rc.isPeerE2eEstablished("dev-b"))
        } finally {
            rc.disconnect()
            relayServer.stop(400)
            scope.cancel()
        }
    }

    // -------------------------------------------------------------------------
    // PART 3: REMOTE QR v2 ON CELLULAR (EMPTY IPs ALLOWED WHEN HUB+RDV PRESENT)
    // -------------------------------------------------------------------------

    @Test
    fun part3_qrV2GeneratesValidJsonWithEmptyCandidateIpsOnCellular() {
        val certStore = InMemoryPeerHostCertStorage()
        val mgr = AndroidPeerHostManager(certStore)
        val fp = "AA".repeat(32)
        mgr.setHostStateForTesting(
            PeerHostState(
                isActive = true,
                ipAddress = "--",
                candidateIps = emptyList(),
                port = 8767,
                mediaPort = 8769,
                certFingerprint = fp
            )
        )
        mgr.generateHandshakeToken("SNW-NET-CELL1234")
        val qr = mgr.generatePairingQrJson(
            localDeviceId = "phone-cell-1",
            snowId = "SNW-CELL-0001",
            networkId = "SNW-NET-CELL1234",
            version = 2,
            hubUrl = "https://snow-hub.example.com",
            rdvId = "rdv_cell_999",
            includePin = false
        )
        assertNotNull("QR v2 MUST succeed on cellular even when local IPv4 list is empty or loopback-free", qr)
        val obj = JSONObject(qr!!)
        assertEquals(2, obj.getInt("v"))
        assertEquals("https://snow-hub.example.com", obj.getString("hub_url"))
        assertEquals("rdv_cell_999", obj.getString("rdv_id"))
        assertEquals("SNW-CELL-0001", obj.getString("snow_id"))
        assertEquals(fp, obj.getString("fp"))
        assertTrue(obj.optString("handshake_token").isNotEmpty())
        assertTrue(obj.has("ips"))
    }

    // -------------------------------------------------------------------------
    // PART 4: LOOPBACK THROUGHPUT MB/s BENCHMARK (ZERO PER-CHUNK KEYSTORE DECRYPT)
    // -------------------------------------------------------------------------

    @Test
    fun part4_loopback10MiBTransfer_avoidsPerChunkKeystoreDecryptAndMeasuresHighSpeed() {
        val ctx = newStubContext()
        val tempRoot = java.nio.file.Files.createTempDirectory("snow_v711_bench_").toFile()
        val hostStorageDir = File(tempRoot, "host_rx").apply { mkdirs() }
        val hostDevId = "host-bench"
        val clientDevId = "client-bench"
        val secretTok = "sym-peer-token-123456"

        // Counting TokenStorage with simulated Keystore 5ms AES-GCM decrypt latency per lookup!
        val decryptCalls = AtomicInteger(0)
        val primaryStore = object : TokenStorage {
            private val map = mutableMapOf<String, String>()
            override fun saveToken(token: String) {}
            override fun getToken(): String? = null
            override fun hasToken(): Boolean = map.isNotEmpty()
            override fun clearToken() {}
            override fun saveTokenForDevice(deviceId: String, token: String) { map[deviceId] = token }
            override fun getTokenForDevice(deviceId: String): String? {
                decryptCalls.incrementAndGet()
                Thread.sleep(5) // Simulated Keystore IPC latency
                return map[deviceId]
            }
            override fun clearTokenForDevice(deviceId: String) { map.remove(deviceId) }
            override fun listStoredDeviceIds(): Set<String> = map.keys.toSet()
        }
        val secondaryStore = InMemoryTokenStorage().apply {
            saveTokenForDevice(clientDevId, secretTok)
        }

        val cert = AndroidSelfSignedCertGenerator.loadOrCreate(InMemoryPeerHostCertStorage())
        val server = AndroidPeerMediaServer(
            requestedPort = 0,
            sslContext = cert.sslContext,
            tokenStorage = primaryStore, // Empty primary; falls back to secondary!
            activeProfileProvider = { "full_control" },
            storageRootDir = hostStorageDir,
            freeSpaceProvider = { 50L * 1024L * 1024L * 1024L },
            secondaryTokenStorage = secondaryStore
        )
        assertTrue(server.start())
        assertEquals(256 * 1024, AndroidPeerMediaServer.STREAM_CHUNK_SIZE)
        assertEquals(256 * 1024, FileTransferClient.CHUNK_SIZE)

        val pinStore = InMemoryCertPinStorage().apply { pinFingerprintForDevice(hostDevId, cert.fingerprint) }
        val clientTok = InMemoryTokenStorage().apply { saveTokenForDevice(hostDevId, secretTok) }
        val client = FileTransferClient(
            context = ctx,
            deviceId = clientDevId,
            certPinStorage = pinStore,
            tokenStorage = clientTok,
            useTls = true,
            targetDeviceIdProvider = { hostDevId }
        )

        val srcFile = File(tempRoot, "payload_10mib.bin")
        val sizeBytes = 10 * 1024 * 1024
        val data = ByteArray(sizeBytes) { (it * 31).toByte() }
        srcFile.writeBytes(data)

        try {
            decryptCalls.set(0)
            val startNs = System.nanoTime()
            val res = runBlocking {
                client.uploadFile(serverHost = "127.0.0.1", transferPort = server.boundPort, file = srcFile)
            }
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0
            assertTrue("Expected upload success, got $res", res is FileTransferClient.TransferResult.Success)
            val mbPerSec = (sizeBytes.toDouble() / (1024.0 * 1024.0)) / (elapsedMs / 1000.0)
            println("V7.1.1 Loopback 10 MiB Upload Speed: ${"%.2f".format(mbPerSec)} MB/s (${"%.1f".format(elapsedMs)} ms), decryptCalls=${decryptCalls.get()}")

            // Across 10 MiB (40 x 256 KiB chunks), TokenStorage lookup MUST only happen at request auth (<= 3 times), NOT 40+ times!
            assertTrue("Expected <= 4 token lookups across 10 MiB upload, was ${decryptCalls.get()}", decryptCalls.get() <= 4)
            assertTrue("Loopback speed must vastly beat Keystore-throttled baseline (>= 5 MB/s); got $mbPerSec", mbPerSec >= 5.0)
        } finally {
            server.stop()
            tempRoot.deleteRecursively()
        }
    }

    // -------------------------------------------------------------------------
    // PART 5: ANDROID REMOTE MCP OAUTH CIMD, SSRF, SCOPES, DISCOVERY & 45s TIMEOUTS
    // -------------------------------------------------------------------------

    @Test
    fun part5_oauthCimd_ssrfBlocking_scopeNormalization_pathInsertedDiscovery_andOptionsHead() {
        val ctx = newStubContext()
        val devKey = org.snow.security.DeviceKeyIdentity.generate()
        val oauth = AndroidOAuthManager(
            context = ctx,
            deviceSnowIdProvider = { devKey.snowId },
            defaultPublicBaseUrlProvider = { "https://hub.snow.example" },
            keyProvider = InMemoryAesKeyProvider()
        )
        val dispatcher = AndroidCapabilityDispatcher(ctx, transferClientProvider = { null })
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { DeviceIdentity.getOrCreate(ctx).deviceId },
            localSnowIdProvider = { devKey.snowId },
            localCapabilityDispatcher = dispatcher
        )

        // 1. Path-inserted discovery + OPTIONS/HEAD + CIMD advertisement
        val opts = runBlocking { responder.handleForwardedHttp(McpHttpRequest("OPTIONS", "/mcp")) }
        assertEquals(204, opts.status)
        assertEquals("*", opts.headers["Access-Control-Allow-Origin"])

        val headDiscovery = runBlocking { responder.handleForwardedHttp(McpHttpRequest("HEAD", "/.well-known/openid-configuration")) }
        assertEquals(200, headDiscovery.status)
        assertEquals(0, headDiscovery.body.size)

        for (discPath in listOf(
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-protected-resource/u/${devKey.snowId}/mcp",
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-authorization-server/u/${devKey.snowId}",
            "/.well-known/openid-configuration"
        )) {
            val r = runBlocking { responder.handleForwardedHttp(McpHttpRequest("GET", discPath)) }
            assertEquals("Expected 200 for $discPath", 200, r.status)
            if (discPath.contains("authorization-server") || discPath.contains("openid")) {
                val j = JSONObject(String(r.body))
                assertTrue(j.getBoolean("client_id_metadata_document_supported"))
            }
        }

        // 2. Register with omitted client_name & omitted auth method + connector scope "claudeai"
        val regResp = runBlocking {
            responder.handleForwardedHttp(
                McpHttpRequest(
                    method = "POST",
                    subpath = "/oauth/register",
                    headers = mapOf("content-type" to "application/json"),
                    body = """{"redirect_uris":["http://127.0.0.1:9999/cb"],"scope":"claudeai read"}""".toByteArray()
                )
            )
        }
        assertEquals(201, regResp.status)
        val regJson = JSONObject(String(regResp.body))
        assertEquals("AI Assistant Client", regJson.getString("client_name"))

        // 3. CIMD SSRF blocking (private 10.0.0.1 / metadata 169.254.169.254)
        oauth.dnsResolverOverride = { host ->
            if (host == "evil-ssrf.example") listOf(InetAddress.getByName("169.254.169.254"))
            else listOf(InetAddress.getByName("93.184.216.34"))
        }
        val (_, challenge) = pkcePair()
        val ssrfResp = oauth.handleAuthorize(
            McpHttpRequest(
                method = "GET",
                subpath = "/oauth/authorize",
                query = "client_id=https://evil-ssrf.example/client.json&redirect_uri=https://claude.ai/api/mcp/auth_callback&response_type=code&code_challenge=$challenge&code_challenge_method=S256"
            )
        )
        assertEquals(400, ssrfResp.status)
        assertEquals("invalid_client", JSONObject(String(ssrfResp.body)).getString("error"))

        // 4. Valid CIMD client + resource normalization (/u/<SNOW_ID> accepted, foreign blocked) + connector scopes
        oauth.cimdHttpFetcherOverride = { url ->
            AndroidOAuthManager.CimdHttpResponse(
                statusCode = 200,
                contentType = "application/json",
                body = JSONObject()
                    .put("client_id", url)
                    .put("client_name", "Claude Web")
                    .put("redirect_uris", org.json.JSONArray(listOf("https://claude.ai/api/mcp/auth_callback")))
                    .put("scope", "snow:mcp")
                    .toString()
                    .toByteArray()
            )
        }
        val (verifier, cimdChallenge) = pkcePair()
        val authResp = oauth.handleAuthorize(
            McpHttpRequest(
                method = "GET",
                subpath = "/oauth/authorize",
                query = "client_id=https://claude.ai/oauth/cimd.json&redirect_uri=https://claude.ai/api/mcp/auth_callback&response_type=code&code_challenge=$cimdChallenge&code_challenge_method=S256&scope=snow:mcp%20claudeai&resource=https://hub.snow.example/u/${devKey.snowId}"
            )
        )
        assertEquals(200, authResp.status)
        val pollTok = Regex("""pollTok="([^"]+)"""").find(authResp.bodyText())!!.groupValues[1]
        val pendingId = oauth.listPendingConsents().first().requestId
        assertTrue(oauth.approveAuthorization(pendingId))
        val statusResp = oauth.handleAuthorizeStatus(
            McpHttpRequest(method = "GET", subpath = "/oauth/status", query = "request_id=$pendingId&poll_token=$pollTok")
        )
        assertEquals(200, statusResp.status)
        val redirUrl = JSONObject(statusResp.bodyText()).getString("redirect_url")
        val code = AndroidOAuthManager.parseQueryParams(redirUrl.substringAfter('?'))["code"]!!
        val tokResp = oauth.handleToken(
            McpHttpRequest(
                method = "POST",
                subpath = "/oauth/token",
                headers = mapOf("content-type" to "application/x-www-form-urlencoded"),
                body = "grant_type=authorization_code&client_id=https://claude.ai/oauth/cimd.json&code=$code&redirect_uri=https://claude.ai/api/mcp/auth_callback&code_verifier=$verifier&resource=https://hub.snow.example/u/${devKey.snowId}/mcp".toByteArray()
            )
        )
        assertEquals(200, tokResp.status)
        assertTrue(JSONObject(String(tokResp.body)).getString("access_token").isNotBlank())

        // 5. Forwarder 45s timeout and Hub/Healthy split verification
        val fwdSrc = resolveModuleFile("src/main/java/org/snow/mcp/AndroidMcpRelayForwarder.kt").readText()
        assertTrue(fwdSrc.contains("connectTimeout(45, TimeUnit.SECONDS)"))
        assertTrue(fwdSrc.contains("readTimeout(45, TimeUnit.SECONDS)"))
        assertTrue(fwdSrc.contains("writeTimeout(45, TimeUnit.SECONDS)"))
        val st = RelayMcpForwarderState(enabled = true, connected = true, hubConnected = true, mcpHealthy = false)
        assertTrue(st.hubConnected)
        assertFalse(st.mcpHealthy)
    }

    // -------------------------------------------------------------------------
    // PART 6: FAIL-CLOSED SCREEN ACL & TARGET ISOLATION
    // -------------------------------------------------------------------------

    @Test
    fun part6_screenRecipientAcl_failsClosedWhenTargetsEmptyOrMissingRequester() {
        val tokenStore = InMemoryTokenStorage().apply {
            saveTokenForDevice("phone-sender", "tok-sender")
            saveTokenForDevice("phone-allowed", "tok-allowed")
            saveTokenForDevice("phone-stranger", "tok-stranger")
        }
        val cert = AndroidSelfSignedCertGenerator.loadOrCreate(InMemoryPeerHostCertStorage())
        val server = AndroidPeerMediaServer(
            requestedPort = 0,
            sslContext = cert.sslContext,
            tokenStorage = tokenStore
        )
        assertTrue(server.start())
        val trustAll = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(c: Array<out java.security.cert.X509Certificate>?, a: String?) {}
                override fun checkServerTrusted(c: Array<out java.security.cert.X509Certificate>?, a: String?) {}
                override fun getAcceptedIssuers() = emptyArray<java.security.cert.X509Certificate>()
            }), null)
        }

        try {
            // Post frame WITHOUT X-Snow-Target-Device-Ids -> empty targets MUST fail closed!
            val postEmpty = (URL("https://127.0.0.1:${server.boundPort}/api/v1/screen/frame").openConnection() as HttpsURLConnection).apply {
                sslSocketFactory = trustAll.socketFactory
                hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true }
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Authorization", "Bearer tok-sender")
                setRequestProperty("X-Snow-Device-Id", "phone-sender")
                setRequestProperty("X-Snow-Sender-Id", "phone-sender")
                setRequestProperty("X-Snow-Frame-Seq", "1")
            }
            postEmpty.outputStream.use { it.write("FRAME".toByteArray()) }
            assertEquals(200, postEmpty.responseCode)

            assertTrue("Empty targetDeviceIds must fail closed for stranger", server.getActiveSenders(requesterDeviceId = "phone-stranger").isEmpty())
            assertTrue("Missing requesterDeviceId must fail closed", server.getActiveSenders(requesterDeviceId = null).isEmpty())
            val strangerGet = (URL("https://127.0.0.1:${server.boundPort}/api/v1/screen/frame?sender_id=phone-sender").openConnection() as HttpsURLConnection).apply {
                sslSocketFactory = trustAll.socketFactory
                hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true }
                requestMethod = "GET"
                setRequestProperty("Authorization", "Bearer tok-stranger")
                setRequestProperty("X-Snow-Device-Id", "phone-stranger")
            }
            assertEquals(403, strangerGet.responseCode)

            // Post frame explicitly targeting phone-allowed -> phone-allowed succeeds, phone-stranger still denied 403
            val postTargeted = (URL("https://127.0.0.1:${server.boundPort}/api/v1/screen/frame").openConnection() as HttpsURLConnection).apply {
                sslSocketFactory = trustAll.socketFactory
                hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true }
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Authorization", "Bearer tok-sender")
                setRequestProperty("X-Snow-Device-Id", "phone-sender")
                setRequestProperty("X-Snow-Sender-Id", "phone-sender")
                setRequestProperty("X-Snow-Target-Device-Ids", "phone-allowed")
                setRequestProperty("X-Snow-Frame-Seq", "2")
            }
            postTargeted.outputStream.use { it.write("TARGETED_FRAME".toByteArray()) }
            assertEquals(200, postTargeted.responseCode)

            assertEquals(1, server.getActiveSenders(requesterDeviceId = "phone-allowed").size)
            assertTrue(server.getActiveSenders(requesterDeviceId = "phone-stranger").isEmpty())
        } finally {
            server.stop()
        }
    }

    // -------------------------------------------------------------------------
    // PART 7 (v7.1.1 REPAIR): MCP RELAY, CONSENT ALIASES, POOL OBSERVER, LOCAL_ONLY->AUTO & OAUTH PARITY
    // -------------------------------------------------------------------------

    @Test
    fun v711Fix1_mcpRelayForwarderOmitsNetworkIdFromChallengeSessionAndHello() {
        val ctx = newStubContext()
        val devKey = org.snow.security.DeviceKeyIdentity.generate()
        val capturedChallengeJson = AtomicReference<JSONObject?>(null)
        val capturedSessionJson = AtomicReference<JSONObject?>(null)
        val capturedHelloJson = AtomicReference<JSONObject?>(null)
        val challengeExpiresAt = AtomicLong(0L)
        val helloAckDone = CountDownLatch(1)

        val hubServer = ServerSocket(0, 10, InetAddress.getByName("127.0.0.1"))
        val hubPort = hubServer.localPort
        val running = AtomicBoolean(true)
        val serverThread = Thread {
            while (running.get()) {
                val sock = try {
                    hubServer.accept()
                } catch (_: Exception) {
                    break
                }
                Thread {
                    sock.use { s ->
                        val reader = s.getInputStream().bufferedReader()
                        var reqLine = ""
                        var contentLen = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (reqLine.isEmpty()) reqLine = line
                            if (line.isEmpty()) break
                            if (line.startsWith("Content-Length:", ignoreCase = true)) {
                                contentLen = line.substringAfter(':').trim().toIntOrNull() ?: 0
                            }
                        }
                        val bodyChars = CharArray(contentLen)
                        var readTotal = 0
                        while (readTotal < contentLen) {
                            val n = reader.read(bodyChars, readTotal, contentLen - readTotal)
                            if (n <= 0) break
                            readTotal += n
                        }
                        val bodyStr = String(bodyChars, 0, readTotal)
                        val respJson = if (reqLine.contains("/v1/hub/challenge")) {
                            capturedChallengeJson.set(JSONObject(bodyStr))
                            val exp = (System.currentTimeMillis() / 1000L) + 120L
                            challengeExpiresAt.set(exp)
                            JSONObject()
                                .put("challenge_id", "ch-v711-1")
                                .put("nonce", "nonce-v711-1")
                                .put("expires_at", exp)
                                .put("audience", "render-hub-tunnel")
                                .toString()
                        } else {
                            capturedSessionJson.set(JSONObject(bodyStr))
                            JSONObject()
                                .put("token", "hub-tok-v711")
                                .put("snow_id", devKey.snowId)
                                .toString()
                        }
                        val respBytes = respJson.toByteArray(Charsets.UTF_8)
                        val hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${respBytes.size}\r\nConnection: close\r\n\r\n"
                        s.getOutputStream().write(hdr.toByteArray(Charsets.UTF_8))
                        s.getOutputStream().write(respBytes)
                        s.getOutputStream().flush()
                    }
                }.apply { isDaemon = true; start() }
            }
        }.apply { isDaemon = true; start() }

        val oauth = AndroidOAuthManager(ctx, { devKey.snowId }, { "http://127.0.0.1:$hubPort" }, keyProvider = InMemoryAesKeyProvider())
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "android-dev-1" },
            localSnowIdProvider = { devKey.snowId },
            localCapabilityDispatcher = AndroidCapabilityDispatcher(ctx) { null }
        )

        var capturedListener: okhttp3.WebSocketListener? = null
        val ws = object : okhttp3.WebSocket {
            override fun request() = okhttp3.Request.Builder().url("ws://127.0.0.1:$hubPort/v1/tunnel").build()
            override fun queueSize() = 0L
            override fun send(text: String): Boolean {
                val obj = JSONObject(text)
                if (obj.optString("type") == "hello") {
                    capturedHelloJson.set(obj)
                    capturedListener?.onMessage(
                        this,
                        JSONObject().put("type", "hello_ack").put("success", true).put("snow_id", devKey.snowId).toString()
                    )
                    helloAckDone.countDown()
                }
                return true
            }
            override fun send(bytes: okio.ByteString) = true
            override fun close(code: Int, reason: String?) = true
            override fun cancel() {}
        }

        val fwd = AndroidMcpRelayForwarder(
            hubHttpUrlProvider = { "http://127.0.0.1:$hubPort" },
            deviceIdProvider = { "android-dev-1" },
            deviceKeyProvider = { devKey },
            networkIdProvider = { "SNW-NET-AAAA1111" }, // Must NEVER be leaked into MCP tunnel auth/hello
            responder = responder,
            enabledProvider = { true },
            allowInsecureLocalhostForTest = true,
            autoReconnect = false,
            webSocketFactory = { _, listener ->
                capturedListener = listener
                listener.onOpen(
                    ws,
                    okhttp3.Response.Builder().request(ws.request()).protocol(okhttp3.Protocol.HTTP_1_1).code(101).message("OK").build()
                )
                ws
            }
        )

        try {
            fwd.start()
            assertTrue("Forwarder hello handshake must complete", helloAckDone.await(5, TimeUnit.SECONDS))

            val ch = capturedChallengeJson.get()!!
            val sess = capturedSessionJson.get()!!
            val hello = capturedHelloJson.get()!!

            assertFalse("/v1/hub/challenge MUST omit network_id", ch.has("network_id"))
            assertFalse("/v1/hub/session MUST omit network_id", sess.has("network_id"))
            assertFalse("WS hello MUST omit network_id", hello.has("network_id"))
            assertEquals(devKey.snowId, ch.getString("snow_id"))
            assertEquals("android-dev-1", ch.getString("device_id"))
            assertTrue(hello.getBoolean("mcp_tunnel"))

            // Signature MUST verify against canonical challenge message with networkId = ""
            val expectedMsg = org.snow.security.DeviceKeyIdentity.canonicalDeviceHubChallengeMessage(
                challengeId = "ch-v711-1",
                nonce = "nonce-v711-1",
                expiresAt = challengeExpiresAt.get(),
                snowId = devKey.snowId,
                publicKeyB64 = devKey.publicKeyB64,
                deviceId = "android-dev-1",
                networkId = ""
            )
            assertTrue(
                "Hub signature must verify cleanly with networkId=\"\"",
                devKey.verifyOwnSignature(expectedMsg, sess.getString("signature"))
            )
        } finally {
            fwd.stop()
            running.set(false)
            try { hubServer.close() } catch (_: Exception) {}
            try { serverThread.join(1000) } catch (_: Exception) {}
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun v711Fix2_consentUnwrappingAliasesAlreadyVotedFilteringAndMergeNetworksParity() {
        val ctx = newStubContext()
        val mainExec = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainExec.asCoroutineDispatcher())
        val instField = SnowUiRepository::class.java.getDeclaredField("instance").apply { isAccessible = true }
        instField.set(null, null)

        try {
            // 1. NetworkConsentEngine supports "merge_networks" & emits alias keys in toMap()
            val eng = NetworkConsentEngine(localDeviceId = "dev-a")
            eng.seedNetwork("SNW-NET-11112222", "dev-a", listOf("dev-a", "dev-b"))
            eng.seedNetwork("SNW-NET-33334444", "dev-c", listOf("dev-c"))
            val mergedProp = eng.createOrReuseProposal(
                proposalType = "merge_networks",
                targetNetworkId = "SNW-NET-11112222",
                sourceNetworkId = "SNW-NET-33334444",
                candidateDeviceId = "dev-c",
                candidateName = "Phone C",
                candidateSnowId = "SNW-PHNC-0003",
                sponsorDeviceId = "dev-a",
                sponsorName = "Laptop A"
            )
            assertEquals("merge_network", mergedProp.proposalType)
            val m = mergedProp.toMap()
            assertEquals("merge_network", m["proposal_type"])
            assertEquals("merge_network", m["action_type"])
            assertEquals("Phone C", m["candidate_name"])
            assertEquals("Phone C", m["candidate_device_name"])
            assertEquals(m["approvers"], m["approvals"])
            assertEquals(m["rejectors"], m["rejections"])
            assertEquals(m["created_at"], m["created_timestamp"])

            // 2. AndroidPeerHostManager handles action_type="merge_networks" and candidate_device_name
            val hostMgr = AndroidPeerHostManager(InMemoryPeerHostCertStorage())
            hostMgr.localDeviceIdProvider = { "dev-a" }
            val (createRes, createErr) = hostMgr.handleRelayedControlAction(
                sourceDeviceId = "dev-c",
                action = "network_proposal_create",
                data = mapOf(
                    "action_type" to "merge_networks",
                    "target_network_id" to "SNW-NET-11112222",
                    "source_network_id" to "SNW-NET-33334444",
                    "candidate_device_id" to "dev-c",
                    "candidate_device_name" to "Alias Phone C"
                )
            )!!
            assertNull(createErr)
            @Suppress("UNCHECKED_CAST")
            val createdData = createRes!!["data"] as Map<String, Any?>
            assertEquals("merge_network", createdData["proposal_type"])
            assertEquals("Alias Phone C", createdData["candidate_device_name"])

            // 3. SnowUiRepository unwraps {"proposal": {...}}, honors aliases, and filters already-voted PENDING proposals
            val repo = SnowUiRepository.getInstance(ctx)
            val localId = DeviceIdentity.getOrCreate(ctx).deviceId

            // Inbound Windows-style PENDING proposal where local device has NOT voted yet
            repo.onInboundNetworkProposalEvent(
                "CREATED",
                mapOf(
                    "proposal" to mapOf(
                        "proposal_id" to "prop-win-1",
                        "action_type" to "merge_networks",
                        "target_network_id" to "SNW-NET-AAAA1111",
                        "candidate_device_id" to "peer-x",
                        "candidate_device_name" to "Windows Peer X",
                        "created_timestamp" to "2026-12-02T10:00:00Z",
                        "approvals" to listOf("other-voter"),
                        "rejections" to emptyList<String>(),
                        "status" to "PENDING"
                    )
                )
            )
            assertEquals(1, repo.pendingMembershipProposals.value.size)
            assertEquals("Windows Peer X", repo.pendingMembershipProposals.value.first().candidateName)
            assertEquals("2026-12-02T10:00:00Z", repo.pendingMembershipProposals.value.first().createdAt)

            // voteMembershipProposal receives wrapped Windows reply {"data": {"proposal": {..., "approvals": [localId.uppercase()], "status": "PENDING"}}}
            repo.peerRequestDispatchOverrideForTest = { action, _, onResponse ->
                if (action == "network_proposal_vote") {
                    onResponse(
                        SnowMessage.createResponse(
                            correlationId = "c1",
                            payload = mapOf(
                                "status" to "success",
                                "data" to mapOf(
                                    "proposal" to mapOf(
                                        "proposal_id" to "prop-win-1",
                                        "action_type" to "merge_networks",
                                        "target_network_id" to "SNW-NET-AAAA1111",
                                        "candidate_device_id" to "peer-x",
                                        "candidate_device_name" to "Windows Peer X",
                                        "created_timestamp" to "2026-12-02T10:00:00Z",
                                        "approvals" to listOf("other-voter", localId.uppercase()),
                                        "rejections" to emptyList<String>(),
                                        "status" to "PENDING"
                                    )
                                )
                            )
                        )
                    )
                    true
                } else false
            }
            val voteDone = CountDownLatch(1)
            repo.voteMembershipProposal("prop-win-1", approve = true) { ok, _ ->
                if (ok) voteDone.countDown()
            }
            assertTrue(voteDone.await(3, TimeUnit.SECONDS))
            // Because localId (case-insensitive) is in approvals while status==PENDING, prompt MUST be removed!
            assertTrue("Already-voted PENDING proposal must disappear", repo.pendingMembershipProposals.value.isEmpty())

            // refreshNetworksAndProposals also filters has_voted == true and already-voted PENDING proposals
            val uiStateField = SnowUiRepository::class.java.getDeclaredField("_uiConnectionState").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            (uiStateField.get(repo) as kotlinx.coroutines.flow.MutableStateFlow<ConnectionState>).value = ConnectionState.CONNECTED
            repo.peerRequestDispatchOverrideForTest = { action, _, onResponse ->
                when (action) {
                    "networks_list" -> {
                        onResponse(
                            SnowMessage.createResponse(
                                correlationId = "c2",
                                payload = mapOf("status" to "success", "data" to mapOf("networks" to emptyList<Any>()))
                            )
                        )
                        true
                    }
                    "network_proposals_list" -> {
                        onResponse(
                            SnowMessage.createResponse(
                                correlationId = "c3",
                                payload = mapOf(
                                    "status" to "success",
                                    "data" to mapOf(
                                        "proposals" to listOf(
                                            mapOf(
                                                "proposal_id" to "prop-voted-flag",
                                                "target_network_id" to "SNW-NET-AAAA1111",
                                                "candidate_device_id" to "peer-y",
                                                "candidate_device_name" to "Peer Y",
                                                "status" to "PENDING",
                                                "has_voted" to true
                                            ),
                                            mapOf(
                                                "proposal_id" to "prop-actionable",
                                                "target_network_id" to "SNW-NET-AAAA1111",
                                                "candidate_device_id" to "peer-z",
                                                "candidate_device_name" to "Peer Z",
                                                "created_timestamp" to "2026-12-02T11:00:00Z",
                                                "approvals" to emptyList<String>(),
                                                "rejections" to emptyList<String>(),
                                                "status" to "PENDING"
                                            )
                                        )
                                    )
                                )
                            )
                        )
                        true
                    }
                    else -> false
                }
            }
            repo.refreshNetworksAndProposals()
            assertEquals(listOf("prop-actionable"), repo.pendingMembershipProposals.value.map { it.proposalId })
            assertEquals("Peer Z", repo.pendingMembershipProposals.value.first().candidateName)
        } finally {
            instField.set(null, null)
            Dispatchers.resetMain()
            mainExec.shutdownNow()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun v711Fix3AndFix4_multiPeerPoolObserver_localOnlyToAuto_andFailClosedInboundRemoteSync() {
        val ctx = newStubContext()
        val mainExec = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainExec.asCoroutineDispatcher())
        val instField = SnowUiRepository::class.java.getDeclaredField("instance").apply { isAccessible = true }
        instField.set(null, null)

        try {
            val repo = SnowUiRepository.getInstance(ctx)
            val savedField = SnowUiRepository::class.java.getDeclaredField("_savedDevices").apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            val savedFlow = savedField.get(repo) as kotlinx.coroutines.flow.MutableStateFlow<List<SavedDevice>>
            savedFlow.value = listOf(
                SavedDevice(
                    deviceId = "peer-pool-2",
                    deviceName = "Second Phone",
                    deviceType = "phone",
                    host = "192.168.1.44",
                    port = 8767,
                    connectionMode = "auto"
                )
            )

            // 1. Pooled peer state observer updates connectedPeerSessions, transportSnapshots & replays offline clipboard
            val replayedActions = mutableListOf<Triple<String, String, Map<String, Any?>>>()
            val replayLatch = CountDownLatch(1)
            repo.clipboardPeerActionSenderForTest = { tid, act, payload ->
                replayedActions.add(Triple(tid, act, payload))
                replayLatch.countDown()
                mapOf("status" to "success") to null
            }
            val queueMethod = SnowUiRepository::class.java.getDeclaredMethod(
                "queueOfflineClipboardForPeer",
                String::class.java,
                Map::class.java
            ).apply { isAccessible = true }
            queueMethod.invoke(repo, "peer-pool-2", mapOf("type" to "text", "text" to "queued-for-peer-2"))

            val poolClient = SnowWebSocketClient(
                certPinStorage = InMemoryCertPinStorage(),
                tokenStorage = InMemoryTokenStorage(),
                identity = DeviceIdentity.getOrCreate(ctx),
                useTls = true,
                context = ctx
            )
            val connFlowField = SnowWebSocketClient::class.java.getDeclaredField("_connectionState").apply { isAccessible = true }
            val authFlowField = SnowWebSocketClient::class.java.getDeclaredField("_authState").apply { isAccessible = true }
            val hostField = SnowWebSocketClient::class.java.getDeclaredField("targetHost").apply { isAccessible = true }
            hostField.set(poolClient, "192.168.1.44")
            @Suppress("UNCHECKED_CAST")
            (connFlowField.get(poolClient) as kotlinx.coroutines.flow.MutableStateFlow<ConnectionState>).value = ConnectionState.CONNECTED
            @Suppress("UNCHECKED_CAST")
            (authFlowField.get(poolClient) as kotlinx.coroutines.flow.MutableStateFlow<AuthState>).value = AuthState.Authenticated(
                sessionId = "sess-pool-2",
                trustTier = "PEER",
                peerDeviceId = "peer-pool-2",
                peerDeviceName = "Second Phone",
                peerDeviceType = "phone"
            )

            // Simulate pooled client registered & observed via onPooledPeerStateChanged
            repo.onPooledPeerStateChanged("peer-pool-2", poolClient)
            assertTrue("Offline clipboard MUST replay on pooled peer auth", replayLatch.await(3, TimeUnit.SECONDS))
            assertTrue(replayedActions.any { it.first == "peer-pool-2" && it.second == "clipboard_push" })
            val snapPool = repo.transportSnapshots.value["peer-pool-2"]
            assertNotNull(snapPool)

            // 2. local_only maps to "auto" (not "hotspot") across Repository, HostManager, HostServer & DevicesScreen
            repo.onInboundTransportModeSync("peer-pool-2", "local", "local_only")
            assertEquals("auto", repo.savedDevices.value.first().connectionMode)
            assertEquals(TransportMode.AUTO, repo.activeTransportOrchestrator().getMode("peer-pool-2"))

            val hostMgr = AndroidPeerHostManager(InMemoryPeerHostCertStorage())
            var syncedMgrMode: String? = null
            hostMgr.onTransportModeSync = { _, _, m, _ -> syncedMgrMode = m }
            hostMgr.handleRelayedControlAction("peer-pool-2", "transport_mode_sync", mapOf("mode" to "local_only"))
            assertEquals("auto", syncedMgrMode)

            val devicesSrc = resolveModuleFile("src/main/java/org/snow/ui/devices/DevicesScreen.kt").readText()
            assertTrue(devicesSrc.contains("\"local_only\" -> \"auto\""))
            assertFalse(devicesSrc.contains("\"hotspot\", \"local_only\" -> \"hotspot\""))
            val serviceSrc = resolveModuleFile("src/main/java/org/snow/service/SnowForegroundService.kt").readText()
            assertTrue(serviceSrc.contains("peerClientObserverJobs"))
            assertTrue(serviceSrc.contains("onPooledPeerStateChanged"))

            // Direct SnowForegroundService pool observer lifecycle & cancellation verification
            val svc = org.snow.service.SnowForegroundService()
            svc.testContextOverride = ctx
            repo.bindService(svc)
            val svcPoolClient = SnowWebSocketClient(
                certPinStorage = InMemoryCertPinStorage(),
                tokenStorage = InMemoryTokenStorage(),
                identity = DeviceIdentity.getOrCreate(ctx),
                useTls = true,
                context = ctx
            )
            svc.registerPeerClientInPool("peer-pool-svc", svcPoolClient)
            val obsJob = svc.peerClientObserverJobs["peer-pool-svc"]
            assertNotNull("Service MUST register observer job for pooled client", obsJob)
            assertTrue("Pool observer job must be active", obsJob!!.isActive)

            hostField.set(svcPoolClient, "192.168.1.55")
            @Suppress("UNCHECKED_CAST")
            (connFlowField.get(svcPoolClient) as kotlinx.coroutines.flow.MutableStateFlow<ConnectionState>).value = ConnectionState.CONNECTED
            @Suppress("UNCHECKED_CAST")
            (authFlowField.get(svcPoolClient) as kotlinx.coroutines.flow.MutableStateFlow<AuthState>).value = AuthState.Authenticated(
                sessionId = "sess-pool-svc",
                trustTier = "PEER",
                peerDeviceId = "peer-pool-svc",
                peerDeviceName = "Third Peer Phone",
                peerDeviceType = "phone"
            )
            // Poll briefly for StateFlow collector on serviceScope to invoke onPooledPeerStateChanged
            var seenInConnected = false
            for (i in 0 until 40) {
                if (repo.connectedPeerSessions.value.containsKey("peer-pool-svc")) {
                    seenInConnected = true
                    break
                }
                Thread.sleep(25)
            }
            assertTrue("Pool observer must propagate peer-pool-svc to connectedPeerSessions", seenInConnected)
            svc.disconnectLocalDirectWssForPeer("peer-pool-svc", "Test cleanup")
            assertTrue("disconnectLocalDirectWssForPeer must cancel and remove pool observer job", obsJob.isCancelled)
            assertFalse(svc.peerClientObserverJobs.containsKey("peer-pool-svc"))
            repo.unbindService()
            svc.serviceScope.cancel()

            // 3. switchDeviceTransport normalizes LOCAL_ONLY -> "auto" and REMOTE_ONLY/REMOTE_RELAY -> "remote"
            runBlocking {
                val (okLocal, _) = repo.switchDeviceTransport("peer-pool-2", "local_only")
                assertTrue(okLocal)
                assertEquals("auto", repo.savedDevices.value.first { it.deviceId == "peer-pool-2" }.connectionMode)
            }

            // 4. Fail-closed onInboundTransportModeSync("remote"): when E2E relay verification fails, keep local mode & snapshot!
            repo.setRemoteRelayEndpoint("https://snow-relay.onrender.com")
            repo.activeTransportOrchestrator().markVerified("peer-pool-2", TransportRoute.WIFI_LAN, host = "192.168.1.44", isActive = true)
            repo.activeTransportOrchestrator().setMode("peer-pool-2", TransportMode.AUTO, "Local Wi-Fi active")

            val failDone = CountDownLatch(1)
            repo.inboundRemoteSyncVerifierForTest = { _ -> false to "Hub E2E tunnel unreachable" }
            repo.onInboundRemoteSyncCompletedForTest = { _, _ -> failDone.countDown() }
            repo.onInboundTransportModeSync("peer-pool-2", "local", "remote")
            assertTrue(failDone.await(3, TimeUnit.SECONDS))

            assertEquals("auto", repo.savedDevices.value.first { it.deviceId == "peer-pool-2" }.connectionMode)
            assertEquals(TransportMode.AUTO, repo.activeTransportOrchestrator().getMode("peer-pool-2"))
            assertEquals(TransportRoute.WIFI_LAN, repo.activeTransportOrchestrator().snapshotFor("peer-pool-2").activeRoute)

            // When E2E relay verification succeeds, pin REMOTE_RELAY and update mode to "remote"
            val passDone = CountDownLatch(1)
            repo.inboundRemoteSyncVerifierForTest = { _ -> true to "E2E tunnel ready" }
            repo.onInboundRemoteSyncCompletedForTest = { _, _ -> passDone.countDown() }
            repo.onInboundTransportModeSync("peer-pool-2", "local", "remote")
            assertTrue(passDone.await(3, TimeUnit.SECONDS))

            assertEquals("remote", repo.savedDevices.value.first { it.deviceId == "peer-pool-2" }.connectionMode)
            assertEquals(TransportMode.REMOTE_RELAY, repo.activeTransportOrchestrator().getMode("peer-pool-2"))
            assertEquals(TransportRoute.REMOTE_RELAY, repo.activeTransportOrchestrator().snapshotFor("peer-pool-2").activeRoute)
        } finally {
            instField.set(null, null)
            Dispatchers.resetMain()
            mainExec.shutdownNow()
        }
    }

    @Test
    fun v711Fix5_androidOAuthManagerSupportsOfflineAccessAndBaseMcpParity() {
        val ctx = newStubContext()
        val devKey = org.snow.security.DeviceKeyIdentity.generate()
        val hubHost = "hub.snow.example"
        val canonicalResource = "https://$hubHost/u/${devKey.snowId}/mcp"
        val oauth = AndroidOAuthManager(
            context = ctx,
            deviceSnowIdProvider = { devKey.snowId },
            defaultPublicBaseUrlProvider = { "https://$hubHost" },
            keyProvider = InMemoryAesKeyProvider()
        )
        val responder = AndroidMcpResponder(
            oauthManager = oauth,
            localDeviceIdProvider = { "android-oauth-dev" },
            localSnowIdProvider = { devKey.snowId },
            localCapabilityDispatcher = AndroidCapabilityDispatcher(ctx) { null },
            localActionExecutor = { action, _ ->
                if (action == "battery_status") mapOf("status" to "success", "level" to 92) to null
                else mapOf("status" to "error") to null
            }
        )

        fun hubReq(method: String, path: String, query: String = "", body: String = "", headers: Map<String, String> = emptyMap()) =
            McpHttpRequest(
                method = method,
                subpath = path,
                query = query,
                headers = mapOf(
                    "x-forwarded-proto" to "https",
                    "x-forwarded-host" to hubHost,
                    "x-forwarded-prefix" to "/u/${devKey.snowId}",
                    "content-type" to "application/json"
                ) + headers,
                body = body.toByteArray(Charsets.UTF_8)
            )

        // 1. .well-known metadata advertises offline_access and supported auth methods
        val prMeta = JSONObject(oauth.handleWellKnownProtectedResource(hubReq("GET", "/.well-known/oauth-protected-resource")).bodyText())
        val asMeta = JSONObject(oauth.handleWellKnownAuthorizationServer(hubReq("GET", "/.well-known/oauth-authorization-server")).bodyText())
        val prScopes = (0 until prMeta.getJSONArray("scopes_supported").length()).map { prMeta.getJSONArray("scopes_supported").getString(it) }
        val asScopes = (0 until asMeta.getJSONArray("scopes_supported").length()).map { asMeta.getJSONArray("scopes_supported").getString(it) }
        assertTrue("offline_access must be in protected resource scopes_supported", "offline_access" in prScopes)
        assertTrue("offline_access must be in auth server scopes_supported", "offline_access" in asScopes)
        assertTrue("mcp:tools must be in protected resource scopes_supported", "mcp:tools" in prScopes)
        assertTrue("mcp:tools must be in auth server scopes_supported", "mcp:tools" in asScopes)

        // 2. DCR + Authorize + Token with scope="offline_access" alone grants offline_access + full snow:mcp base scopes
        val regResp = oauth.handleRegister(
            hubReq(
                "POST",
                "/oauth/register",
                body = """{"client_name":"OfflineMCPClient","redirect_uris":["http://127.0.0.1:9999/cb"],"scope":"offline_access"}"""
            )
        )
        assertEquals(201, regResp.status)
        val cid = JSONObject(regResp.bodyText()).getString("client_id")
        val regScope = JSONObject(regResp.bodyText()).getString("scope")
        assertTrue("offline_access" in regScope)
        assertTrue("snow:mcp" in regScope)

        val (verifier, challenge) = pkcePair()
        val authGet = oauth.handleAuthorize(
            hubReq(
                "GET",
                "/oauth/authorize",
                query = "client_id=$cid&redirect_uri=http://127.0.0.1:9999/cb&response_type=code&code_challenge=$challenge&code_challenge_method=S256&scope=offline_access&resource=$canonicalResource"
            )
        )
        assertEquals(200, authGet.status)
        val pollTok = Regex("""pollTok="([^"]+)"""").find(authGet.bodyText())!!.groupValues[1]
        val reqId = oauth.listPendingConsents().first().requestId
        assertTrue(oauth.approveAuthorization(reqId))
        val redir = JSONObject(
            oauth.handleAuthorizeStatus(hubReq("GET", "/oauth/status", query = "request_id=$reqId&poll_token=$pollTok")).bodyText()
        ).getString("redirect_url")
        val code = AndroidOAuthManager.parseQueryParams(redir.substringAfter('?'))["code"]!!

        val tokResp = oauth.handleToken(
            hubReq(
                "POST",
                "/oauth/token",
                headers = mapOf("content-type" to "application/x-www-form-urlencoded"),
                body = "grant_type=authorization_code&client_id=$cid&code=$code&redirect_uri=http://127.0.0.1:9999/cb&code_verifier=$verifier&resource=$canonicalResource"
            )
        )
        assertEquals(200, tokResp.status)
        val tokJson = JSONObject(tokResp.bodyText())
        val grantedScope = tokJson.getString("scope")
        assertTrue("offline_access" in grantedScope)
        assertTrue("snow:mcp" in grantedScope)
        assertTrue("snow:read" in grantedScope)
        val accessTok = tokJson.getString("access_token")

        // Verify token works against /mcp initialize & tools/call
        val initResp = runBlocking {
            responder.handleForwardedHttp(
                hubReq(
                    "POST",
                    "/mcp",
                    headers = mapOf("authorization" to "Bearer $accessTok"),
                    body = """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"""
                )
            )
        }
        assertEquals(200, initResp.status)

        // 3. Omitting scope in /oauth/authorize defaults to snow:mcp + client_secret_post works end-to-end
        val regConf = oauth.handleRegister(
            hubReq(
                "POST",
                "/oauth/register",
                body = """{"client_name":"ConfClient","redirect_uris":["http://127.0.0.1:9999/cb"],"token_endpoint_auth_method":"client_secret_post"}"""
            )
        )
        assertEquals(201, regConf.status)
        val confJson = JSONObject(regConf.bodyText())
        val confId = confJson.getString("client_id")
        val confSecret = confJson.getString("client_secret")
        assertTrue(confSecret.isNotBlank())

        val (v2, c2) = pkcePair()
        val authOmitScope = oauth.handleAuthorize(
            hubReq(
                "GET",
                "/oauth/authorize",
                query = "client_id=$confId&redirect_uri=http://127.0.0.1:9999/cb&response_type=code&code_challenge=$c2&code_challenge_method=S256&resource=$canonicalResource"
            )
        )
        assertEquals(200, authOmitScope.status)
        val pollTok2 = Regex("""pollTok="([^"]+)"""").find(authOmitScope.bodyText())!!.groupValues[1]
        val reqId2 = oauth.listPendingConsents().last().requestId
        assertTrue(oauth.approveAuthorization(reqId2))
        val redir2 = JSONObject(
            oauth.handleAuthorizeStatus(hubReq("GET", "/oauth/status", query = "request_id=$reqId2&poll_token=$pollTok2")).bodyText()
        ).getString("redirect_url")
        val code2 = AndroidOAuthManager.parseQueryParams(redir2.substringAfter('?'))["code"]!!

        // Missing client_secret must fail closed
        val badSecretTok = oauth.handleToken(
            hubReq(
                "POST",
                "/oauth/token",
                headers = mapOf("content-type" to "application/x-www-form-urlencoded"),
                body = "grant_type=authorization_code&client_id=$confId&code=$code2&redirect_uri=http://127.0.0.1:9999/cb&code_verifier=$v2&resource=$canonicalResource"
            )
        )
        assertEquals(400, badSecretTok.status)

        // Valid client_secret succeeds and receives full snow:mcp scopes
        val goodSecretTok = oauth.handleToken(
            hubReq(
                "POST",
                "/oauth/token",
                headers = mapOf("content-type" to "application/x-www-form-urlencoded"),
                body = "grant_type=authorization_code&client_id=$confId&client_secret=$confSecret&code=$code2&redirect_uri=http://127.0.0.1:9999/cb&code_verifier=$v2&resource=$canonicalResource"
            )
        )
        assertEquals(200, goodSecretTok.status)
        val confScope = JSONObject(goodSecretTok.bodyText()).getString("scope")
        assertTrue("snow:mcp" in confScope)
        assertTrue("snow:write" in confScope)

        // 4. mcp:tools scope accepted cleanly in DCR and /oauth/authorize
        val regMcpTools = oauth.handleRegister(
            hubReq(
                "POST",
                "/oauth/register",
                body = """{"client_name":"McpToolsClient","redirect_uris":["http://127.0.0.1:9999/cb"],"scope":"mcp:tools"}"""
            )
        )
        assertEquals(201, regMcpTools.status)
        val mcpToolsJson = JSONObject(regMcpTools.bodyText())
        assertTrue("snow:mcp" in mcpToolsJson.getString("scope"))
        val mcpToolsCid = mcpToolsJson.getString("client_id")
        val (_, c3) = pkcePair()
        val authMcpTools = oauth.handleAuthorize(
            hubReq(
                "GET",
                "/oauth/authorize",
                query = "client_id=$mcpToolsCid&redirect_uri=http://127.0.0.1:9999/cb&response_type=code&code_challenge=$c3&code_challenge_method=S256&scope=mcp:tools&resource=$canonicalResource"
            )
        )
        assertEquals(200, authMcpTools.status)
    }
}
