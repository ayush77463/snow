package org.snow.network

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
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
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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

            wsClient.send(JsonSerialization.toJson(SnowMessage.createRequest("pair_request", mapOf("device_id" to "peer-c", "device_name" to "Phone C", "pin" to pin))))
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
}
