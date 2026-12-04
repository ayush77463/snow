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
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.java_websocket.WebSocket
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
import org.snow.protocol.ErrorCode
import org.snow.protocol.SnowMessage
import org.snow.security.DeviceKeyIdentity
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.InMemoryPeerHostCertStorage
import org.snow.security.InMemoryTokenStorage
import org.snow.security.PairingState
import org.snow.ui.SnowUiRepository
import java.io.File
import java.net.ServerSocket
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Pass 2 (v7.1.1) Android unit & loopback TLS socket tests:
 * - FIX 2: Direct Pair by Default (`pair_only`, `direct_peer`, zero unsolicited consent prompts)
 * - FIX 3: Explicit Network Creation, Network Head role, Transfer, Leave/Remove & auto-promotion, AI_MCP block
 * - FIX 4: Dedicated "Join Network" Flow (Path A PIN/QR + lockout; Path B online pending + Head offline)
 * - FIX 5: Cross-Network Mesh (`Network A <-> Network B`) renewable 10-min bridge code, 5-tier intersection,
 *          non-transitivity, Revoke/Kill Switch, and Hub Ed25519 `federated_network_ids` signing
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SnowV711Pass2NetworkMeshTest {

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

    private fun resetRepoSingleton() {
        val f = SnowUiRepository::class.java.getDeclaredField("instance")
        f.isAccessible = true
        f.set(null, null)
    }

    @Before
    fun setUp() {
        mainExecutor = java.util.concurrent.Executors.newSingleThreadExecutor()
        mainDispatcher = mainExecutor.asCoroutineDispatcher()
        Dispatchers.setMain(mainDispatcher)
        resetRepoSingleton()
        prefsByName.clear()
        tempDir = File(System.getProperty("java.io.tmpdir"), "snow_pass2_${UUID.randomUUID()}").apply { mkdirs() }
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
        resetRepoSingleton()
        scope.cancel()
        tempDir.deleteRecursively()
        Dispatchers.resetMain()
        mainExecutor.shutdownNow()
    }

    @Test
    fun testDirectPairByDefaultProducesDirectPeerWithZeroConsentPromptsOverTls() {
        val repo = SnowUiRepository.getInstance(context)
        assertEquals("pair_only", repo.selectedPairingMode.value)

        val hostMgr = AndroidPeerHostManager(InMemoryPeerHostCertStorage())
        val hostTokens = InMemoryTokenStorage()
        val dispatcher = AndroidCapabilityDispatcher(context, transferClientProvider = { null })
        val port = freeTcpPort()
        val mediaPort = freeTcpPort()
        val hostId = "android-direct-host-${UUID.randomUUID().toString().take(6)}"

        hostMgr.setHostModeSettingEnabled(true)
        assertTrue(
            hostMgr.enableHostMode(
                port = port,
                tokenStorage = hostTokens,
                dispatcher = dispatcher,
                localDeviceId = hostId,
                parentScope = scope,
                mediaPort = mediaPort,
                snowId = "SNW-DIR1-HOST",
                networkId = "SNW-NET-AAAA1111"
            )
        )

        val clientTokens = InMemoryTokenStorage()
        val clientPins = InMemoryCertPinStorage()
        repo.tokenStorageOverrideForTest = clientTokens
        repo.certPinStorageOverrideForTest = clientPins
        clientPins.pinFingerprintForDevice(hostId, hostMgr.hostState.value.certFingerprint)

        val client = SnowWebSocketClient(
            scope = scope,
            certPinStorage = clientPins,
            tokenStorage = clientTokens,
            useTls = true
        ).apply { autoReconnectEnabled = false }

        try {
            val pin = hostMgr.generatePairingPin()
            val connLatch = CountDownLatch(1)
            val obs = scope.launch {
                client.authState.collect { auth ->
                    if (auth is AuthState.ConnectedUnauthenticated) connLatch.countDown()
                }
            }
            client.connect("127.0.0.1", port, hostId, ConnectionHandshakeMode.EXPLICIT_PAIRING_INITIATOR)
            assertTrue(connLatch.await(5, TimeUnit.SECONDS))
            obs.cancel()
            repo.attachClientForTest(client)

            // Default pairDevice() call omits pairingMode -> must default to "pair_only"
            val pairLatch = CountDownLatch(1)
            val pairedRef = AtomicReference<PairingState>()
            repo.pairDevice(pin) { p ->
                if (p is PairingState.Paired || p is PairingState.Error || p is PairingState.WrongPin) {
                    pairedRef.set(p)
                    pairLatch.countDown()
                }
            }
            assertTrue(pairLatch.await(5, TimeUnit.SECONDS))
            val paired = pairedRef.get() as? PairingState.Paired
            assertNotNull("Expected direct PairingState.Paired, got ${pairedRef.get()}", paired)
            assertEquals("PAIR_ONLY", paired!!.networkAction)
            assertEquals("direct_peer", paired.relationship)
            assertFalse(paired.networkConflict)
            assertNull("Direct pair must NOT adopt host networkId", paired.peerNetworkId)
            assertNull("Repository adoptedNetworkId must remain null", repo.adoptedNetworkId.value)
            assertNull("No consent/merge prompt may be raised for default direct pairing", repo.pendingNetworkDecision.value)
            assertTrue("No membership proposal may be raised for direct pairing", repo.pendingMembershipProposals.value.isEmpty())
            assertTrue("Host consent engine must not hold proposals", hostMgr.listPendingConsentProposals().isEmpty())

            val saved = repo.savedDevices.value.firstOrNull { it.deviceId == hostId }
            assertNotNull(saved)
            assertEquals("direct_peer", saved!!.relationship)
            assertNull(saved.networkId)
        } finally {
            client.disconnect()
            hostMgr.disableHostMode()
        }
    }

    @Test
    fun testNetworkCreationHeadRoleTransferLeaveAutoPromotionAndAiMcpBlocking() {
        val repo = SnowUiRepository.getInstance(context)
        val localId = repo.identity.deviceId

        // AI_MCP blocked from network mutations
        var mcpOk = true
        var mcpErr: String? = null
        repo.createNetwork("Blocked Net", principal = "AI_MCP") { ok, _, err ->
            mcpOk = ok
            mcpErr = err
        }
        assertFalse(mcpOk)
        assertTrue(mcpErr.orEmpty().contains("FORBIDDEN_FOR_AI_MCP"))

        // Explicit Create Network -> local device becomes Network Head
        var createdOk = false
        var createdSummary: org.snow.ui.SnowNetworkSummary? = null
        repo.createNetwork("Studio Mesh") { ok, summary, _ ->
            createdOk = ok
            createdSummary = summary
        }
        assertTrue(createdOk)
        assertNotNull(createdSummary)
        val netId = createdSummary!!.networkId
        assertTrue(netId.matches(Regex("^SNW-NET-[A-F0-9]{8}$")))
        assertEquals("Studio Mesh", createdSummary!!.networkName)
        assertEquals(localId, createdSummary!!.headDeviceId)
        assertTrue(createdSummary!!.isLocalHead)
        assertEquals("head_only", createdSummary!!.joinPolicy)
        assertTrue(createdSummary!!.members.any { it.deviceId == localId && it.isHead && it.role == "head" })

        val consent = repo.activeConsentEngine()
        consent.admitMember(
            networkId = netId,
            memberDeviceId = "peer-member-1",
            memberSnowId = "SNW-MEMB-0001",
            memberName = "Tablet B",
            memberType = "android"
        )
        consent.admitMember(
            networkId = netId,
            memberDeviceId = "peer-member-2",
            memberSnowId = "SNW-MEMB-0002",
            memberName = "Phone C",
            memberType = "android"
        )

        val nonHeadTransfer = consent.transferHead(
            networkId = netId,
            actingDeviceId = "peer-member-1",
            targetDeviceId = "peer-member-2"
        )
        assertFalse(nonHeadTransfer.success)
        assertEquals(NetworkConsentEngine.ERR_HEAD_AUTHORITY_REQUIRED, nonHeadTransfer.errorCode)

        val nonHeadRemove = consent.removeOrLeaveMember(
            networkId = netId,
            actingDeviceId = "peer-member-1",
            targetDeviceId = "peer-member-2"
        )
        assertFalse(nonHeadRemove.success)
        assertEquals(NetworkConsentEngine.ERR_HEAD_AUTHORITY_REQUIRED, nonHeadRemove.errorCode)

        // Head transfers Head role to peer-member-1
        var transferOk = false
        repo.transferNetworkHead(netId, "peer-member-1") { ok, _ -> transferOk = ok }
        assertTrue(transferOk)
        val afterTransfer = repo.networksState.value.first { it.networkId == netId }
        assertEquals("peer-member-1", afterTransfer.headDeviceId)
        assertFalse(afterTransfer.isLocalHead)

        // Now local device is non-head -> generateNetworkJoinCode must fail with HEAD_AUTHORITY_REQUIRED
        var nonHeadJoinOk = true
        var nonHeadJoinErr: String? = null
        repo.generateNetworkJoinCode(netId) { ok, _, err ->
            nonHeadJoinOk = ok
            nonHeadJoinErr = err
        }
        assertFalse(nonHeadJoinOk)
        assertTrue(nonHeadJoinErr.orEmpty().contains("HEAD_AUTHORITY_REQUIRED"))

        // Auto-promotion test when Head leaves with active members remaining, then dissolve when last leaves
        val promoEngine = NetworkConsentEngine(localDeviceId = "head-alpha")
        val cRes = promoEngine.createExplicitNetwork(
            name = "Failover Net",
            headDeviceId = "head-alpha",
            headSnowId = "SNW-HEAD-AAAA",
            headDeviceName = "Alpha"
        )
        val pNetId = cRes.network!!.networkId
        promoEngine.admitMember(pNetId, "early-beta", "SNW-BETA-1111", "Beta", "android")
        promoEngine.admitMember(pNetId, "late-gamma", "SNW-GAMM-2222", "Gamma", "android")

        val headLeave = promoEngine.removeOrLeaveMember(
            networkId = pNetId,
            actingDeviceId = "head-alpha",
            targetDeviceId = "head-alpha"
        )
        assertTrue(headLeave.success)
        assertFalse(headLeave.dissolved)
        assertEquals("early-beta", headLeave.promotedHeadDeviceId)
        assertEquals("early-beta", promoEngine.getNetwork(pNetId)?.effectiveHeadId())

        assertTrue(promoEngine.removeOrLeaveMember(pNetId, "early-beta", "late-gamma").success)
        val lastLeave = promoEngine.removeOrLeaveMember(pNetId, "early-beta", "early-beta")
        assertTrue(lastLeave.success)
        assertTrue(lastLeave.dissolved)
        assertNull(promoEngine.getNetwork(pNetId))
    }

    @Test
    fun testDedicatedJoinNetworkPathAWithPinOverTlsAndPathBWithPendingAndOffline() {
        val clock = AtomicLong(1_700_000_000_000L)
        val hostRepo = SnowUiRepository.getInstance(context)
        val hostDevId = hostRepo.identity.deviceId

        var netId = ""
        hostRepo.createNetwork("Lab Mesh") { ok, summary, _ ->
            assertTrue(ok)
            netId = summary!!.networkId
        }

        val hostMgr = AndroidPeerHostManager(InMemoryPeerHostCertStorage()).apply {
            clockMillis = { clock.get() }
        }
        val hostTokens = InMemoryTokenStorage()
        val dispatcher = AndroidCapabilityDispatcher(context, transferClientProvider = { null })
        val port = freeTcpPort()
        val mediaPort = freeTcpPort()
        hostMgr.setHostModeSettingEnabled(true)
        assertTrue(
            hostMgr.enableHostMode(
                port = port,
                tokenStorage = hostTokens,
                dispatcher = dispatcher,
                localDeviceId = hostDevId,
                parentScope = scope,
                mediaPort = mediaPort,
                snowId = "SNW-LABH-0001",
                networkId = netId
            )
        )
        // Seed hostMgr consent engine with hostRepo's newly created "Lab Mesh" network roster
        hostMgr.getOrInitConsentEngine(hostDevId).applyRosterSync(
            senderDeviceId = hostDevId,
            rosterMap = hostRepo.activeConsentEngine().getNetwork(netId)!!.toMap()
        )

        val joinCredPair = hostMgr.generateNetworkJoinPinAndQr(
            networkId = netId,
            networkName = "Lab Mesh",
            headDeviceId = hostDevId,
            headSnowId = "SNW-LABH-0001",
            ttlMs = 120_000L
        )
        assertNotNull(joinCredPair)
        val (cred, qrStr, _) = joinCredPair!!
        val qrObj = JSONObject(qrStr)
        assertEquals(2, qrObj.getInt("v"))
        assertEquals("network_join", qrObj.getString("kind"))
        assertEquals(netId, qrObj.getString("network_id"))
        assertEquals(cred.pin, qrObj.getString("pin"))
        assertEquals(hostDevId, qrObj.getString("head_device_id"))

        // Check 3 invalid PIN lockout on Head
        val bad1 = hostMgr.verifyNetworkJoinCredential(netId, "000000", null)
        val bad2 = hostMgr.verifyNetworkJoinCredential(netId, "111111", null)
        val bad3 = hostMgr.verifyNetworkJoinCredential(netId, "222222", null)
        assertEquals(PinVerificationStatus.INVALID_PIN, bad1.status)
        assertEquals(PinVerificationStatus.INVALID_PIN, bad2.status)
        assertEquals(PinVerificationStatus.LOCKED, bad3.status)

        // Fresh credential + real TLS Path A join
        val freshCredPair = hostMgr.generateNetworkJoinPinAndQr(
            networkId = netId,
            networkName = "Lab Mesh",
            headDeviceId = hostDevId,
            headSnowId = "SNW-LABH-0001",
            ttlMs = 120_000L
        )!!
        val freshPin = freshCredPair.first.pin

        val clientPins = InMemoryCertPinStorage()
        val clientTokens = InMemoryTokenStorage()
        clientPins.pinFingerprintForDevice(hostDevId, hostMgr.hostState.value.certFingerprint)
        val joinClient = SnowWebSocketClient(
            scope = scope,
            certPinStorage = clientPins,
            tokenStorage = clientTokens,
            useTls = true
        ).apply { autoReconnectEnabled = false }

        try {
            val connLatch = CountDownLatch(1)
            val obs = scope.launch {
                joinClient.authState.collect { auth ->
                    if (auth is AuthState.ConnectedUnauthenticated) connLatch.countDown()
                }
            }
            joinClient.connect("127.0.0.1", port, hostDevId, ConnectionHandshakeMode.EXPLICIT_PAIRING_INITIATOR)
            assertTrue(connLatch.await(5, TimeUnit.SECONDS))
            obs.cancel()

            val respLatch = CountDownLatch(1)
            val joinRespRef = AtomicReference<SnowMessage>()
            joinClient.sendRequest(
                "network_join_request",
                mapOf(
                    "network_id" to netId,
                    "device_id" to "joiner-phone-a",
                    "device_name" to "Joiner Phone A",
                    "device_type" to "android",
                    "snow_id" to "SNW-JOIN-AAAA",
                    "pin" to freshPin
                )
            ) { msg ->
                joinRespRef.set(msg)
                respLatch.countDown()
            }
            assertTrue(respLatch.await(5, TimeUnit.SECONDS))
            val joinMsg = joinRespRef.get()
            assertNotNull(joinMsg)
            assertTrue(joinMsg.error?.message ?: "failed", joinMsg.isSuccess)
            assertEquals("JOINED", joinMsg.payload?.get("status"))
            val roster = joinMsg.payload?.get("roster") as? Map<*, *>
            assertNotNull(roster)
            assertEquals(netId, roster!!["network_id"])
            assertTrue((roster["member_ids"] as? List<*>)?.contains("joiner-phone-a") == true)

            // Path B without PIN when Head is online via control action -> PENDING_HEAD_APPROVAL -> Approve!
            val reqPending = AtomicReference<NetworkJoinRequestRecord>()
            hostMgr.onNetworkJoinRequestReceived = { rec ->
                reqPending.set(rec)
                hostRepo.onInboundNetworkJoinRequest(rec)
            }
            val pendingRes = hostMgr.handleRelayedControlAction(
                sourceDeviceId = "peer-phone-b",
                action = "network_join_request",
                data = mapOf(
                    "network_id" to netId,
                    "device_id" to "peer-phone-b",
                    "device_name" to "Peer Phone B",
                    "device_type" to "android",
                    "snow_id" to "SNW-PEER-BBBB"
                )
            )
            assertNotNull(pendingRes)
            assertNull(pendingRes!!.second)
            assertEquals("PENDING_HEAD_APPROVAL", pendingRes.first?.get("status"))
            assertNotNull(reqPending.get())

            // Approve via repository
            var approvedOk = false
            hostRepo.resolveNetworkJoinRequest(reqPending.get()!!.requestId, approve = true) { ok, _ ->
                approvedOk = ok
            }
            assertTrue(approvedOk)
            assertTrue(hostRepo.activeConsentEngine().getNetwork(netId)!!.memberDeviceIds.contains("peer-phone-b"))
        } finally {
            joinClient.disconnect()
            hostMgr.disableHostMode()
        }

        // Path B without PIN when Head is offline -> NETWORK_HEAD_OFFLINE
        val offlineLatch = CountDownLatch(1)
        val offlineStatus = AtomicReference<String>()
        val offlineMsg = AtomicReference<String>()
        hostRepo.joinNetwork(
            networkId = "SNW-NET-DEADBEEF",
            pin = null,
            qrJson = null
        ) { ok, status, msg ->
            assertFalse(ok)
            offlineStatus.set(status)
            offlineMsg.set(msg)
            offlineLatch.countDown()
        }
        assertTrue(offlineLatch.await(3, TimeUnit.SECONDS))
        assertEquals("NETWORK_HEAD_OFFLINE", offlineStatus.get())
        assertTrue(offlineMsg.get().orEmpty().contains("offline", ignoreCase = true))
    }

    @Test
    fun testFederationBridge10MinRenewableCodeLockout5TierIntersectionNonTransitivityAndHubChallenge() {
        val clock = AtomicLong(1_700_000_000_000L)
        val fedMgr = FederationBridgeManager(clockMillis = { clock.get() })
        val netA = "SNW-NET-AAAA1111"
        val netB = "SNW-NET-BBBB2222"
        val netC = "SNW-NET-CCCC3333"

        // AI_MCP and non-Head blocked
        val mcpRes = fedMgr.createBridgeCode(netA, "Network A", isLocalHead = true, tier = "files_and_clipboard", principal = "AI_MCP")
        assertFalse(mcpRes.success)
        assertEquals(FederationBridgePolicy.ERR_FORBIDDEN_FOR_AI_MCP, mcpRes.errorCode)

        val nonHeadRes = fedMgr.createBridgeCode(netA, "Network A", isLocalHead = false, tier = "files_and_clipboard")
        assertFalse(nonHeadRes.success)
        assertEquals(FederationBridgePolicy.ERR_HEAD_AUTHORITY_REQUIRED, nonHeadRes.errorCode)

        // Valid Head mints renewable 10-min bounded-use XXX-XXX-XXX code
        val c1 = fedMgr.createBridgeCode(netA, "Network A", isLocalHead = true, tier = "files_and_clipboard")
        assertTrue(c1.success)
        val code1 = c1.bridgeCode!!
        assertTrue(code1.code.matches(Regex("^\\d{3}-\\d{3}-\\d{3}$")))
        assertEquals(600_000L, code1.expiresAtMs - code1.createdAtMs)
        assertEquals(10, code1.maxUses)
        assertEquals(10, code1.usesRemaining)

        // Refresh invalidates previous code immediately
        val c2 = fedMgr.createBridgeCode(netA, "Network A", isLocalHead = true, tier = "files_and_clipboard")
        assertTrue(c2.success)
        val code2 = c2.bridgeCode!!
        assertNotEquals(code1.code, code2.code)
        assertTrue(code1.isCancelled)

        // 3 wrong codes -> lock & invalidate code2
        val fpB = "A".repeat(64)
        repeat(2) {
            val bad = fedMgr.validateAndConsumeBridgeHandshake(
                presentedCode = "000-000-000",
                sourceNetworkId = netB,
                sourceNetworkName = "Network B",
                targetNetworkId = netA,
                peerHeadDeviceId = "head-b",
                peerHeadSnowId = "SNW-HEAD-BBBB",
                peerCertFingerprint = fpB,
                requestedTier = "files_only",
                rosterDeviceIds = listOf("head-b", "mem-b1"),
                rosterSnowIds = listOf("SNW-HEAD-BBBB", "SNW-MEMB-B1")
            )
            assertFalse(bad.success)
            assertEquals(ErrorCode.INVALID_PIN, bad.errorCode)
        }
        val locked = fedMgr.validateAndConsumeBridgeHandshake(
            presentedCode = "000-000-000",
            sourceNetworkId = netB,
            sourceNetworkName = "Network B",
            targetNetworkId = netA,
            peerHeadDeviceId = "head-b",
            peerHeadSnowId = "SNW-HEAD-BBBB",
            peerCertFingerprint = fpB,
            requestedTier = "files_only",
            rosterDeviceIds = listOf("head-b"),
            rosterSnowIds = listOf("SNW-HEAD-BBBB")
        )
        assertFalse(locked.success)
        assertEquals(ErrorCode.PAIRING_LOCKED, locked.errorCode)

        // Expiry check at >10 minutes
        val c3 = fedMgr.createBridgeCode(netA, "Network A", isLocalHead = true, tier = "files_and_clipboard").bridgeCode!!
        clock.addAndGet(600_001L)
        val expired = fedMgr.validateAndConsumeBridgeHandshake(
            presentedCode = c3.code,
            sourceNetworkId = netB,
            sourceNetworkName = "Network B",
            targetNetworkId = netA,
            peerHeadDeviceId = "head-b",
            peerHeadSnowId = "SNW-HEAD-BBBB",
            peerCertFingerprint = fpB,
            requestedTier = "files_only",
            rosterDeviceIds = listOf("head-b"),
            rosterSnowIds = listOf("SNW-HEAD-BBBB")
        )
        assertFalse(expired.success)
        assertEquals(ErrorCode.PIN_EXPIRED, expired.errorCode)

        // Valid handshake: active.tier = files_and_clipboard, requestedTier = files_only -> intersected files_only
        val c4 = fedMgr.createBridgeCode(netA, "Network A", isLocalHead = true, tier = "files_and_clipboard").bridgeCode!!
        val grantRes = fedMgr.validateAndConsumeBridgeHandshake(
            presentedCode = c4.code,
            sourceNetworkId = netB,
            sourceNetworkName = "Network B",
            targetNetworkId = netA,
            peerHeadDeviceId = "head-b",
            peerHeadSnowId = "SNW-HEAD-BBBB",
            peerCertFingerprint = fpB,
            requestedTier = "files_only",
            rosterDeviceIds = listOf("head-b", "mem-b1"),
            rosterSnowIds = listOf("SNW-HEAD-BBBB", "SNW-MEMB-B1")
        )
        assertTrue(grantRes.errorMessage ?: "ok", grantRes.success)
        val grant = grantRes.grant!!
        assertEquals("files_only", grant.tier)
        assertEquals(listOf(netB), fedMgr.getActiveFederatedNetworkIds(netA))

        // 5-tier device ∩ grant intersection & forbidden capabilities & non-transitivity
        assertEquals("files_only", FederationBridgePolicy.intersectTiers("files_and_clipboard", "files_only"))
        assertEquals("not_allowed", FederationBridgePolicy.intersectTiers("files_only", "clipboard_only"))

        val allowFile = FederationBridgePolicy.evaluateFederatedRequest(
            deviceProfile = "files_and_clipboard",
            grantTier = grant.tier,
            action = "android_file_list"
        )
        assertTrue(allowFile.first)

        val blockClip = FederationBridgePolicy.evaluateFederatedRequest(
            deviceProfile = "files_and_clipboard",
            grantTier = grant.tier,
            action = "android_clipboard_get"
        )
        assertFalse(blockClip.first)

        val blockDestructive = FederationBridgePolicy.evaluateFederatedRequest(
            deviceProfile = "full_control",
            grantTier = "full_control",
            action = "desktop.exec"
        )
        assertFalse(blockDestructive.first)
        assertTrue(blockDestructive.second.orEmpty().contains("FORBIDDEN_FEDERATED_CAPABILITY"))

        val blockTransit = FederationBridgePolicy.evaluateFederatedRequest(
            deviceProfile = "full_control",
            grantTier = "full_control",
            action = "android_file_list",
            transitHops = 1,
            viaNetworkId = netB,
            sourceNetworkId = netC,
            targetNetworkId = netA
        )
        assertFalse(blockTransit.first)
        assertTrue(blockTransit.second.orEmpty().contains("TRANSIT_ROUTING_FORBIDDEN"))

        // Kill switch revokes grants & clears active federated IDs
        val killOk = fedMgr.killSwitch(isLocalHead = true)
        assertTrue(killOk.first)
        assertTrue(fedMgr.getActiveFederatedNetworkIds(netA).isEmpty())

        // Cross-language Ed25519 Hub challenge signature & RelayClient hello/refresh alignment
        val keyId = DeviceKeyIdentity.generate()
        val devId = "dev-fed-sign"
        val msgNoFed = String(
            DeviceKeyIdentity.canonicalDeviceHubChallengeMessage(
                challengeId = "chal-1",
                nonce = "nonce123",
                expiresAt = 1700000000L,
                snowId = keyId.snowId,
                publicKeyB64 = keyId.publicKeyB64,
                deviceId = devId,
                networkId = netA,
                audience = "render-hub-tunnel",
                networkIds = listOf(netA),
                peerSnowIds = listOf("SNW-PEER-1111"),
                federatedNetworkIds = null
            ),
            Charsets.UTF_8
        )
        assertEquals(11, msgNoFed.split("|").size)

        val rawWithFed = DeviceKeyIdentity.canonicalDeviceHubChallengeMessage(
            challengeId = "chal-2",
            nonce = "nonce456",
            expiresAt = 1700000001L,
            snowId = keyId.snowId,
            publicKeyB64 = keyId.publicKeyB64,
            deviceId = devId,
            networkId = netA,
            audience = "render-hub-tunnel",
            networkIds = listOf(netA),
            peerSnowIds = emptyList(),
            federatedNetworkIds = listOf(netC, netB, netB)
        )
        val fields = String(rawWithFed, Charsets.UTF_8).split("|")
        assertEquals(12, fields.size)
        assertEquals(netA, fields[9])
        assertEquals("", fields[10])
        assertEquals("fed=$netB,$netC", fields[11])

        val sigWithFed = keyId.signDeviceHubChallenge(
            challengeId = "chal-2",
            nonce = "nonce456",
            expiresAt = 1700000001L,
            deviceId = devId,
            networkId = netA,
            audience = "render-hub-tunnel",
            networkIds = listOf(netA),
            peerSnowIds = emptyList(),
            federatedNetworkIds = listOf(netC, netB, netB)
        )
        assertTrue(keyId.verifyOwnSignature(rawWithFed, sigWithFed))

        val hello = RelayClient.buildHelloPayload(
            deviceId = devId,
            groupId = netA,
            hubToken = "hub_tok_1",
            networkId = netA,
            snowId = keyId.snowId,
            networkIds = listOf(netA),
            peerSnowIds = emptyList(),
            federatedNetworkIds = listOf(netB)
        )
        val helloFed = hello.getJSONArray("federated_network_ids")
        assertEquals(1, helloFed.length())
        assertEquals(netB, helloFed.getString(0))

        val relayPort = freeTcpPort()
        val helloAckLatch = CountDownLatch(1)
        val mockHub = object : WebSocketServer(java.net.InetSocketAddress("127.0.0.1", relayPort)) {
            override fun onOpen(conn: WebSocket, handshake: ClientHandshake) {}
            override fun onClose(conn: WebSocket, code: Int, reason: String?, remote: Boolean) {}
            override fun onMessage(conn: WebSocket, message: String) {
                val obj = JSONObject(message)
                if (obj.optString("type") == "hello") {
                    conn.send(
                        JSONObject().apply {
                            put("type", "hello_ack")
                            put("success", true)
                            put("network_ids", JSONArray(listOf(netA)))
                            put("peer_snow_ids", JSONArray())
                            put("federated_network_ids", JSONArray())
                        }.toString()
                    )
                }
            }
            override fun onError(conn: WebSocket?, ex: Exception?) {}
            override fun onStart() {}
        }.apply {
            isReuseAddr = true
            start()
        }
        val relayClient = RelayClient(
            relayUrl = "ws://127.0.0.1:$relayPort/ws",
            deviceId = devId,
            groupId = netA,
            ticket = "",
            targetPeerId = "",
            hubToken = "hub_tok_1",
            networkId = netA,
            networkIds = listOf(netA),
            federatedNetworkIds = emptyList(),
            scope = scope
        )
        try {
            val hubObs = scope.launch {
                relayClient.hubState.collect { st ->
                    if (st == RelayHubState.HUB_CONNECTED_AUTHENTICATED) helloAckLatch.countDown()
                }
            }
            relayClient.connect()
            assertTrue("Expected mock hub hello_ack", helloAckLatch.await(5, TimeUnit.SECONDS))
            hubObs.cancel()
            assertFalse(relayClient.needsRoutingRefresh(listOf(netA), emptyList(), emptyList()))
            assertTrue(relayClient.needsRoutingRefresh(listOf(netA), emptyList(), listOf(netB)))
        } finally {
            relayClient.disconnect()
            mockHub.stop(500)
        }
    }
}
