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
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.mcp.AndroidOAuthManager
import org.snow.mcp.McpHttpRequest
import org.snow.protocol.ErrorCode
import org.snow.security.DeviceIdentity
import org.snow.security.DeviceKeyIdentity
import org.snow.security.InMemoryAesKeyProvider
import org.snow.security.InMemoryCertPinStorage
import org.snow.security.InMemoryPeerHostCertStorage
import org.snow.security.InMemoryTokenStorage
import org.snow.security.PairingState
import org.snow.ui.SavedDevice
import org.snow.ui.SnowIdStep1Result
import org.snow.ui.SnowNetworkLinkSummary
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
import java.util.concurrent.atomic.AtomicReference

@OptIn(ExperimentalCoroutinesApi::class)
class SnowV713Pass2NetworkTest {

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

    private fun resolveModuleFile(relative: String): File {
        val candidates = listOf(
            File(relative),
            File("android/app/$relative"),
            File("app/$relative")
        )
        return candidates.first { it.exists() }
    }

    @Before
    fun setUp() {
        mainExecutor = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainExecutor.asCoroutineDispatcher())
        resetRepoSingleton()
        prefsByName.clear()
        tempDir = File(System.getProperty("java.io.tmpdir"), "snow_v713_pass2_${UUID.randomUUID()}").apply { mkdirs() }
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
    fun fix1_oauthOidcScopesLeastPrivilegeAndRelayFileStageWithoutMediaServer() = runBlocking {
        // 1. AndroidOAuthManager: benign OIDC-only scopes -> least-privilege snow:read ONLY; claudeai/empty -> full 4 scopes
        val devKey = DeviceKeyIdentity.generate()
        val oauth = AndroidOAuthManager(
            context = context,
            deviceSnowIdProvider = { devKey.snowId },
            defaultPublicBaseUrlProvider = { "https://hub.snow.test" },
            keyProvider = InMemoryAesKeyProvider()
        )
        fun oauthReq(method: String, subpath: String, query: String = "", body: String = "", headers: Map<String, String> = emptyMap()) =
            McpHttpRequest(
                method = method,
                subpath = subpath,
                query = query,
                headers = mapOf("x-forwarded-proto" to "https", "x-forwarded-host" to "hub.snow.test") + headers,
                body = body.toByteArray()
            )

        suspend fun issueTokenForScope(scopeStr: String, redirectUri: String): Set<String> {
            val reg = oauth.handleRegister(
                oauthReq(
                    "POST",
                    "/oauth/register",
                    body = JSONObject()
                        .put("client_name", "Test Client $scopeStr")
                        .put("redirect_uris", JSONArray().put(redirectUri))
                        .put("scope", scopeStr)
                        .put("token_endpoint_auth_method", "client_secret_basic")
                        .toString(),
                    headers = mapOf("content-type" to "application/json")
                )
            )
            assertEquals(201, reg.status)
            val regJson = JSONObject(reg.bodyText())
            val cid = regJson.getString("client_id")
            val csec = regJson.getString("client_secret")
            val verifier = "v".repeat(48) + "_Pass2"
            val challenge = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
            val authQ = "response_type=code&client_id=$cid&redirect_uri=${java.net.URLEncoder.encode(redirectUri, "UTF-8")}&code_challenge=$challenge&code_challenge_method=S256" +
                if (scopeStr.isNotEmpty()) "&scope=${java.net.URLEncoder.encode(scopeStr, "UTF-8")}" else ""
            val authPage = oauth.handleAuthorize(oauthReq("GET", "/oauth/authorize", query = authQ))
            assertEquals(200, authPage.status)
            val pending = oauth.listPendingConsents().single()
            assertTrue(oauth.approveAuthorization(pending.requestId))
            val pollTok = Regex("""pollTok="([^"]+)"""").find(authPage.bodyText())?.groupValues?.getOrNull(1)!!
            val pollResp = oauth.handleAuthorizeStatus(oauthReq("GET", "/oauth/status", query = "request_id=${pending.requestId}&poll_token=$pollTok"))
            val code = JSONObject(pollResp.bodyText()).getString("redirect_url").substringAfter("code=").substringBefore("&")
            val basicCreds = Base64.getEncoder().encodeToString("$cid:$csec".toByteArray())
            val tokResp = oauth.handleToken(
                oauthReq(
                    "POST",
                    "/oauth/token",
                    body = "grant_type=authorization_code&code=$code&redirect_uri=${java.net.URLEncoder.encode(redirectUri, "UTF-8")}&code_verifier=$verifier",
                    headers = mapOf("authorization" to "Basic $basicCreds", "content-type" to "application/x-www-form-urlencoded")
                )
            )
            assertEquals(200, tokResp.status)
            val tokJson = JSONObject(tokResp.bodyText())
            val accessTok = tokJson.getString("access_token")
            val validation = oauth.validateBearerHeader(
                authorizationHeader = "Bearer $accessTok",
                expectedResource = "https://hub.snow.test/u/${devKey.snowId}/mcp"
            )
            assertTrue(validation.valid)
            return validation.scopes
        }

        val oidcScopes = issueTokenForScope("openid profile email offline_access", "https://oidc.example/cb")
        assertEquals(setOf("snow:read"), oidcScopes)

        val claudeScopes = issueTokenForScope("openid claudeai mcp:tools", "claude://oauth/callback")
        assertEquals(setOf("snow:read", "snow:write", "snow:execute", "snow:mesh"), claudeScopes)

        val emptyScopes = issueTokenForScope("", "claude://oauth/callback")
        assertEquals(setOf("snow:read", "snow:write", "snow:execute", "snow:mesh"), emptyScopes)

        // 2. AndroidPeerHostManager: relay_mode=true desktop_file_stage_download works when mediaServer == null
        val sampleFile = File(tempDir, "relay_sample.txt").apply {
            writeText("SNOW Pass2 Relay Hash Verification Payload")
        }
        val expectedSha = MessageDigest.getInstance("SHA-256")
            .digest(sampleFile.readBytes())
            .joinToString("") { "%02x".format(it) }
        val mgr = AndroidPeerHostManager(InMemoryPeerHostCertStorage())
        val dispatcher = AndroidCapabilityDispatcher(context) { null }.apply {
            activePermissionProfile = "full_control"
            fileHandler.allFilesAccessProvider = { true }
            fileHandler.storageRootDirProvider = { tempDir }
        }
        val (stagedResp, stagedErr) = mgr.handleRelayedControlAction(
            sourceId = "win-desktop-1",
            action = "desktop_file_stage_download",
            data = mapOf("path" to "relay_sample.txt", "relay_mode" to true),
            dispatcher = dispatcher
        )
        assertNull(stagedErr)
        assertNotNull(stagedResp)
        @Suppress("UNCHECKED_CAST")
        val dataMap = stagedResp!!["data"] as Map<String, Any?>
        assertEquals("relay_sample.txt", dataMap["file_name"])
        assertEquals(sampleFile.length(), (dataMap["file_size"] as Number).toLong())
        assertEquals(expectedSha, dataMap["sha256"])
        assertEquals(false, dataMap["relay_staged"])
        assertTrue((dataMap["transfer_id"] as String).startsWith("relay_"))

        // Without relay_mode=true and mediaServer == null -> still fails closed with DEVICE_NOT_FOUND
        val (nonRelayResp, nonRelayErr) = mgr.handleRelayedControlAction(
            sourceId = "win-desktop-1",
            action = "desktop_file_stage_download",
            data = mapOf("path" to "relay_sample.txt", "relay_mode" to false),
            dispatcher = dispatcher
        )
        assertNull(nonRelayResp)
        assertEquals(ErrorCode.DEVICE_NOT_FOUND, nonRelayErr?.code)
    }

    @Test
    fun fix2and3_all5PairingCasesHeadPolicyTransferFailoverLinksAndSignedFederatedChallenge() = runBlocking {
        // 1. Canonical Ed25519 challenge with federated_network_ids matches wire format deterministically
        val keyA = DeviceKeyIdentity.generate()
        val msgBytes = DeviceKeyIdentity.canonicalDeviceHubChallengeMessage(
            challengeId = "ch-1",
            nonce = "nn-1",
            expiresAt = 1893456000L,
            snowId = keyA.snowId,
            publicKeyB64 = keyA.publicKeyB64,
            deviceId = "dev-a",
            networkId = "SNW-NET-1111AAAA",
            networkIds = listOf("SNW-NET-1111AAAA"),
            peerSnowIds = emptyList(),
            federatedNetworkIds = listOf("SNW-NET-3333CCCC", "SNW-NET-2222BBBB")
        )
        val decoded = String(msgBytes, Charsets.UTF_8)
        assertArrayEquals(
            arrayOf(
                "snow-device-hub-v1", "ch-1", "nn-1", "1893456000", keyA.snowId,
                keyA.publicKeyB64, "dev-a", "SNW-NET-1111AAAA", "render-hub-tunnel",
                "SNW-NET-1111AAAA", "", "SNW-NET-2222BBBB,SNW-NET-3333CCCC"
            ),
            decoded.split("|").toTypedArray()
        )
        val hello = RelayClient.buildHelloPayload(
            deviceId = "dev-a",
            groupId = "SNW-NET-1111AAAA",
            hubToken = "tok-hub-1",
            networkId = "SNW-NET-1111AAAA",
            snowId = keyA.snowId,
            networkIds = listOf("SNW-NET-1111AAAA"),
            federatedNetworkIds = listOf("SNW-NET-2222BBBB"),
            headDeviceId = "dev-a",
            headSnowId = keyA.snowId,
            headDeviceName = "Phone A",
            isNetworkHead = true
        )
        assertEquals("SNW-NET-2222BBBB", hello.getJSONArray("federated_network_ids").getString(0))
        assertTrue(hello.getBoolean("is_network_head"))

        // 2. Real TLS sockets: Cases A-E, Head policy gate, Transfer Head, Failover, Link & Unlink
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val hostScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val repo = SnowUiRepository.getInstance(context)
        val clientTokens = InMemoryTokenStorage()
        val clientPins = InMemoryCertPinStorage()
        repo.tokenStorageOverrideForTest = clientTokens
        repo.certPinStorageOverrideForTest = clientPins
        val dispatcher = AndroidCapabilityDispatcher(context) { null }

        fun connectOverTls(port: Int, targetHostId: String, hostFp: String, pin: String, mode: String): PairingState {
            val client = SnowWebSocketClient(
                scope = scope,
                certPinStorage = clientPins,
                tokenStorage = clientTokens,
                useTls = true
            ).apply { autoReconnectEnabled = false }
            clientPins.pinFingerprintForDevice(targetHostId, hostFp)
            val connLatch = CountDownLatch(1)
            val obs = scope.launch {
                client.authState.collect { auth ->
                    if (auth is AuthState.ConnectedUnauthenticated) connLatch.countDown()
                }
            }
            client.connect("127.0.0.1", port, targetHostId, ConnectionHandshakeMode.EXPLICIT_PAIRING_INITIATOR)
            assertTrue(connLatch.await(5, TimeUnit.SECONDS))
            obs.cancel()
            repo.attachClientForTest(client)

            val pairLatch = CountDownLatch(1)
            val pairedRef = AtomicReference<PairingState>()
            repo.pairDevice(pin, pairingMode = mode) { p ->
                if (p is PairingState.Paired || p is PairingState.WrongPin || p is PairingState.Error) {
                    pairedRef.set(p)
                    pairLatch.countDown()
                }
            }
            assertTrue(pairLatch.await(5, TimeUnit.SECONDS))
            val out = pairedRef.get()
            client.disconnect()
            return out
        }

        val hostMgr1 = AndroidPeerHostManager(InMemoryPeerHostCertStorage())
        hostMgr1.setHostModeSettingEnabled(true)
        var currentPolicy = "all_members"
        var currentHeadDev = "host-1"
        hostMgr1.hostNetworkMetaProvider = {
            mapOf(
                "network_id" to (hostMgr1.hostState.value.networkId ?: ""),
                "network_name" to "Lab Net",
                "approval_policy" to currentPolicy,
                "head_device_id" to currentHeadDev,
                "head_snow_id" to "SNW-HOST-0001",
                "head_device_name" to "Host One",
                "members" to emptyList<Map<String, Any?>>(),
                "linked_networks" to emptyList<Map<String, Any?>>()
            )
        }
        val port1 = freeTcpPort()
        assertTrue(hostMgr1.enableHostMode(port1, InMemoryTokenStorage(), dispatcher, "host-1", parentScope = hostScope, snowId = "SNW-HOST-0001"))
        try {
            val fp1 = hostMgr1.hostState.value.certFingerprint
            // Case B: Standalone + Standalone with pair_device -> FORMED + Head = host-1
            val pinB = hostMgr1.generatePairingPin()
            val stB = connectOverTls(port1, "host-1", fp1, pinB, "pair_device") as PairingState.Paired
            assertEquals("FORMED", stB.networkAction)
            val netFormed = stB.peerNetworkId!!
            assertTrue(AndroidPeerHostManager.isValidCanonicalNetworkId(netFormed))
            assertEquals("host-1", stB.headDeviceId)
            assertTrue(stB.roster.any { (it["device_id"] as? String) == "host-1" })
            repo.recordSuccessfulConnection("127.0.0.1", port1, stB.sessionId, stB.trustTier, peerDeviceId = "host-1", peerSnowId = "SNW-HOST-0001", peerNetworkId = netFormed, peerRelationship = stB.relationship)

            // Case D (Join Network between two distinct existing networks) -> LINKED without overwriting netFormed!
            val hostMgr2 = AndroidPeerHostManager(InMemoryPeerHostCertStorage())
            hostMgr2.setHostModeSettingEnabled(true)
            hostMgr2.hostNetworkMetaProvider = {
                mapOf(
                    "network_id" to "SNW-NET-2222BBBB",
                    "network_name" to "Peer Net B",
                    "approval_policy" to "all_members",
                    "head_device_id" to "host-2",
                    "head_snow_id" to "SNW-HOST-0002",
                    "head_device_name" to "Host Two"
                )
            }
            val port2 = freeTcpPort()
            assertTrue(hostMgr2.enableHostMode(port2, InMemoryTokenStorage(), dispatcher, "host-2", parentScope = hostScope, snowId = "SNW-HOST-0002", networkId = "SNW-NET-2222BBBB"))
            try {
                val pinD = hostMgr2.generatePairingPin()
                val stD = connectOverTls(port2, "host-2", hostMgr2.hostState.value.certFingerprint, pinD, "join_network") as PairingState.Paired
                assertEquals("LINKED", stD.networkAction)
                assertEquals("external_network", stD.relationship)
                assertFalse(stD.networkConflict)
                // Critical invariant: local network ID stays netFormed (never overwritten by SNW-NET-2222BBBB)!
                assertEquals(netFormed, repo.adoptedNetworkId.value)
                assertEquals(listOf("SNW-NET-2222BBBB"), repo.getLinkedFederatedNetworkIds())

                // Case A: pair_device against host-2 (which has network SNW-NET-2222BBBB) -> PAIR_DIRECT, zero conflict!
                val pinA = hostMgr2.generatePairingPin()
                val stA = connectOverTls(port2, "host-2", hostMgr2.hostState.value.certFingerprint, pinA, "pair_device") as PairingState.Paired
                assertEquals("PAIR_DIRECT", stA.networkAction)
                assertEquals("direct_peer", stA.relationship)
                assertFalse(stA.networkConflict)

                // Unlink revokes bilateral link
                val unlinkLatch = CountDownLatch(1)
                repo.unlinkNetwork(netFormed, "SNW-NET-2222BBBB") { _, _ -> unlinkLatch.countDown() }
                assertTrue(unlinkLatch.await(3, TimeUnit.SECONDS))
                assertTrue(repo.getLinkedFederatedNetworkIds().isEmpty())
            } finally {
                hostMgr2.disableHostMode()
            }

            // Head-only policy gate via handleRelayedPairRequest: non-Head host rejects join_network!
            currentPolicy = "head_only"
            currentHeadDev = "other-head-device"
            val pinGate = hostMgr1.generatePairingPin()
            val (gatePayload, gateErr) = hostMgr1.handleRelayedPairRequest(
                mapOf("device_id" to "joiner-3", "device_name" to "Joiner 3", "pin" to pinGate, "pairing_mode" to "join_network")
            )
            assertNull(gatePayload)
            assertEquals(ErrorCode.UNAUTHORIZED, gateErr?.code)
            assertTrue((gateErr?.message ?: "").contains("HEAD_APPROVAL_REQUIRED"))

            // INVALID_PAIRING_MODE guard when attempting pair_device on SNW-NET-*
            val (badModePayload, badModeErr) = hostMgr1.handleRelayedPairRequest(
                mapOf(
                    "device_id" to "joiner-4",
                    "pin" to hostMgr1.generatePairingPin(),
                    "pairing_mode" to "pair_device",
                    "target_network_id" to netFormed
                )
            )
            assertNull(badModePayload)
            assertTrue((badModeErr?.message ?: "").contains("INVALID_PAIRING_MODE"))

            // Deterministic Network Head failover on unpairDevice & transferNetworkHead enforcement
            repo.adoptNetworkId(netFormed)
            repo.persistNetworkMetadata(netFormed, "Lab Net", "host-1", "SNW-HOST-0001", "Host One")
            val selfId = DeviceIdentity.getOrCreate(context).deviceId
            val peerLower = "aaa-failover-peer"
            repo.recordSuccessfulConnection("10.0.0.5", 8767, "s-p1", "peer", peerDeviceName = "Alpha Failover", peerDeviceId = peerLower, peerSnowId = "SNW-ALFA-0001", peerNetworkId = netFormed, peerRelationship = "member")
            // Non-Head transfer attempt fails closed (local device != host-1)
            val failXferLatch = CountDownLatch(1)
            var failOk = true
            repo.transferNetworkHead(netFormed, peerLower) { ok, _ -> failOk = ok; failXferLatch.countDown() }
            assertTrue(failXferLatch.await(3, TimeUnit.SECONDS))
            assertFalse(failOk)

            // When current Head ('host-1') is unpaired -> deterministic Lex-lowest remaining member is elected!
            val hostSaved = repo.savedDevices.value.first { it.deviceId == "host-1" }
            repo.unpairDevice(hostSaved)
            val expectedNewHead = listOf(selfId, peerLower).minBy { it.lowercase() }
            assertEquals(expectedNewHead, repo.getStoredHeadDeviceId(netFormed))

            // Positive transferNetworkHead: when local device is Head, transferring to peerLower succeeds
            repo.persistNetworkMetadata(netFormed, "Lab Net", selfId, "", "Self")
            val okXferLatch = CountDownLatch(1)
            var okXfer = false
            repo.transferNetworkHead(netFormed, peerLower) { ok, _ -> okXfer = ok; okXferLatch.countDown() }
            assertTrue(okXferLatch.await(3, TimeUnit.SECONDS))
            assertTrue(okXfer)
            assertEquals(peerLower, repo.getStoredHeadDeviceId(netFormed))

            // Step1 guard rejects SNW-NET-* when pairing mode is pair_device
            repo.setSelectedPairingMode("pair_device")
            val step1Latch = CountDownLatch(1)
            val step1ResRef = AtomicReference<SnowIdStep1Result>()
            repo.connectSnowIdStep1("SNW-NET-1234ABCD") { res ->
                step1ResRef.set(res)
                step1Latch.countDown()
            }
            assertTrue(step1Latch.await(3, TimeUnit.SECONDS))
            val step1Err = step1ResRef.get() as SnowIdStep1Result.Error
            assertTrue(step1Err.message.contains("INVALID_PAIRING_MODE"))
        } finally {
            hostMgr1.disableHostMode()
            hostScope.cancel()
            scope.cancel()
        }
    }

    @Test
    fun fix3and4_connectSheet2OptionToggleDevicesHeadUiAndVersionCode9() {
        val gradle = resolveModuleFile("build.gradle.kts").readText()
        assertTrue(gradle.contains("versionCode = 10"))
        assertTrue(gradle.contains("versionName = \"7.1.4\""))

        val connectSrc = resolveModuleFile("src/main/java/org/snow/ui/connect/SnowConnectSheet.kt").readText()
        assertTrue(connectSrc.contains("\"Pair Device\""))
        assertTrue(connectSrc.contains("\"Join Network\""))
        assertFalse(connectSrc.contains("\"Pair Only\""))
        assertFalse(connectSrc.contains("\"Invite Peers\""))

        val devicesSrc = resolveModuleFile("src/main/java/org/snow/ui/devices/DevicesScreen.kt").readText()
        assertTrue(devicesSrc.contains("Transfer Head"))
        assertTrue(devicesSrc.contains("\"Unlink\""))
        assertTrue(devicesSrc.contains("\"Active Network\""))
        assertFalse(devicesSrc.contains("All Vote"))
    }
}
