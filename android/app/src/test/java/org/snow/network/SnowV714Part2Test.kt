package org.snow.network

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.SharedPreferences
import android.media.AudioManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import okhttp3.Request
import okhttp3.WebSocket
import okio.ByteString
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.snow.capabilities.AndroidCapabilityDispatcher
import org.snow.capabilities.AppLauncherHandler
import org.snow.capabilities.ClipboardHandler
import org.snow.capabilities.MediaControlHandler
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
import org.snow.ui.SnowUiRepository
import java.io.File
import java.net.ServerSocket
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

@OptIn(ExperimentalCoroutinesApi::class)
class SnowV714Part2Test {

    private class MemPrefs : SharedPreferences {
        private val map = ConcurrentHashMap<String, Any>()
        override fun getAll(): MutableMap<String, *> = HashMap(map)
        override fun getString(key: String?, defValue: String?): String? = (if (key != null) map[key] as? String else null) ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? {
            @Suppress("UNCHECKED_CAST")
            return (if (key != null) map[key] as? Set<String> else null)?.toMutableSet() ?: defValues
        }
        override fun getInt(key: String?, defValue: Int): Int = (if (key != null) map[key] as? Int else null) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (if (key != null) map[key] as? Long else null) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (if (key != null) map[key] as? Float else null) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (if (key != null) map[key] as? Boolean else null) ?: defValue
        override fun contains(key: String?): Boolean = key != null && map.containsKey(key)
        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = mutableMapOf<String, Any>()
            private val removals = mutableSetOf<String>()
            private var clearAll = false
            override fun putString(key: String?, value: String?) = apply {
                if (key != null) {
                    if (value != null) pending[key] = value else removals.add(key)
                }
            }
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply {
                if (key != null) {
                    if (values != null) pending[key] = values.toSet() else removals.add(key)
                }
            }
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) removals.add(key) }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean { apply(); return true }
            override fun apply() {
                if (clearAll) map.clear()
                removals.forEach { map.remove(it) }
                map.putAll(pending)
            }
        }
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    }

    private lateinit var tempDir: File
    private lateinit var context: Context
    private lateinit var mainExecutor: ExecutorService
    private val prefsByName = mutableMapOf<String, MemPrefs>()
    private val startedActivities = CopyOnWriteArrayList<Intent>()
    private val nextTestGen = AtomicLong(100L)

    private fun resetRepoSingleton() {
        val f = SnowUiRepository::class.java.getDeclaredField("instance")
        f.isAccessible = true
        val prev = f.get(null) as? SnowUiRepository
        try {
            prev?.unbindService()
            prev?.cancelBackgroundJobsForReset()
        } catch (_: Throwable) {}
        f.set(null, null)
        val lf = SnowUiRepository::class.java.getDeclaredField("lastCreatedInstance")
        lf.isAccessible = true
        (lf.get(null) as? SnowUiRepository)?.cancelBackgroundJobsForReset()
        lf.set(null, null)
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

    private fun attachMockSocketTransport(
        wsClient: SnowWebSocketClient,
        responder: (action: String, data: Map<String, Any?>) -> Map<String, Any?>
    ) {
        val gen = nextTestGen.incrementAndGet()
        val listener = wsClient.createListenerForTest(gen)
        val fakeWs = object : WebSocket {
            override fun request(): Request = Request.Builder().url("wss://127.0.0.1:8765").build()
            override fun queueSize(): Long = 0L
            override fun send(text: String): Boolean {
                val reqMsg = JsonSerialization.fromJson(text)
                val reqAction = (reqMsg.payload?.get("action") as? String).orEmpty()
                @Suppress("UNCHECKED_CAST")
                val reqData = (reqMsg.payload?.get("data") as? Map<String, Any?>) ?: emptyMap()
                val replyPayload = responder(reqAction, reqData)
                val respMsg = SnowMessage.createResponse(reqMsg.id, replyPayload)
                listener.onMessage(this, JsonSerialization.toJson(respMsg))
                return true
            }
            override fun send(bytes: ByteString): Boolean = true
            override fun close(code: Int, reason: String?): Boolean = true
            override fun cancel() {}
        }
        wsClient.attachSocketForTest(fakeWs, gen)
    }

    @Before
    fun setUp() {
        mainExecutor = Executors.newSingleThreadExecutor()
        Dispatchers.setMain(mainExecutor.asCoroutineDispatcher())
        resetRepoSingleton()
        prefsByName.clear()
        startedActivities.clear()
        ClipboardHandler.isAppInForeground = true
        tempDir = File(System.getProperty("java.io.tmpdir"), "snow_v714_part2_${UUID.randomUUID()}").apply { mkdirs() }
        context = object : ContextWrapper(null) {
            override fun getApplicationContext(): Context = this
            override fun getFilesDir(): File = tempDir
            override fun getCacheDir(): File = tempDir
            override fun getPackageName(): String = "org.snow"
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences =
                prefsByName.getOrPut(name ?: "default") { MemPrefs() }
            override fun startForegroundService(service: Intent?): ComponentName? = null
            override fun startService(service: Intent?): ComponentName? = null
            override fun startActivity(intent: Intent?) {
                if (intent != null) startedActivities.add(intent)
            }
        }
    }

    @After
    fun tearDown() {
        ClipboardHandler.isAppInForeground = true
        resetRepoSingleton()
        Dispatchers.resetMain()
        mainExecutor.shutdownNow()
        tempDir.deleteRecursively()
    }

    private fun createTestableService(
        repo: SnowUiRepository,
        tokenStore: InMemoryTokenStorage,
        peerHostTokenStore: InMemoryTokenStorage,
        certPinStore: InMemoryCertPinStorage
    ): SnowForegroundService {
        val svc = SnowForegroundService()
        svc.baseContextOverrideForTest = context
        svc.relayTokenStorageOverrideForTest = tokenStore
        svc.peerHostTokenStorageOverrideForTest = peerHostTokenStore
        svc.certPinStorageOverrideForTest = certPinStore
        svc.peerHostCertStorageOverrideForTest = InMemoryPeerHostCertStorage()
        svc.peerHostPortOverrideForTest = freeTcpPort()
        svc.peerMediaPortOverrideForTest = freeTcpPort()
        svc.deviceKeyIdentityOverrideForTest = DeviceKeyIdentity.generate()
        repo.tokenStorageOverrideForTest = tokenStore
        repo.peerHostTokenStorageOverrideForTest = peerHostTokenStore
        repo.certPinStorageOverrideForTest = certPinStore
        repo.peerHostCertStorageOverrideForTest = svc.peerHostCertStorageOverrideForTest
        repo.bindService(svc)
        return svc
    }

    @Test
    fun fix0_mainActivityOnResumeInvokesRelayForwarderReconnect() {
        val mainActivitySrc = resolveModuleFile("src/main/java/org/snow/ui/MainActivity.kt").readText()
        assertTrue(
            "MainActivity.onResume must nudge androidRemoteMcpController.relayForwarder.ensureConnectedOnNetworkAvailable()",
            mainActivitySrc.contains("service?.androidRemoteMcpController?.relayForwarder?.ensureConnectedOnNetworkAvailable()")
        )
    }

    @Test
    fun fix1_symmetricB2CMultiPeerPoolPreservesPcAAndMutualCredentialsAndStageDownload() = runBlocking {
        val localIdentity = DeviceIdentity.getOrCreate(context)
        val tokenStore = InMemoryTokenStorage()
        val peerHostTokenStore = InMemoryTokenStorage()
        val certPinStore = InMemoryCertPinStorage()
        val repo = SnowUiRepository.getInstance(context)
        val svc = createTestableService(repo, tokenStore, peerHostTokenStore, certPinStore)

        try {
            // 1. Auto-start peerHostManager when a phone peer is recorded (preserving active pairing credentials)
            repo.recordSuccessfulConnection(
                host = "192.168.1.33",
                port = AndroidPeerHostManager.DEFAULT_HOST_PORT,
                sessionId = "sess-c-init",
                tier = "owner",
                peerDeviceName = "Phone C",
                peerDeviceType = "phone",
                peerDeviceId = "phone-c",
                peerSnowId = "SNW-CCCC-3333",
                peerTransferPort = 8769
            )
            assertTrue(
                "peerHostManager must auto-start whenever a phone peer is paired/saved",
                svc.peerHostManager.isHostModeActive()
            )
            assertTrue(svc.peerHostManager.activeMediaPort > 0)

            // 2. Authenticate PC A on primary client
            val pcId = "pc-a"
            val pcToken = "tok-pc-a-secret"
            tokenStore.saveTokenForDevice(pcId, pcToken)
            certPinStore.pinFingerprintForDevice(pcId, "A".repeat(64))
            repo.recordSuccessfulConnection(
                host = "10.0.0.10",
                port = 8765,
                sessionId = "sess-pc-a",
                tier = "owner",
                peerDeviceName = "Laptop A",
                peerDeviceType = "pc",
                peerDeviceId = pcId,
                peerSnowId = "SNW-AAAA-1111",
                peerTransferPort = 8766
            )
            val actionsSeenOnPcA = CopyOnWriteArrayList<String>()
            attachMockSocketTransport(svc.client) { action, _ ->
                actionsSeenOnPcA.add(action)
                mapOf("status" to "success", "host" to "pc-a", "apps" to emptyList<Any>())
            }
            svc.client.setAuthenticated(
                sessionId = "sess-pc-a",
                trustTier = "owner",
                peerDeviceName = "Laptop A",
                peerDeviceType = "pc",
                peerDeviceId = pcId,
                peerSnowId = "SNW-AAAA-1111",
                permissionProfile = "full_control",
                peerNetworkId = null
            )

            // 3. Connect/authenticate Phone C via independent multi-peer pool WITHOUT dropping PC A
            val phoneCToken = "tok-phone-c-secret"
            val phoneCFp = "C".repeat(64)
            repo.persistMutualPeerCredentials(
                peerDeviceId = "phone-c",
                authToken = phoneCToken,
                certFingerprint = phoneCFp,
                peerSnowId = "SNW-CCCC-3333"
            )
            assertEquals(phoneCToken, tokenStore.getTokenForDevice("phone-c"))
            assertEquals(phoneCToken, peerHostTokenStore.getTokenForDevice("phone-c"))
            assertEquals(phoneCFp, certPinStore.getPinnedFingerprintForDevice("phone-c")?.replace(":", ""))
            assertEquals(pcToken, repo.resolveTransferTokenForDevice("pc-a"))
            assertEquals(phoneCToken, repo.resolveTransferTokenForDevice("phone-c"))

            val pooledPhoneC = svc.getOrCreatePeerClient("phone-c")
            val actionsSeenOnPhoneC = CopyOnWriteArrayList<String>()
            attachMockSocketTransport(pooledPhoneC) { action, _ ->
                actionsSeenOnPhoneC.add(action)
                mapOf("status" to "success", "host" to "phone-c", "apps" to emptyList<Any>())
            }
            pooledPhoneC.setAuthenticated(
                sessionId = "sess-phone-c",
                trustTier = "owner",
                peerDeviceName = "Phone C",
                peerDeviceType = "phone",
                peerDeviceId = "phone-c",
                peerSnowId = "SNW-CCCC-3333",
                permissionProfile = "full_control",
                peerNetworkId = null
            )

            repo.refreshUnifiedConnectedPeers()
            assertEquals(ConnectionState.CONNECTED, svc.client.connectionState.value)
            assertTrue(svc.client.authState.value is AuthState.Authenticated)
            assertNotNull(svc.getConnectedPeerClient("phone-c"))
            assertTrue(repo.connectedPeerSessions.value.containsKey(pcId))
            assertTrue(repo.connectedPeerSessions.value.containsKey("phone-c"))

            // 4. Strict peer routing: action to phone-c hits pooled client; offline phone-z does NOT hit PC A's socket
            val listAppsLatch = CountDownLatch(1)
            repo.listPeerApps(targetDeviceId = "phone-c") { _, _ -> listAppsLatch.countDown() }
            assertTrue(listAppsLatch.await(3, TimeUnit.SECONDS))
            assertTrue("Phone C action must use Phone C's pooled socket", actionsSeenOnPhoneC.contains("list_apps"))
            assertFalse("Phone C action must NOT touch PC A's primary socket", actionsSeenOnPcA.contains("list_apps"))

            // Unrelated offline target must fail cleanly without hitting PC A
            val offlineLatch = CountDownLatch(1)
            var offlineErr: String? = null
            repo.launchPeerApp(target = "com.example.missing", targetDeviceId = "phone-z") { ok, err ->
                assertFalse(ok)
                offlineErr = err
                offlineLatch.countDown()
            }
            assertTrue(offlineLatch.await(3, TimeUnit.SECONDS))
            assertNotNull(offlineErr)
            assertFalse(actionsSeenOnPcA.contains("desktop_app_launch"))
            assertFalse(actionsSeenOnPcA.contains("launch_app"))

            // 5. Bidirectional stageDownloadHandler wired on capabilityDispatcher
            val sharedDir = File(tempDir, "shared_docs").apply { mkdirs() }
            val stagedDownloadSrc = File(sharedDir, "hello_b2c.txt").apply { writeText("bidirectional-payload-v714") }
            svc.capabilityDispatcher.fileHandler.allFilesAccessProvider = { true }
            svc.capabilityDispatcher.fileHandler.storageRootDirProvider = { sharedDir }
            val (stageRes, stageErr) = svc.capabilityDispatcher.dispatch(
                action = "desktop_file_stage_download",
                data = mapOf(
                    "path" to "hello_b2c.txt",
                    "principal" to "OWNER_MANUAL",
                    "relay_source_id" to "phone-c"
                ),
                serverHost = "127.0.0.1",
                defaultTransferPort = svc.peerHostManager.activeMediaPort
            )
            assertNull("stageDownloadHandler should succeed without error: $stageErr", stageErr)
            val stageData = (stageRes?.get("data") as? Map<*, *>) ?: stageRes
            val txId = stageData?.get("transfer_id")?.toString().orEmpty()
            val mediaPort = (stageData?.get("transfer_port") as? Number)?.toInt() ?: 0
            assertTrue("Staged transfer_id must be non-blank", txId.isNotBlank())
            assertTrue("Staged port must be active peer media port", mediaPort > 0)

            // 6. Per-peer FileTransferClient token + cert pin isolation when downloading from Phone C while primary is PC A
            val peerCStorageCert = InMemoryPeerHostCertStorage()
            val peerCCert = AndroidSelfSignedCertGenerator.loadOrCreate(peerCStorageCert)
            val peerCMediaHttps = AndroidPeerMediaServer(
                requestedPort = freeTcpPort(),
                sslContext = peerCCert.sslContext,
                tokenStorage = InMemoryTokenStorage().apply { saveTokenForDevice(localIdentity.deviceId, phoneCToken) },
                activeProfileProvider = { "full_control" },
                storageRootDir = File(tempDir, "peer_c_media2").apply { mkdirs() }
            )
            assertTrue(peerCMediaHttps.start())
            try {
                certPinStore.pinFingerprintForDevice("phone-c", peerCCert.fingerprint)
                val reg = peerCMediaHttps.registerDownloadTransfer(
                    deviceId = localIdentity.deviceId,
                    file = stagedDownloadSrc,
                    sha256 = FileTransferClient.computeSha256(stagedDownloadSrc),
                    fileSize = stagedDownloadSrc.length()
                )
                val transferClient = svc.transferClient
                assertEquals(phoneCToken, transferClient.getAuthToken("127.0.0.1", targetDeviceId = "phone-c"))
                assertEquals(pcToken, transferClient.getAuthToken("10.0.0.10", targetDeviceId = "pc-a"))
                val dlOut = File(tempDir, "downloaded_from_c.txt")
                val dlRes = transferClient.downloadFile(
                    serverHost = "127.0.0.1",
                    transferPort = peerCMediaHttps.boundPort,
                    transferId = reg.transferId,
                    destinationFile = dlOut,
                    expectedSha256 = reg.sha256,
                    resume = false,
                    targetDeviceId = "phone-c"
                )
                assertTrue("Download from Phone C failed: $dlRes", dlRes is FileTransferClient.TransferResult.Success)
                assertEquals("bidirectional-payload-v714", dlOut.readText())
            } finally {
                peerCMediaHttps.stop()
            }

            // 7. Unpairing Phone C disconnects Phone C pool only and preserves PC A
            val phoneCSaved = repo.savedDevices.value.first { it.deviceId == "phone-c" }
            repo.unpairDevice(phoneCSaved)
            assertNull(svc.getPeerClient("phone-c"))
            assertEquals(ConnectionState.CONNECTED, svc.client.connectionState.value)
            assertEquals(pcToken, tokenStore.getTokenForDevice(pcId))
        } finally {
            repo.unbindService()
            svc.peerHostManager.disableHostMode()
            svc.client.disconnect()
            svc.client.teardown()
            svc.disconnectPeerClient("phone-c")
        }
    }

    @Test
    fun fix2_clipboardPreWriteDedupZeroEchoLoopAndImagePreviewsAndStageOnly() = runBlocking {
        val tokenStore = InMemoryTokenStorage()
        val peerHostTokenStore = InMemoryTokenStorage()
        val certPinStore = InMemoryCertPinStorage()
        val repo = SnowUiRepository.getInstance(context)
        val svc = createTestableService(repo, tokenStore, peerHostTokenStore, certPinStore)

        try {
            // Pre-write dedup ordering check for TEXT
            var dupAlreadyRecordedBeforeWrite = false
            var eventSeenAlreadyBeforeWrite = false
            val clipOverride = ClipboardHandler(
                context = context,
                textClipSetterOverride = { text ->
                    dupAlreadyRecordedBeforeWrite = repo.isDuplicateClipboard(text)
                    eventSeenAlreadyBeforeWrite = repo.isClipboardEventSeen("ev-text-pre", "phone-c")
                }
            )
            val dispatcher = AndroidCapabilityDispatcher(
                context = context,
                transferClientProvider = { svc.transferClient }
            )
            val forwardedPayloads = CopyOnWriteArrayList<Pair<String, Map<String, Any?>>>()
            repo.clipboardPeerActionSenderForTest = { targetId, _, payload ->
                forwardedPayloads.add(targetId to payload)
                mapOf("status" to "success") to null
            }

            // Set up connected peers B<->A and B<->C
            attachMockSocketTransport(svc.client) { _, _ -> mapOf("status" to "success") }
            svc.client.setAuthenticated("s-a", "owner", "Laptop A", "pc", "pc-a", "SNW-AAAA-1111", "full_control", null)
            repo.recordSuccessfulConnection("10.0.0.10", 8765, "s-a", "owner", "Laptop A", "pc", "pc-a", "SNW-AAAA-1111", "full_control")
            val poolC = svc.getOrCreatePeerClient("phone-c")
            attachMockSocketTransport(poolC) { _, _ -> mapOf("status" to "success") }
            poolC.setAuthenticated("s-c", "owner", "Phone C", "phone", "phone-c", "SNW-CCCC-3333", "full_control", null)
            repo.refreshUnifiedConnectedPeers()
            delay(100)

            val (pushRes, pushErr) = dispatcher.handleIncomingClipboardPush(
                data = mapOf(
                    "type" to "text",
                    "text" to "no-echo-v714",
                    "origin_device_id" to "phone-c",
                    "event_id" to "ev-text-pre",
                    "peer_device_id" to "phone-c"
                ),
                serverHost = "127.0.0.1",
                defaultTransferPort = 8769,
                transferClient = svc.transferClient,
                repoOverride = repo,
                clipboardHandlerOverride = clipOverride
            )
            assertNull(pushErr)
            assertEquals("success", pushRes?.get("status"))
            assertTrue("Text dedup MUST be recorded BEFORE system clipboard write", dupAlreadyRecordedBeforeWrite)
            assertTrue("Event ID MUST be marked seen BEFORE system clipboard write", eventSeenAlreadyBeforeWrite)

            delay(200)
            assertTrue(forwardedPayloads.any { it.first == "pc-a" && it.second["event_id"] == "ev-text-pre" && it.second["origin_device_id"] == "phone-c" })
            assertFalse(forwardedPayloads.any { it.first == "phone-c" })

            // Echo back from pc-a with same (phone-c, ev-text-pre) must be ignored completely
            val countBeforeEcho = forwardedPayloads.size
            val (echoRes, echoErr) = dispatcher.handleIncomingClipboardPush(
                data = mapOf(
                    "type" to "text",
                    "text" to "no-echo-v714",
                    "origin_device_id" to "phone-c",
                    "event_id" to "ev-text-pre",
                    "peer_device_id" to "pc-a"
                ),
                serverHost = "10.0.0.10",
                defaultTransferPort = 8766,
                transferClient = svc.transferClient,
                repoOverride = repo,
                clipboardHandlerOverride = clipOverride
            )
            assertNull(echoErr)
            assertEquals(true, echoRes?.get("ignored_duplicate"))
            delay(100)
            assertEquals(countBeforeEcho, forwardedPayloads.size)

            // Instant sync OFF prevents forwarding inside onInboundPeerClipboardEvent & clears pending retries
            repo.toggleInstantClipboardSync(false)
            delay(50)
            val beforeSyncOffCount = forwardedPayloads.size
            repo.onInboundPeerClipboardEvent(
                callerDeviceId = "phone-c",
                action = "clipboard_push",
                data = mapOf(
                    "type" to "text",
                    "text" to "blocked-when-sync-off",
                    "origin_device_id" to "phone-c",
                    "event_id" to "ev-sync-off"
                )
            )
            delay(120)
            assertEquals(
                "When instant sync is OFF, inbound clipboard must not forward to other peers: $forwardedPayloads",
                beforeSyncOffCount,
                forwardedPayloads.size
            )
            repo.toggleInstantClipboardSync(true)

            // Image push: dedup BEFORE setPrimaryClip + local preview cache + DTO + _clipboardThumbnailVersion + stage_only=true
            val peerCToken = "tok-clip-img-c"
            val peerCCert = AndroidSelfSignedCertGenerator.loadOrCreate(InMemoryPeerHostCertStorage())
            tokenStore.saveTokenForDevice("phone-c", peerCToken)
            certPinStore.pinFingerprintForDevice("phone-c", peerCCert.fingerprint)
            val localId = DeviceIdentity.getOrCreate(context).deviceId
            val imgFile = File(tempDir, "source_preview.png").apply { writeBytes(byteArrayOf(137.toByte(), 80, 78, 71, 1, 2, 3, 4)) }
            val imgSha = FileTransferClient.computeSha256(imgFile)
            val mediaSrv = AndroidPeerMediaServer(
                requestedPort = freeTcpPort(),
                sslContext = peerCCert.sslContext,
                tokenStorage = InMemoryTokenStorage().apply { saveTokenForDevice(localId, peerCToken) },
                activeProfileProvider = { "full_control" },
                storageRootDir = File(tempDir, "clip_media").apply { mkdirs() }
            )
            assertTrue(mediaSrv.start())
            try {
                val reg = mediaSrv.registerDownloadTransfer(deviceId = localId, file = imgFile, sha256 = imgSha, fileSize = imgFile.length())
                val thumbVerBefore = repo.clipboardThumbnailVersion.value
                var imgDedupBeforeClipWrite = false
                var imgEventSeenBeforeClipWrite = false
                val (imgRes, imgErr) = dispatcher.handleIncomingClipboardPush(
                    data = mapOf(
                        "type" to "image",
                        "item_id" to "ev-img-1",
                        "transfer_id" to reg.transferId,
                        "sha256" to imgSha,
                        "transfer_port" to mediaSrv.boundPort,
                        "origin_device_id" to "phone-c",
                        "event_id" to "ev-img-1",
                        "peer_device_id" to "phone-c"
                    ),
                    serverHost = "127.0.0.1",
                    defaultTransferPort = mediaSrv.boundPort,
                    transferClient = svc.transferClient,
                    repoOverride = repo,
                    imageClipApplierOverride = { _, _ ->
                        imgDedupBeforeClipWrite = repo.isDuplicateImageClipboard(imgSha, null)
                        imgEventSeenBeforeClipWrite = repo.isClipboardEventSeen("ev-img-1", "phone-c")
                    }
                )
                assertNull("Image push failed: $imgErr", imgErr)
                assertEquals("success", imgRes?.get("status"))
                assertTrue("Image SHA256 dedup MUST be recorded BEFORE clip write", imgDedupBeforeClipWrite)
                assertTrue("Image event_id MUST be marked seen BEFORE clip write", imgEventSeenBeforeClipWrite)
                assertTrue("Thumbnail version must increment on received clipboard image", repo.clipboardThumbnailVersion.value > thumbVerBefore)

                val cacheDir = ClipboardHandler.getClipboardCacheDir(context)
                val cached = repo.findCachedClipboardImageFile(cacheDir, "ev-img-1")
                assertNotNull(
                    "Received clipboard image must be cached (cacheDir=${cacheDir.absolutePath}, files=${cacheDir.listFiles()?.map { it.name to it.length() }}, dto=${repo.clipboardBufferItems.value.map { it.itemId to it.type }})",
                    cached
                )
                assertTrue(repo.clipboardBufferItems.value.any { it.itemId == "ev-img-1" && it.type == "image" })

                // Verify peerHostManager handles clipboard_buffer_apply(stage_only = true)
                svc.startPeerHost(preserveActivePairingCredentials = true)
                svc.peerHostManager.clipboardBufferListProvider = { limit -> repo.exportClipboardBufferMaps(limit) }
                svc.peerHostManager.clipboardImageFileLookupProvider = { itemId, _ ->
                    repo.findCachedClipboardImageFile(ClipboardHandler.getClipboardCacheDir(context), itemId)
                }
                val (stageClipRes, stageClipErr) = svc.peerHostManager.handleRelayedControlAction(
                    sourceId = "phone-c",
                    action = "clipboard_buffer_apply",
                    data = mapOf("item_id" to "ev-img-1", "stage_only" to true),
                    dispatcher = dispatcher
                )
                assertNull("clipboard_buffer_apply(stage_only=true) failed: $stageClipErr", stageClipErr)
                assertEquals(true, stageClipRes?.get("staged"))
                assertTrue((stageClipRes?.get("transfer_id") as? String)?.isNotBlank() == true)
                assertEquals(svc.peerHostManager.activeMediaPort, (stageClipRes?.get("transfer_port") as? Number)?.toInt())
            } finally {
                mediaSrv.stop()
            }
        } finally {
            repo.unbindService()
            svc.peerHostManager.disableHostMode()
            svc.client.disconnect()
            svc.client.teardown()
            svc.disconnectPeerClient("phone-c")
        }
    }

    @Test
    fun fix3_honestBackgroundAppLaunchAndBackgroundVolumeFlagsZero() = runBlocking {
        // 1. AppLauncherHandler background fallback vs overlay launch
        val launcher = AppLauncherHandler(context).apply {
            launchIntentResolverOverride = { pkg -> Intent(Intent.ACTION_MAIN).apply { setPackage(pkg) } }
            canPostNotificationsOverride = { true }
        }
        val postedNotifs = CopyOnWriteArrayList<Pair<String, String>>()
        launcher.notificationPosterOverride = { title, content, _, _ ->
            postedNotifs.add(title to content)
            true
        }

        ClipboardHandler.isAppInForeground = false

        // 1a. No overlay permission -> must NOT claim direct launch; falls back to tap-to-open notification
        launcher.canDrawOverlaysOverride = { false }
        val bgNoOverlay = launcher.launchApp("com.google.android.calculator")
        assertEquals(true, bgNoOverlay["success"])
        assertEquals("NOTIFICATION_TAP_REQUIRED", bgNoOverlay["delivery_mode"])
        assertEquals(true, bgNoOverlay["requires_user_tap"])
        assertTrue(startedActivities.isEmpty())
        assertEquals(1, postedNotifs.size)

        // 1b. Overlay permission granted and startActivity succeeds -> DIRECT_BACKGROUND_OVERLAY
        launcher.canDrawOverlaysOverride = { true }
        val bgOverlay = launcher.launchApp("com.google.android.calculator")
        assertEquals(true, bgOverlay["success"])
        assertEquals("DIRECT_BACKGROUND_OVERLAY", bgOverlay["delivery_mode"])
        assertEquals(false, bgOverlay["requires_user_tap"])
        assertEquals(1, startedActivities.size)

        // 1c. Overlay permission granted but OEM throws SecurityException -> cleanly falls back to NOTIFICATION_TAP_REQUIRED
        val throwingContext = object : ContextWrapper(context) {
            override fun startActivity(intent: Intent?) {
                throw SecurityException("OEM background start blocked")
            }
        }
        val throwingLauncher = AppLauncherHandler(throwingContext).apply {
            launchIntentResolverOverride = { pkg -> Intent(Intent.ACTION_MAIN).apply { setPackage(pkg) } }
            canDrawOverlaysOverride = { true }
            canPostNotificationsOverride = { true }
            notificationPosterOverride = { title, content, _, _ ->
                postedNotifs.add(title to content)
                true
            }
        }
        val bgThrown = throwingLauncher.launchApp("com.google.android.calculator")
        assertEquals(true, bgThrown["success"])
        assertEquals("NOTIFICATION_TAP_REQUIRED", bgThrown["delivery_mode"])
        assertEquals(true, bgThrown["requires_user_tap"])
        assertEquals(2, postedNotifs.size)

        // 1d. Repository launchPeerApp reports honest "Tap notification on phone to open <app>" message
        val repo = SnowUiRepository.getInstance(context)
        val tokenStore = InMemoryTokenStorage()
        val peerTokenStore = InMemoryTokenStorage()
        val certPinStore = InMemoryCertPinStorage()
        val svc = createTestableService(repo, tokenStore, peerTokenStore, certPinStore)
        try {
            val poolC = svc.getOrCreatePeerClient("phone-c")
            attachMockSocketTransport(poolC) { action, _ ->
                assertEquals("launch_app", action)
                mapOf(
                    "status" to "success",
                    "delivery_mode" to "NOTIFICATION_TAP_REQUIRED",
                    "requires_user_tap" to true,
                    "app_name" to "Calculator"
                )
            }
            poolC.setAuthenticated("s-c", "owner", "Phone C", "phone", "phone-c", "SNW-CCCC-3333", "full_control", null)
            repo.recordSuccessfulConnection("192.168.1.40", 8767, "s-c", "owner", "Phone C", "phone", "phone-c", "SNW-CCCC-3333", "full_control")
            repo.refreshUnifiedConnectedPeers()

            val launchLatch = CountDownLatch(1)
            var launchOk = false
            var launchMsg: String? = null
            repo.launchPeerApp("com.google.android.calculator", "phone-c") { ok, msg ->
                launchOk = ok
                launchMsg = msg
                launchLatch.countDown()
            }
            assertTrue(launchLatch.await(3, TimeUnit.SECONDS))
            assertTrue(launchOk)
            assertEquals("Tap notification on phone to open Calculator", launchMsg)
        } finally {
            repo.unbindService()
            svc.peerHostManager.disableHostMode()
            svc.client.teardown()
            svc.disconnectPeerClient("phone-c")
        }

        // 2. MediaControlHandler & dispatcher resolve AudioManager from applicationContext and use flags=0 when backgrounded
        var usedAppCtxForAudio = false
        val appCtxSpy = object : ContextWrapper(context) {
            override fun getSystemService(name: String): Any? {
                if (name == Context.AUDIO_SERVICE) usedAppCtxForAudio = true
                return null
            }
        }
        val activityLikeCtx = object : ContextWrapper(context) {
            override fun getApplicationContext(): Context = appCtxSpy
            override fun getSystemService(name: String): Any? = null
        }
        val mediaHandler = MediaControlHandler(activityLikeCtx)
        ClipboardHandler.isAppInForeground = false
        assertEquals(0, mediaHandler.resolveUiFlags())
        mediaHandler.resolveAudioManager()
        assertTrue("MediaControlHandler must resolve AudioManager from applicationContext", usedAppCtxForAudio)

        ClipboardHandler.isAppInForeground = true
        assertEquals(AudioManager.FLAG_SHOW_UI, mediaHandler.resolveUiFlags())

        val dispatcherSrc = resolveModuleFile("src/main/java/org/snow/capabilities/AndroidCapabilityDispatcher.kt").readText()
        assertTrue(dispatcherSrc.contains("val uiFlags = if (ClipboardHandler.isAppInForeground) AudioManager.FLAG_SHOW_UI else 0"))
        assertTrue(dispatcherSrc.contains("context.applicationContext ?: context"))
    }

    @Test
    fun fix4_unifiedSingleHeadActiveNetworkAndMonotonicHeadTransfer() = runBlocking {
        // 1. UI & source verification: Single Active Network card, no voting/policy clutter
        val devicesSrc = resolveModuleFile("src/main/java/org/snow/ui/devices/DevicesScreen.kt").readText()
        val snowAppSrc = resolveModuleFile("src/main/java/org/snow/ui/SnowApp.kt").readText()
        assertTrue(devicesSrc.contains("\"Active Network\""))
        assertTrue(devicesSrc.contains("\"Transfer Head\""))
        assertTrue(devicesSrc.contains("\"Linked Networks\""))
        assertTrue(devicesSrc.contains("\"Unlink\""))
        assertFalse(devicesSrc.contains("All Vote"))
        assertFalse(devicesSrc.contains("All Members Vote"))
        assertFalse(devicesSrc.contains("Owner Only"))
        assertFalse(devicesSrc.contains("onUpdateNetworkPolicy"))
        assertFalse(devicesSrc.contains("onProposeNetworkMember"))
        assertFalse(snowAppSrc.contains("onUpdateNetworkPolicy"))
        assertFalse(snowAppSrc.contains("onProposeNetworkMember"))
        assertFalse(snowAppSrc.contains("onVoteMembershipProposal"))

        val tokenStore = InMemoryTokenStorage()
        val peerTokenStore = InMemoryTokenStorage()
        val certPinStore = InMemoryCertPinStorage()
        val repo = SnowUiRepository.getInstance(context)
        val svc = createTestableService(repo, tokenStore, peerTokenStore, certPinStore)

        try {
            val netId = "SNW-NET-1234ABCD"
            repo.adoptNetworkId(netId)
            repo.recordSuccessfulConnection(
                host = "192.168.1.50",
                port = 8767,
                sessionId = "s-c",
                tier = "owner",
                peerDeviceName = "Phone C",
                peerDeviceType = "phone",
                peerDeviceId = "phone-c",
                peerSnowId = "SNW-CCCC-3333",
                peerNetworkId = netId,
                peerRelationship = "member"
            )
            repo.recordSuccessfulConnection(
                host = "192.168.1.51",
                port = 8765,
                sessionId = "s-a",
                tier = "owner",
                peerDeviceName = "PC A",
                peerDeviceType = "pc",
                peerDeviceId = "pc-a",
                peerSnowId = "SNW-AAAA-1111",
                peerNetworkId = netId,
                peerRelationship = "member"
            )

            // Make local device the initial Network Head
            repo.persistNetworkMetadata(
                networkId = netId,
                networkName = "Home Mesh",
                headDeviceId = repo.identity.deviceId,
                headDeviceName = repo.identity.deviceName
            )
            repo.syncNetworksStateFromLocalData()

            // Set up active sockets to track wire requests
            val sentWireActions = CopyOnWriteArrayList<Pair<String, Map<String, Any?>>>()
            var fakeNetworksListHead = repo.identity.deviceId
            attachMockSocketTransport(svc.client) { action, data ->
                if (action == "networks_list") {
                    mapOf(
                        "networks" to listOf(
                            mapOf(
                                "network_id" to netId,
                                "network_name" to "Home Mesh",
                                "head_device_id" to fakeNetworksListHead,
                                "head_device_name" to if (fakeNetworksListHead == repo.identity.deviceId) repo.identity.deviceName else "PC A"
                            )
                        )
                    )
                } else {
                    sentWireActions.add("pc-a:$action" to data)
                    mapOf("status" to "success")
                }
            }
            svc.client.setAuthenticated("s-a", "owner", "PC A", "pc", "pc-a", "SNW-AAAA-1111", "full_control", netId)

            val poolC = svc.getOrCreatePeerClient("phone-c")
            attachMockSocketTransport(poolC) { action, data ->
                sentWireActions.add("phone-c:$action" to data)
                mapOf("status" to "success")
            }
            poolC.setAuthenticated("s-c", "owner", "Phone C", "phone", "phone-c", "SNW-CCCC-3333", "full_control", netId)
            repo.refreshUnifiedConnectedPeers()

            // Legacy policy update & proposal list must NOT send network_policy_update / network_proposals_list
            val polLatch = CountDownLatch(1)
            repo.setNetworkApprovalPolicy(netId, "all_members") { ok, _ ->
                assertTrue(ok)
                polLatch.countDown()
            }
            assertTrue(polLatch.await(2, TimeUnit.SECONDS))
            repo.refreshNetworksAndProposals()
            delay(150)
            assertFalse("Must NOT send legacy network_policy_update", sentWireActions.any { it.first.endsWith("network_policy_update") })
            assertFalse("Must NOT send legacy network_proposals_list", sentWireActions.any { it.first.endsWith("network_proposals_list") })
            assertTrue(repo.pendingMembershipProposals.value.isEmpty())

            // Transfer Head to Phone C -> broadcasts immediately to all members with incremented head_epoch
            sentWireActions.clear()
            val xferLatch = CountDownLatch(1)
            var xferOk = false
            repo.transferNetworkHead(netId, "phone-c") { ok, _ ->
                xferOk = ok
                xferLatch.countDown()
            }
            assertTrue(xferLatch.await(3, TimeUnit.SECONDS))
            assertTrue(xferOk)
            delay(150)
            assertEquals("phone-c", repo.getStoredHeadDeviceId(netId))
            assertEquals(1L, repo.getStoredHeadEpoch(netId))
            assertTrue(sentWireActions.any { it.first == "phone-c:network_head_transfer" && (it.second["head_epoch"] as? Number)?.toLong() == 1L })
            assertTrue(sentWireActions.any { it.first == "pc-a:network_head_transfer" && (it.second["head_epoch"] as? Number)?.toLong() == 1L })

            // Reconnect / stale roster sync proposing old Head (no epoch or epoch 0) MUST NEVER revert Head
            repo.handleInboundNetworkControlAction(
                callerDeviceId = "pc-a",
                action = "network_roster_sync",
                data = mapOf(
                    "network_id" to netId,
                    "network_name" to "Home Mesh",
                    "head_device_id" to "pc-a",
                    "head_device_name" to "PC A",
                    "head_epoch" to 0L
                )
            )
            assertEquals("Stale roster sync must NEVER revert Head!", "phone-c", repo.getStoredHeadDeviceId(netId))

            // Unauthorized non-Head member attempting network_head_transfer with higher head_epoch MUST be rejected (UNAUTHORIZED)
            val (_, errSpoofHead) = repo.handleInboundNetworkControlAction(
                callerDeviceId = "pc-a",
                action = "network_head_transfer",
                data = mapOf(
                    "network_id" to netId,
                    "new_head_device_id" to "pc-a",
                    "head_epoch" to (repo.getStoredHeadEpoch(netId) + 10L)
                )
            )
            assertNotNull("Non-Head network_head_transfer with higher epoch must fail", errSpoofHead)
            assertEquals(org.snow.protocol.ErrorCode.UNAUTHORIZED, errSpoofHead?.code)
            assertEquals("phone-c", repo.getStoredHeadDeviceId(netId))

            // Stale networks_list reply from peer on reconnect must ALSO NEVER revert Head
            fakeNetworksListHead = "pc-a"
            repo.refreshNetworksAndProposals()
            delay(150)
            assertEquals("Stale networks_list on reconnect must NEVER revert Head!", "phone-c", repo.getStoredHeadDeviceId(netId))
            assertEquals("phone-c", repo.networksState.value.firstOrNull { it.networkId == netId }?.headDeviceId)
        } finally {
            repo.unbindService()
            svc.peerHostManager.disableHostMode()
            svc.client.disconnect()
            svc.client.teardown()
            svc.disconnectPeerClient("phone-c")
        }
    }
}
