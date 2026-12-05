package org.snow.security

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.snow.network.ConnectionState
import org.snow.network.DeviceNode
import org.snow.network.SnowWebSocketClient
import org.snow.protocol.ErrorCode
import org.snow.protocol.MessageType
import org.snow.protocol.SnowMessage
import java.util.concurrent.atomic.AtomicBoolean

/**
 * User-visible pairing states for the Android SNOW pairing workflow.
 */
sealed class PairingState {
    object Idle : PairingState()
    object WaitingForPin : PairingState()
    object InProgress : PairingState()

    data class Paired(
        val desktopId: String,
        val desktopName: String,
        val sessionId: String,
        val authToken: String? = null,
        val trustTier: String = "peer",
        val deviceType: String? = null,
        val permissionProfile: String? = null,
        val peerSnowId: String? = null,
        val peerNetworkId: String? = null,
        val relationship: String = "member",
        val networkAction: String? = null,
        val networkConflict: Boolean = false,
        val mergeTxId: String? = null,
        val clientNetworkId: String? = null,
        val hostNetworkId: String? = null,
        val networkName: String? = null,
        val headDeviceId: String? = null,
        val headSnowId: String? = null,
        val headDeviceName: String? = null,
        val roster: List<Map<String, Any?>> = emptyList(),
        val linkedNetworks: List<Map<String, Any?>> = emptyList()
    ) : PairingState()

    data class WrongPin(
        val message: String,
        val remainingAttempts: Int
    ) : PairingState()

    data class Expired(
        val message: String
    ) : PairingState()

    data class Locked(
        val message: String
    ) : PairingState()

    data class ConnectionLost(
        val message: String
    ) : PairingState()

    data class Error(
        val message: String
    ) : PairingState()
}

/**
 * Controller managing the 6-digit PIN entry and verification handshake for Android.
 */
class PairingFlow(
    private val identity: DeviceIdentity,
    val tokenStorage: TokenStorage? = null
) {
    private val _state = MutableStateFlow<PairingState>(PairingState.WaitingForPin)
    val state: StateFlow<PairingState> = _state.asStateFlow()

    private val isSubmitting = AtomicBoolean(false)
    private var lastSubmitTimeMs: Long = 0L
    internal var clockMs: () -> Long = { System.currentTimeMillis() }
    internal var localNetworkIdProvider: (() -> String?)? = null
    internal var localSnowIdProvider: (() -> String?)? = null
    internal var localPeerHostFingerprintProvider: (() -> String?)? = null
    internal var localTransferPortProvider: (() -> Int)? = null
    internal var localNetworkNameProvider: (() -> String?)? = null
    internal var localHeadDeviceIdProvider: (() -> String?)? = null
    internal var localHeadSnowIdProvider: (() -> String?)? = null
    internal var localHeadDeviceNameProvider: (() -> String?)? = null
    internal var localRosterProvider: (() -> List<Map<String, Any?>>)? = null

    private fun acquireSubmissionLock(): Boolean {
        val now = clockMs()
        synchronized(isSubmitting) {
            if (isSubmitting.get()) {
                if (now - lastSubmitTimeMs > 5000L) {
                    isSubmitting.set(false)
                } else {
                    return false
                }
            }
            isSubmitting.set(true)
            lastSubmitTimeMs = now
            return true
        }
    }

    private fun normalizeSha256Hex(raw: String?): String? {
        val clean = raw?.replace(":", "")?.replace(" ", "")?.trim()?.uppercase() ?: return null
        return if (clean.length == 64 && clean.all { it in '0'..'9' || it in 'A'..'F' }) clean else null
    }

    private fun appendLocalPeerMetadata(requestData: MutableMap<String, Any>, pairingMode: String = "join_network") {
        requestData["device_type"] = "android"
        requestData["transfer_port"] = localTransferPortProvider?.invoke()?.takeIf { it in 1..65535 } ?: 8769
        localSnowIdProvider?.invoke()?.trim()?.uppercase()?.takeIf { it.isNotBlank() }?.let { cleanSnowId ->
            requestData["snow_id"] = cleanSnowId
        }
        normalizeSha256Hex(localPeerHostFingerprintProvider?.invoke())?.let { cleanFp ->
            requestData["cert_fingerprint"] = cleanFp
        }
        if (pairingMode != "pair_only") {
            localNetworkIdProvider?.invoke()?.trim()?.uppercase()?.takeIf {
                it.matches(Regex("^SNW-NET-[A-Z0-9]{8}$"))
            }?.let { cleanClientNet ->
                requestData["client_network_id"] = cleanClientNet
                localNetworkNameProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }?.let {
                    requestData["client_network_name"] = it
                }
                localHeadDeviceIdProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }?.let {
                    requestData["client_head_device_id"] = it
                }
                localHeadSnowIdProvider?.invoke()?.trim()?.uppercase()?.takeIf { it.isNotBlank() }?.let {
                    requestData["client_head_snow_id"] = it
                }
                localHeadDeviceNameProvider?.invoke()?.trim()?.takeIf { it.isNotBlank() }?.let {
                    requestData["client_head_device_name"] = it
                }
                localRosterProvider?.invoke()?.takeIf { it.isNotEmpty() }?.let {
                    requestData["client_roster"] = it
                }
            }
        }
    }

    /**
     * Validate whether a string is a valid 6-digit decimal PIN.
     */
    fun validatePin(pin: String?): Boolean {
        if (pin == null) return false
        val trimmed = pin.trim()
        return trimmed.length == 6 && trimmed.all { it.isDigit() }
    }

    /**
     * Submit a 6-digit PIN to the connected desktop core for verification.
     *
     * Prevents duplicate in-flight submissions and verifies connection readiness.
     *
     * @return true if the verification request was successfully dispatched.
     */
    @JvmOverloads
    fun submitPin(
        pin: String,
        client: SnowWebSocketClient,
        targetDeviceId: String? = null,
        pairingMode: String = "join_network",
        onStateChanged: ((PairingState) -> Unit)? = null
    ): Boolean {
        // Enforce 6-digit format validation
        if (!validatePin(pin)) {
            val errorState = PairingState.WrongPin(
                message = "PIN must be exactly 6 decimal digits (e.g. 004821).",
                remainingAttempts = 3
            )
            _state.value = errorState
            onStateChanged?.invoke(errorState)
            return false
        }

        // Prevent submission if pairing is already locked
        if (_state.value is PairingState.Locked) {
            return false
        }

        // Verify WebSocket connection state
        if (client.connectionState.value != ConnectionState.CONNECTED) {
            val lostState = PairingState.ConnectionLost("Cannot submit PIN: Client is not connected to desktop.")
            _state.value = lostState
            onStateChanged?.invoke(lostState)
            return false
        }

        // Prevent duplicate concurrent submissions, with 5s timeout reset for stalled requests
        if (!acquireSubmissionLock()) {
            return false
        }

        _state.value = PairingState.InProgress
        onStateChanged?.invoke(PairingState.InProgress)

        val cleanedPin = pin.trim()
        val manifestMap = DeviceNode.buildAndroidManifest(null).toMap()
        val host = client.currentTargetHost
        val isLoopback = host == "127.0.0.1" || host == "localhost" || host == "::1"
        val requestData = mutableMapOf<String, Any>(
            "device_id" to identity.deviceId,
            "device_name" to identity.deviceName,
            "pin" to cleanedPin,
            "manifest" to manifestMap,
            "connection_mode" to if (isLoopback) "usb_adb" else "wifi_lan",
            "transport_mode" to if (isLoopback) "usb_adb" else "wifi_lan"
        )
        if (pairingMode.isNotBlank() && pairingMode != "legacy_merge") {
            requestData["pairing_mode"] = pairingMode
        }
        appendLocalPeerMetadata(requestData, pairingMode)

        client.sendRequest(
            action = "pair_request",
            data = requestData
        ) { message ->
            isSubmitting.set(false)
            val newState = handlePairingResponse(message, fallbackDeviceId = targetDeviceId)
            _state.value = newState
            onStateChanged?.invoke(newState)
        }

        return true
    }

    /**
     * Submit a single-use QR handshake token directly to the host (zero 6-digit PIN entry).
     */
    @JvmOverloads
    fun submitHandshakeToken(
        handshakeToken: String,
        networkId: String? = null,
        client: SnowWebSocketClient,
        targetDeviceId: String? = null,
        pairingMode: String = "join_network",
        onStateChanged: ((PairingState) -> Unit)? = null
    ): Boolean {
        val cleanToken = handshakeToken.trim()
        if (cleanToken.length < 16) {
            val errorState = PairingState.Error("Invalid QR handshake token.")
            _state.value = errorState
            onStateChanged?.invoke(errorState)
            return false
        }
        if (_state.value is PairingState.Locked) {
            return false
        }
        if (client.connectionState.value != ConnectionState.CONNECTED) {
            val lostState = PairingState.ConnectionLost("Cannot complete QR handshake: Not connected.")
            _state.value = lostState
            onStateChanged?.invoke(lostState)
            return false
        }
        if (!acquireSubmissionLock()) {
            return false
        }
        _state.value = PairingState.InProgress
        onStateChanged?.invoke(PairingState.InProgress)

        val manifestMap = DeviceNode.buildAndroidManifest(null).toMap()
        val host = client.currentTargetHost
        val isLoopback = host == "127.0.0.1" || host == "localhost" || host == "::1"
        val requestData = mutableMapOf<String, Any>(
            "device_id" to identity.deviceId,
            "device_name" to identity.deviceName,
            "handshake_token" to cleanToken,
            "manifest" to manifestMap,
            "connection_mode" to if (isLoopback) "usb_adb" else "wifi_lan",
            "transport_mode" to if (isLoopback) "usb_adb" else "wifi_lan"
        )
        if (!networkId.isNullOrBlank() && pairingMode != "pair_only") {
            requestData["network_id"] = networkId.trim().uppercase()
        }
        if (pairingMode.isNotBlank() && pairingMode != "legacy_merge") {
            requestData["pairing_mode"] = pairingMode
        }
        appendLocalPeerMetadata(requestData, pairingMode)

        client.sendRequest(
            action = "pair_request",
            data = requestData
        ) { message ->
            isSubmitting.set(false)
            val newState = handlePairingResponse(message, fallbackDeviceId = targetDeviceId)
            _state.value = newState
            onStateChanged?.invoke(newState)
        }
        return true
    }

    /**
     * Explicitly reset in-flight submission lock.
     */
    fun resetSubmitting() {
        isSubmitting.set(false)
    }

    /**
     * Request the desktop to generate and display a fresh PIN on its console.
     */
    fun requestNewPin(
        client: SnowWebSocketClient,
        onStateChanged: ((PairingState) -> Unit)? = null
    ): Boolean {
        if (client.connectionState.value != ConnectionState.CONNECTED) {
            val lostState = PairingState.ConnectionLost("Cannot request PIN: Not connected.")
            _state.value = lostState
            onStateChanged?.invoke(lostState)
            return false
        }

        val manifestMap = DeviceNode.buildAndroidManifest(null).toMap()
        val host = client.currentTargetHost
        val isLoopback = host == "127.0.0.1" || host == "localhost" || host == "::1"
        val requestData = mutableMapOf<String, Any>(
            "device_id" to identity.deviceId,
            "device_name" to identity.deviceName,
            "manifest" to manifestMap,
            "connection_mode" to if (isLoopback) "usb_adb" else "wifi_lan",
            "transport_mode" to if (isLoopback) "usb_adb" else "wifi_lan"
        )
        appendLocalPeerMetadata(requestData)

        client.sendRequest(
            action = "pair_request",
            data = requestData
        ) { message ->
            val newState = when (message.type) {
                MessageType.RESPONSE -> PairingState.WaitingForPin
                MessageType.ERROR -> PairingState.Error(message.error?.message ?: "Failed to generate PIN.")
                else -> PairingState.WaitingForPin
            }
            _state.value = newState
            onStateChanged?.invoke(newState)
        }
        return true
    }

    /**
     * Unpair this device from the connected desktop core.
     *
     * Dispatches an authenticated 'unpair_request' with the device's token.
     * On successful unpairing, clears the stored token and resets state to WaitingForPin.
     *
     * @return true if the unpair request was successfully dispatched.
     */
    fun unpair(
        client: SnowWebSocketClient,
        onStateChanged: ((PairingState) -> Unit)? = null
    ): Boolean {
        if (client.connectionState.value != ConnectionState.CONNECTED) {
            val lostState = PairingState.ConnectionLost("Cannot unpair: Not connected to desktop.")
            _state.value = lostState
            onStateChanged?.invoke(lostState)
            return false
        }

        if (!acquireSubmissionLock()) {
            return false
        }

        val token = tokenStorage?.getToken() ?: ""
        val requestData = mapOf(
            "device_id" to identity.deviceId,
            "auth_token" to token
        )

        client.sendRequest(
            action = "unpair_request",
            data = requestData
        ) { message ->
            isSubmitting.set(false)
            val newState = when (message.type) {
                MessageType.RESPONSE -> {
                    tokenStorage?.clearToken()
                    PairingState.WaitingForPin
                }
                MessageType.ERROR -> {
                    val code = message.error?.code ?: ErrorCode.INTERNAL_ERROR
                    val errorMsg = message.error?.message ?: "Unpair failed."
                    if (code == ErrorCode.DEVICE_NOT_FOUND || code == ErrorCode.UNAUTHORIZED) {
                        // Device is already not recognized on desktop; clean local state
                        tokenStorage?.clearToken()
                        PairingState.WaitingForPin
                    } else {
                        PairingState.Error(errorMsg)
                    }
                }
                else -> PairingState.Error("Unexpected response type during unpair: ${message.type}")
            }
            _state.value = newState
            onStateChanged?.invoke(newState)
        }

        return true
    }

    /**
     * Reset pairing state back to WaitingForPin unless locked.
     */
    fun reset() {
        if (_state.value !is PairingState.Locked) {
            _state.value = PairingState.WaitingForPin
        }
    }

    /**
     * Mark state as Paired upon successful automatic post-connection authentication handshake.
     */
    fun setAuthenticated(
        sessionId: String,
        desktopName: String = "SNOW Desktop",
        trustTier: String = "peer",
        deviceType: String? = null,
        permissionProfile: String? = null
    ) {
        val newState = PairingState.Paired(
            desktopId = "desktop-core",
            desktopName = desktopName,
            sessionId = sessionId,
            trustTier = trustTier,
            deviceType = deviceType,
            permissionProfile = permissionProfile
        )
        _state.value = newState
    }

    internal fun handlePairingResponse(
        message: SnowMessage,
        fallbackDeviceId: String? = null
    ): PairingState {
        return when (message.type) {
            MessageType.RESPONSE -> {
                val payload = message.payload ?: emptyMap()
                val data = (payload["data"] as? Map<*, *>) ?: payload
                val manifest = data?.get("manifest") as? Map<*, *>
                val desktopId = (data?.get("server_device_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: (data?.get("device_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: (manifest?.get("device_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: fallbackDeviceId?.trim()?.takeIf { it.isNotBlank() }
                    ?: "unknown"
                val desktopName = data?.get("device_name") as? String ?: "SNOW Desktop"
                val sessionId = data?.get("session_id") as? String ?: "session-active"
                val authToken = data?.get("auth_token") as? String
                val trustTier = data?.get("trust_tier") as? String ?: "peer"
                val permissionProfile = data?.get("permission_profile") as? String
                val peerSnowId = ((data?.get("snow_id") as? String) ?: (manifest?.get("snow_id") as? String))
                    ?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
                val peerNetworkId = ((data?.get("network_id") as? String) ?: (manifest?.get("network_id") as? String))
                    ?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
                val relationship = (data?.get("relationship") as? String)?.trim()?.lowercase()
                    ?.takeIf { it.isNotBlank() } ?: "member"
                val networkAction = (data?.get("network_action") as? String)?.trim()?.uppercase()
                    ?.takeIf { it.isNotBlank() }
                val networkConflict = (data?.get("network_conflict") as? Boolean) == true
                val mergeTxId = (data?.get("merge_tx_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                val clientNetworkId = (data?.get("client_network_id") as? String)?.trim()?.uppercase()
                    ?.takeIf { it.isNotBlank() }
                val hostNetworkId = (data?.get("host_network_id") as? String)?.trim()?.uppercase()
                    ?.takeIf { it.isNotBlank() } ?: peerNetworkId
                val networkName = (data?.get("network_name") as? String)?.trim()?.takeIf { it.isNotBlank() }
                val headDeviceId = (data?.get("head_device_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                val headSnowId = (data?.get("head_snow_id") as? String)?.trim()?.uppercase()?.takeIf { it.isNotBlank() }
                val headDeviceName = (data?.get("head_device_name") as? String)?.trim()?.takeIf { it.isNotBlank() }
                @Suppress("UNCHECKED_CAST")
                val rosterList = (data?.get("roster") as? List<*>)?.mapNotNull { it as? Map<String, Any?> }.orEmpty()
                @Suppress("UNCHECKED_CAST")
                val linkedList = (data?.get("linked_networks") as? List<*>)?.mapNotNull { it as? Map<String, Any?> }.orEmpty()
                val deviceType = (data?.get("device_type") as? String)
                    ?: (data?.get("platform") as? String)
                    ?: (manifest?.get("platform") as? String)
                    ?: (manifest?.get("device_type") as? String)

                if (!authToken.isNullOrBlank()) {
                    if (desktopId != "unknown") {
                        tokenStorage?.saveTokenForDevice(desktopId, authToken)
                    } else {
                        tokenStorage?.saveToken(authToken)
                    }
                }

                PairingState.Paired(
                    desktopId = desktopId,
                    desktopName = desktopName,
                    sessionId = sessionId,
                    authToken = authToken,
                    trustTier = trustTier,
                    deviceType = deviceType,
                    permissionProfile = permissionProfile,
                    peerSnowId = peerSnowId,
                    peerNetworkId = peerNetworkId,
                    relationship = relationship,
                    networkAction = networkAction,
                    networkConflict = networkConflict,
                    mergeTxId = mergeTxId,
                    clientNetworkId = clientNetworkId,
                    hostNetworkId = hostNetworkId,
                    networkName = networkName,
                    headDeviceId = headDeviceId,
                    headSnowId = headSnowId,
                    headDeviceName = headDeviceName,
                    roster = rosterList,
                    linkedNetworks = linkedList
                )
            }

            MessageType.ERROR -> {
                val code = message.error?.code ?: ErrorCode.INTERNAL_ERROR
                val errorMsg = message.error?.message ?: "Pairing failed."

                when (code) {
                    ErrorCode.INVALID_PIN -> {
                        // Extract remaining attempts if present in message or default
                        val remaining = extractRemainingAttempts(errorMsg)
                        PairingState.WrongPin(message = errorMsg, remainingAttempts = remaining)
                    }

                    ErrorCode.PIN_EXPIRED -> PairingState.Expired(
                        message = if (errorMsg.isNotBlank()) errorMsg else "Pairing credential expired. Generate a fresh QR code or PIN."
                    )

                    ErrorCode.PAIRING_LOCKED -> PairingState.Locked(message = errorMsg)

                    ErrorCode.ALREADY_PAIRED -> PairingState.Paired(
                        desktopId = "already-paired",
                        desktopName = "SNOW Desktop",
                        sessionId = "existing-session"
                    )

                    else -> PairingState.Error(message = errorMsg)
                }
            }

            else -> PairingState.Error("Unexpected response type: ${message.type}")
        }
    }

    fun sendNetworkMergeDecision(
        txId: String,
        decision: String,
        client: SnowWebSocketClient,
        onComplete: (Boolean, Map<String, Any?>?, String?) -> Unit
    ): Boolean {
        val cleanTx = txId.trim()
        val cleanDecision = decision.trim().lowercase()
        if (cleanTx.isBlank() || cleanDecision !in listOf("merge", "keep_separate", "reject")) {
            onComplete(false, null, "Invalid merge decision request.")
            return false
        }
        if (client.connectionState.value != ConnectionState.CONNECTED) {
            onComplete(false, null, "Peer connection lost.")
            return false
        }
        client.sendRequest(
            action = "network_merge_decision",
            data = mapOf(
                "tx_id" to cleanTx,
                "decision" to cleanDecision,
                "device_id" to identity.deviceId
            )
        ) { resp ->
            if (resp.type == MessageType.RESPONSE) {
                val payload = resp.payload ?: emptyMap()
                @Suppress("UNCHECKED_CAST")
                val dataMap = (payload["data"] as? Map<String, Any?>) ?: payload
                onComplete(true, dataMap, null)
            } else {
                onComplete(false, null, resp.error?.message ?: "Merge decision failed.")
            }
        }
        return true
    }

    private fun extractRemainingAttempts(msg: String): Int {
        val regex = Regex("""(\d+)\s+attempt""")
        val match = regex.find(msg)
        return match?.groupValues?.get(1)?.toIntOrNull() ?: 1
    }
}
