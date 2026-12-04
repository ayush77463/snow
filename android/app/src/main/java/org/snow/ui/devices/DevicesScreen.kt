package org.snow.ui.devices

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.NearMe
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Divider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import kotlinx.coroutines.delay
import org.snow.network.DiscoveredPeer
import org.snow.network.FederationBridgeCode
import org.snow.network.NetworkJoinRequestRecord
import org.snow.ui.NetworkJoinInvite
import org.snow.ui.SavedDevice
import org.snow.ui.SnowNetworkMemberSummary
import org.snow.ui.SnowNetworkSummary
import org.snow.ui.SnowUiRepository
import org.snow.ui.components.SnowBadgeType
import org.snow.ui.components.SnowCard
import org.snow.ui.components.SnowFilterChip
import org.snow.ui.components.SnowGradientButton
import org.snow.ui.components.SnowOutlinedButton
import org.snow.ui.components.SnowPullToRefreshBox
import org.snow.ui.components.SnowSectionHeader
import org.snow.ui.components.SnowStatusBadge
import org.snow.ui.components.SnowTonalButton
import org.snow.ui.theme.LocalSnowColors
import org.snow.ui.theme.SnowTypography

enum class DeviceFilter {
    ALL, PCS, PHONES
}

/**
 * Devices Management Screen handling:
 * - My Network Card (Create Network, Join Network, Network Head badge, Head-only Join PIN/QR, Transfer Head, Leave/Remove, Pending Head Join Approvals)
 * - Filter chips (All, PCs, Phones)
 * - Linked Devices List with Direct Peer badges, 5-tier profiles, and 5-mode transport controls
 * - Bridged Networks (Cross-Network Mesh) Card with renewable 10-min bridge codes, 5-tier selector, Revoke & Kill Switch
 * - Connection Control (Auto-Reconnect & Disconnect All)
 * - Nearby Peer Discovery
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DevicesScreen(
    savedDevices: List<SavedDevice>,
    discoveredPeers: List<DiscoveredPeer>,
    activeHost: String,
    federationGrants: List<Map<String, Any?>>,
    onConnectDevice: (SavedDevice) -> Unit,
    onDisconnectDevice: () -> Unit,
    onUnpairDevice: (SavedDevice) -> Unit,
    onUpdateTrustTier: (deviceId: String, tier: String) -> Unit,
    onPairDiscoveredPeer: (DiscoveredPeer) -> Unit,
    onGenerateFederationCode: () -> Unit,
    onAcceptFederationCode: (String) -> Unit,
    onRevokeFederationGrant: (String) -> Unit,
    onUpdatePermissionProfile: (deviceId: String, profile: String) -> Unit = onUpdateTrustTier,
    canShareCode: Boolean = true,
    shareCodeDisabledReason: String? = null,
    onFederationKillSwitch: () -> Unit = {},
    onOpenConnectSheet: () -> Unit = {},
    generatedFederationInvite: String? = null,
    onDismissFederationInvite: () -> Unit = {},
    isConnected: Boolean = false,
    autoConnectNearby: Boolean = true,
    onToggleAutoConnect: (Boolean) -> Unit = {},
    onDisconnectAll: () -> Unit = {},
    isRefreshing: Boolean = false,
    onRefresh: () -> Unit = {},
    isConnectionBusy: Boolean = false,
    isGeneratingFederationCode: Boolean = false,
    isJoiningFederation: Boolean = false,
    isFederationActionInFlight: Boolean = false,
    myNetworkId: String? = null,
    pendingNetworkDecision: org.snow.ui.PendingNetworkDecision? = null,
    onResolveNetworkDecision: (merge: Boolean) -> Unit = {},
    transportSnapshots: Map<String, org.snow.network.DeviceTransportSnapshot> = emptyMap(),
    onSwitchDeviceTransport: (deviceId: String, mode: String) -> Unit = { _, _ -> },
    networks: List<SnowNetworkSummary> = emptyList(),
    onUpdateNetworkPolicy: (networkId: String, policy: String) -> Unit = { _, _ -> },
    onProposeNetworkMember: (networkId: String, deviceId: String) -> Unit = { _, _ -> },
    isRelayConfigured: Boolean = true,
    connectedPeerSessions: Map<String, org.snow.ui.ConnectedPeerSession> = emptyMap(),
    activeDeviceId: String? = null,
    localDeviceId: String = "",
    onCreateNetwork: (name: String) -> Unit = {},
    onTransferNetworkHead: (networkId: String, targetDeviceId: String) -> Unit = { _, _ -> },
    onLeaveNetwork: (networkId: String) -> Unit = {},
    onRemoveNetworkMember: (networkId: String, memberId: String) -> Unit = { _, _ -> },
    onGenerateNetworkJoinCode: (networkId: String) -> Unit = {},
    activeJoinInvite: NetworkJoinInvite? = null,
    onDismissNetworkJoinInvite: () -> Unit = {},
    onJoinNetwork: (networkId: String, pin: String?) -> Unit = { _, _ -> },
    onScanJoinQr: () -> Unit = {},
    joinNetworkStatus: String? = null,
    pendingJoinRequests: List<NetworkJoinRequestRecord> = emptyList(),
    onResolveNetworkJoinRequest: (requestId: String, approve: Boolean) -> Unit = { _, _ -> },
    activeBridgeInvite: FederationBridgeCode? = null,
    onCreateBridgeCode: (tier: String) -> Unit = { _ -> onGenerateFederationCode() },
    onRefreshBridgeCode: (tier: String) -> Unit = { _ -> onGenerateFederationCode() },
    onCancelBridgeCode: () -> Unit = onDismissFederationInvite,
    onConnectFederationBridge: (targetNetworkId: String, code: String, tier: String) -> Unit = { _, c, _ -> onAcceptFederationCode(c) },
    onUpdateFederationBridgeTier: (grantId: String, tier: String) -> Unit = { _, _ -> },
    modifier: Modifier = Modifier
) {
    val colors = LocalSnowColors.current
    val haptic = LocalHapticFeedback.current
    var selectedFilter by remember { mutableStateOf(DeviceFilter.ALL) }

    var showCreateNetworkDialog by remember { mutableStateOf(false) }
    var newNetworkNameInput by remember { mutableStateOf("My SNOW Network") }
    var showJoinNetworkDialog by remember { mutableStateOf(false) }
    var joinNetworkIdInput by remember { mutableStateOf("") }
    var joinNetworkPinInput by remember { mutableStateOf("") }
    var selectedBridgeTier by remember { mutableStateOf("files_and_clipboard") }

    val pcsCount = savedDevices.count { it.isPc }
    val phonesCount = savedDevices.count { it.isPhone }

    val filteredDevices = remember(savedDevices, selectedFilter) {
        when (selectedFilter) {
            DeviceFilter.ALL -> savedDevices
            DeviceFilter.PCS -> savedDevices.filter { it.isPc }
            DeviceFilter.PHONES -> savedDevices.filter { it.isPhone }
        }
    }

    val displayNetworks = remember(networks, myNetworkId) {
        networks.ifEmpty {
            myNetworkId?.takeIf { it.isNotBlank() }?.let {
                listOf(SnowNetworkSummary(networkId = it))
            } ?: emptyList()
        }
    }
    val activeHeadNetwork = remember(displayNetworks) {
        displayNetworks.firstOrNull { it.isLocalHead }
    }

    SnowPullToRefreshBox(
        isRefreshing = isRefreshing,
        onRefresh = onRefresh,
        modifier = modifier.fillMaxSize()
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            item {
                Spacer(modifier = Modifier.height(8.dp))
            }

            // My Network Card (Standalone vs Active Network with Network Head controls)
            item {
                MyNetworkCard(
                    displayNetworks = displayNetworks,
                    savedDevices = savedDevices,
                    localDeviceId = localDeviceId,
                    pendingJoinRequests = pendingJoinRequests,
                    joinNetworkStatus = joinNetworkStatus,
                    pendingNetworkDecision = pendingNetworkDecision,
                    onOpenCreateNetwork = {
                        newNetworkNameInput = "My SNOW Network"
                        showCreateNetworkDialog = true
                    },
                    onOpenJoinNetwork = {
                        joinNetworkIdInput = ""
                        joinNetworkPinInput = ""
                        showJoinNetworkDialog = true
                    },
                    onGenerateJoinCode = onGenerateNetworkJoinCode,
                    onTransferHead = onTransferNetworkHead,
                    onLeaveNetwork = onLeaveNetwork,
                    onRemoveMember = onRemoveNetworkMember,
                    onResolveJoinRequest = onResolveNetworkJoinRequest,
                    onProposeNetworkMember = onProposeNetworkMember,
                    onResolveNetworkDecision = onResolveNetworkDecision
                )
            }

            // Filter Chips Row
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    SnowFilterChip(
                        text = "All Devices",
                        selected = selectedFilter == DeviceFilter.ALL,
                        onClick = { selectedFilter = DeviceFilter.ALL },
                        count = savedDevices.size
                    )
                    SnowFilterChip(
                        text = "PCs",
                        selected = selectedFilter == DeviceFilter.PCS,
                        onClick = { selectedFilter = DeviceFilter.PCS },
                        count = pcsCount
                    )
                    SnowFilterChip(
                        text = "Phones",
                        selected = selectedFilter == DeviceFilter.PHONES,
                        onClick = { selectedFilter = DeviceFilter.PHONES },
                        count = phonesCount
                    )
                }
            }

            // Linked Devices Section
            item {
                SnowSectionHeader(
                    title = "Linked Devices (${filteredDevices.size})",
                    trailing = {
                        Text(
                            text = "+ Connect",
                            style = SnowTypography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                            color = colors.accentCyan,
                            modifier = Modifier
                                .clip(RoundedCornerShape(6.dp))
                                .clickable(onClick = onOpenConnectSheet)
                                .padding(4.dp)
                        )
                    }
                )
            }

            if (filteredDevices.isEmpty()) {
                item {
                    SnowCard(
                        modifier = Modifier.fillMaxWidth(),
                        cornerRadius = 16.dp
                    ) {
                        Text(
                            text = "No linked devices in this category. Tap + Connect to pair a new PC or phone.",
                            style = SnowTypography.bodySmall,
                            color = colors.textSecondary
                        )
                    }
                }
            } else {
                items(filteredDevices, key = { it.deviceId.ifBlank { it.snowId ?: it.host } }) { dev ->
                    val snap = transportSnapshots[dev.deviceId]
                    val liveSess = connectedPeerSessions.values.firstOrNull {
                        it.deviceId.equals(dev.deviceId, ignoreCase = true) ||
                            (!dev.snowId.isNullOrBlank() && it.snowId.equals(dev.snowId, ignoreCase = true))
                    }
                    val isActive = isConnected && (
                        (snap?.activeRoute != null) ||
                            (liveSess != null) ||
                            (!activeDeviceId.isNullOrBlank() && dev.deviceId.equals(activeDeviceId, ignoreCase = true)) ||
                            (!activeHost.isNullOrBlank() && dev.host == activeHost) ||
                            (activeHost == "127.0.0.1" && dev.host == "127.0.0.1")
                        )
                    DeviceListItem(
                        device = dev,
                        isActive = isActive,
                        isBusy = isConnectionBusy,
                        transportSnapshot = snap,
                        liveSession = liveSess,
                        isRelayConfigured = isRelayConfigured,
                        onConnect = { onConnectDevice(dev) },
                        onDisconnect = onDisconnectDevice,
                        onUnpair = { onUnpairDevice(dev) },
                        onUpdateTier = { profile -> onUpdatePermissionProfile(dev.deviceId, profile) },
                        onSelectTransport = { mode -> onSwitchDeviceTransport(dev.deviceId, mode) }
                    )
                }
            }

            // Bridged Networks (Cross-Network Mesh) Card
            item {
                SnowSectionHeader(title = "Bridged Networks (Cross-Network Mesh)")
                BridgedNetworksCard(
                    hasNetwork = displayNetworks.isNotEmpty(),
                    isNetworkHead = activeHeadNetwork != null,
                    activeBridgeInvite = activeBridgeInvite,
                    legacyGeneratedInvite = generatedFederationInvite,
                    selectedTier = selectedBridgeTier,
                    onSelectTier = { selectedBridgeTier = it },
                    federationGrants = federationGrants,
                    isGeneratingCode = isGeneratingFederationCode,
                    isJoiningBridge = isJoiningFederation,
                    isActionInFlight = isFederationActionInFlight,
                    onCreateBridgeCode = { onCreateBridgeCode(selectedBridgeTier) },
                    onRefreshBridgeCode = { onRefreshBridgeCode(selectedBridgeTier) },
                    onCancelBridgeCode = onCancelBridgeCode,
                    onConnectBridge = { netId, code, tier -> onConnectFederationBridge(netId, code, tier) },
                    onUpdateBridgeTier = onUpdateFederationBridgeTier,
                    onRevokeGrant = onRevokeFederationGrant,
                    onKillSwitch = onFederationKillSwitch
                )
            }

            // Connection Control Card
            item {
                SnowSectionHeader(title = "Connection Control")
                ConnectionControlCard(
                    isConnected = isConnected,
                    autoConnectNearby = autoConnectNearby,
                    onToggleAutoConnect = { checked ->
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onToggleAutoConnect(checked)
                    },
                    onDisconnectAll = {
                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                        onDisconnectAll()
                    }
                )
            }

            // Nearby Discovered Peers
            if (discoveredPeers.isNotEmpty()) {
                item {
                    SnowSectionHeader(title = "Nearby Peers (${discoveredPeers.size})")
                }
                items(discoveredPeers) { peer ->
                    DiscoveredPeerCard(
                        peer = peer,
                        onPair = { onPairDiscoveredPeer(peer) }
                    )
                }
            }

            item {
                Spacer(modifier = Modifier.height(96.dp))
            }
        }
    }

    // Create Network Dialog
    if (showCreateNetworkDialog) {
        AlertDialog(
            onDismissRequest = { showCreateNetworkDialog = false },
            title = {
                Text(
                    text = "Create SNOW Network",
                    style = SnowTypography.titleMedium,
                    color = colors.textPrimary
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "This device becomes the Network Head and controls Join PINs, member approvals, and Cross-Network Bridges.",
                        style = SnowTypography.bodySmall,
                        color = colors.textSecondary
                    )
                    OutlinedTextField(
                        value = newNetworkNameInput,
                        onValueChange = { newNetworkNameInput = it },
                        label = { Text("Network Name") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = colors.accentCyan,
                            unfocusedBorderColor = colors.border,
                            focusedTextColor = colors.textPrimary,
                            unfocusedTextColor = colors.textPrimary
                        )
                    )
                }
            },
            confirmButton = {
                SnowGradientButton(
                    text = "Create",
                    onClick = {
                        val cleanName = newNetworkNameInput.trim().ifBlank { "My SNOW Network" }
                        showCreateNetworkDialog = false
                        onCreateNetwork(cleanName)
                    }
                )
            },
            dismissButton = {
                SnowOutlinedButton(
                    text = "Cancel",
                    onClick = { showCreateNetworkDialog = false }
                )
            },
            containerColor = if (colors.isDark) Color(0xFF1E1E1E) else Color.White
        )
    }

    // Join Network Dialog (Path A: Network ID + PIN/QR, Path B: Paired Peer without PIN)
    if (showJoinNetworkDialog) {
        AlertDialog(
            onDismissRequest = { showJoinNetworkDialog = false },
            title = {
                Text(
                    text = "Join SNOW Network",
                    style = SnowTypography.titleMedium,
                    color = colors.textPrimary
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "Enter the target Network ID (SNW-NET-XXXXXXXX). Provide a 6-digit Join PIN from the Network Head, scan a Join QR, or leave PIN blank if already paired.",
                        style = SnowTypography.bodySmall,
                        color = colors.textSecondary
                    )
                    OutlinedTextField(
                        value = joinNetworkIdInput,
                        onValueChange = { joinNetworkIdInput = it.uppercase() },
                        label = { Text("Network ID") },
                        placeholder = { Text("SNW-NET-XXXXXXXX") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = colors.accentCyan,
                            unfocusedBorderColor = colors.border,
                            focusedTextColor = colors.textPrimary,
                            unfocusedTextColor = colors.textPrimary
                        )
                    )
                    OutlinedTextField(
                        value = joinNetworkPinInput,
                        onValueChange = { raw -> joinNetworkPinInput = raw.filter(Char::isDigit).take(6) },
                        label = { Text("6-Digit Join PIN (Optional)") },
                        placeholder = { Text("123456") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = colors.accentCyan,
                            unfocusedBorderColor = colors.border,
                            focusedTextColor = colors.textPrimary,
                            unfocusedTextColor = colors.textPrimary
                        )
                    )
                    SnowOutlinedButton(
                        text = "Scan Join QR",
                        icon = Icons.Default.QrCode,
                        onClick = {
                            showJoinNetworkDialog = false
                            onScanJoinQr()
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (!joinNetworkStatus.isNullOrBlank()) {
                        Text(
                            text = joinNetworkStatus,
                            style = SnowTypography.bodySmall,
                            color = colors.accentCyan
                        )
                    }
                }
            },
            confirmButton = {
                SnowGradientButton(
                    text = "Join",
                    enabled = joinNetworkIdInput.trim().isNotBlank(),
                    onClick = {
                        val nid = joinNetworkIdInput.trim().uppercase()
                        val pinVal = joinNetworkPinInput.trim().takeIf { it.isNotBlank() }
                        showJoinNetworkDialog = false
                        onJoinNetwork(nid, pinVal)
                    }
                )
            },
            dismissButton = {
                SnowOutlinedButton(
                    text = "Cancel",
                    onClick = { showJoinNetworkDialog = false }
                )
            },
            containerColor = if (colors.isDark) Color(0xFF1E1E1E) else Color.White
        )
    }

    // Active Head Join PIN + QR Dialog
    if (activeJoinInvite != null) {
        JoinInviteQrDialog(
            invite = activeJoinInvite,
            onRegenerate = { onGenerateNetworkJoinCode(activeJoinInvite.networkId) },
            onDismiss = onDismissNetworkJoinInvite
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun MyNetworkCard(
    displayNetworks: List<SnowNetworkSummary>,
    savedDevices: List<SavedDevice>,
    localDeviceId: String,
    pendingJoinRequests: List<NetworkJoinRequestRecord>,
    joinNetworkStatus: String?,
    pendingNetworkDecision: org.snow.ui.PendingNetworkDecision?,
    onOpenCreateNetwork: () -> Unit,
    onOpenJoinNetwork: () -> Unit,
    onGenerateJoinCode: (networkId: String) -> Unit,
    onTransferHead: (networkId: String, targetDeviceId: String) -> Unit,
    onLeaveNetwork: (networkId: String) -> Unit,
    onRemoveMember: (networkId: String, memberId: String) -> Unit,
    onResolveJoinRequest: (requestId: String, approve: Boolean) -> Unit,
    onProposeNetworkMember: (networkId: String, deviceId: String) -> Unit,
    onResolveNetworkDecision: (merge: Boolean) -> Unit
) {
    val colors = LocalSnowColors.current
    SnowCard(
        modifier = Modifier.fillMaxWidth(),
        cornerRadius = 18.dp
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (displayNetworks.isEmpty()) {
                Text(
                    text = "My Network",
                    style = SnowTypography.titleSmall,
                    color = colors.textPrimary
                )
                Text(
                    text = "Standalone (pair-only / not in a shared network yet)",
                    style = SnowTypography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = colors.textSecondary
                )
                if (!joinNetworkStatus.isNullOrBlank()) {
                    Text(
                        text = joinNetworkStatus,
                        style = SnowTypography.bodySmall,
                        color = colors.accentCyan
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    SnowGradientButton(
                        text = "Create Network",
                        icon = Icons.Default.Add,
                        onClick = onOpenCreateNetwork,
                        modifier = Modifier.weight(1f)
                    )
                    SnowTonalButton(
                        text = "Join Network",
                        onClick = onOpenJoinNetwork,
                        modifier = Modifier.weight(1f)
                    )
                }
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Active Networks (${displayNetworks.size})",
                        style = SnowTypography.labelSmall.copy(fontWeight = FontWeight.Bold),
                        color = colors.textMuted
                    )
                    Text(
                        text = "+ Join Network",
                        style = SnowTypography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                        color = colors.accentCyan,
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .clickable(onClick = onOpenJoinNetwork)
                            .padding(4.dp)
                    )
                }

                displayNetworks.forEach { net ->
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = net.networkName.ifBlank { "SNOW Network" },
                                    style = SnowTypography.titleSmall,
                                    color = colors.textPrimary
                                )
                                Text(
                                    text = net.networkId,
                                    style = SnowTypography.monospaceSmall.copy(fontWeight = FontWeight.SemiBold),
                                    color = colors.accentCyan
                                )
                                Text(
                                    text = "${net.memberDeviceIds.size} member(s) • Overlapping-Member Consent",
                                    style = SnowTypography.bodySmall,
                                    color = colors.textSecondary
                                )
                            }
                            if (net.isLocalHead) {
                                SnowStatusBadge(text = "Network Head", type = SnowBadgeType.CONNECTED)
                            } else if (net.headDeviceName.isNotBlank()) {
                                SnowStatusBadge(text = "Head: ${net.headDeviceName.take(12)}", type = SnowBadgeType.STANDBY)
                            }
                        }

                        // Member list with Network Head badge and Head-only Transfer / Remove actions
                        val membersToRender = if (net.members.isNotEmpty()) {
                            net.members
                        } else {
                            net.memberDeviceIds.map { did ->
                                SnowNetworkMemberSummary(
                                    deviceId = did,
                                    deviceName = savedDevices.firstOrNull { it.deviceId == did }?.deviceName ?: did,
                                    isHead = did == net.headDeviceId
                                )
                            }
                        }
                        membersToRender.forEach { member ->
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .border(1.dp, colors.borderSubtle, RoundedCornerShape(10.dp)),
                                shape = RoundedCornerShape(10.dp),
                                color = colors.surfaceElevated
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Text(
                                                text = member.deviceName.ifBlank { member.deviceId },
                                                style = SnowTypography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                                                color = colors.textPrimary,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            if (member.isHead) {
                                                Spacer(modifier = Modifier.width(6.dp))
                                                SnowStatusBadge(text = "Network Head", type = SnowBadgeType.CONNECTED)
                                            }
                                        }
                                        if (member.snowId.isNotBlank()) {
                                            Text(
                                                text = member.snowId,
                                                style = SnowTypography.labelSmall.copy(fontSize = 10.sp),
                                                color = colors.textMuted
                                            )
                                        }
                                    }
                                    if (net.isLocalHead && !member.isHead) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            TrustTierPill(
                                                label = "Transfer Head",
                                                selected = false,
                                                onClick = { onTransferHead(net.networkId, member.deviceId) }
                                            )
                                            TrustTierPill(
                                                label = "Remove",
                                                selected = false,
                                                onClick = { onRemoveMember(net.networkId, member.deviceId) }
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        // Head-only Join PIN / QR & Leave Network row
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            if (net.isLocalHead) {
                                SnowTonalButton(
                                    text = "Join PIN / QR",
                                    icon = Icons.Default.QrCode,
                                    onClick = { onGenerateJoinCode(net.networkId) },
                                    modifier = Modifier.weight(1f)
                                )
                            }
                            SnowOutlinedButton(
                                text = "Leave Network",
                                onClick = { onLeaveNetwork(net.networkId) },
                                modifier = Modifier.weight(1f)
                            )
                        }

                        // Pending Head Join Approval cards
                        val netJoinReqs = pendingJoinRequests.filter { it.networkId.equals(net.networkId, true) }
                        if (net.isLocalHead && netJoinReqs.isNotEmpty()) {
                            Divider(color = colors.borderSubtle)
                            Text(
                                text = "Pending Join Approvals (${netJoinReqs.size})",
                                style = SnowTypography.labelSmall.copy(fontWeight = FontWeight.Bold),
                                color = colors.accentCyan
                            )
                            netJoinReqs.forEach { req ->
                                Surface(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .border(1.dp, colors.accentCyan.copy(alpha = 0.4f), RoundedCornerShape(12.dp)),
                                    shape = RoundedCornerShape(12.dp),
                                    color = colors.accentCyan.copy(alpha = 0.08f)
                                ) {
                                    Column(
                                        modifier = Modifier.padding(10.dp),
                                        verticalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        Text(
                                            text = "${req.requesterName} (${req.requesterSnowId.ifBlank { req.requesterDeviceId }}) requests to join ${net.networkName}",
                                            style = SnowTypography.bodySmall.copy(fontWeight = FontWeight.SemiBold),
                                            color = colors.textPrimary
                                        )
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                                        ) {
                                            SnowGradientButton(
                                                text = "Approve",
                                                onClick = { onResolveJoinRequest(req.requestId, true) },
                                                modifier = Modifier.weight(1f)
                                            )
                                            SnowOutlinedButton(
                                                text = "Deny",
                                                onClick = { onResolveJoinRequest(req.requestId, false) },
                                                modifier = Modifier.weight(1f)
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        // Optional quick invite pills for direct peers
                        val inviteCandidates = savedDevices.filter { dev ->
                            dev.deviceId !in net.memberDeviceIds
                        }
                        if (inviteCandidates.isNotEmpty()) {
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                inviteCandidates.take(3).forEach { cand ->
                                    TrustTierPill(
                                        label = "+ Invite ${cand.deviceName.take(12)}",
                                        selected = false,
                                        onClick = { onProposeNetworkMember(net.networkId, cand.deviceId) }
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (pendingNetworkDecision != null) {
                Divider(color = colors.borderSubtle)
                Text(
                    text = "Network conflict with ${pendingNetworkDecision.peerDeviceName}: ${pendingNetworkDecision.localNetworkId} vs ${pendingNetworkDecision.remoteNetworkId}",
                    style = SnowTypography.bodySmall,
                    color = colors.textPrimary
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    SnowTonalButton(
                        text = "Merge Networks",
                        onClick = { onResolveNetworkDecision(true) },
                        modifier = Modifier.weight(1f)
                    )
                    SnowOutlinedButton(
                        text = "Keep Separate",
                        onClick = { onResolveNetworkDecision(false) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun BridgedNetworksCard(
    hasNetwork: Boolean,
    isNetworkHead: Boolean,
    activeBridgeInvite: FederationBridgeCode?,
    legacyGeneratedInvite: String?,
    selectedTier: String,
    onSelectTier: (String) -> Unit,
    federationGrants: List<Map<String, Any?>>,
    isGeneratingCode: Boolean,
    isJoiningBridge: Boolean,
    isActionInFlight: Boolean,
    onCreateBridgeCode: () -> Unit,
    onRefreshBridgeCode: () -> Unit,
    onCancelBridgeCode: () -> Unit,
    onConnectBridge: (targetNetworkId: String, code: String, tier: String) -> Unit,
    onUpdateBridgeTier: (grantId: String, tier: String) -> Unit,
    onRevokeGrant: (grantId: String) -> Unit,
    onKillSwitch: () -> Unit
) {
    val colors = LocalSnowColors.current
    val clipboard = LocalClipboardManager.current
    var targetNetIdInput by remember { mutableStateOf("") }
    var bridgeCodeInput by remember { mutableStateOf("") }
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

    LaunchedEffect(activeBridgeInvite?.code, activeBridgeInvite?.expiresAtMs) {
        while (activeBridgeInvite != null) {
            nowMs = System.currentTimeMillis()
            delay(1000L)
        }
    }

    val tierChoices = listOf(
        "full_control" to "Full Control",
        "files_and_clipboard" to "Files & Clip",
        "files_only" to "Files Only",
        "clipboard_only" to "Clip Only"
    )

    SnowCard(
        modifier = Modifier.fillMaxWidth(),
        cornerRadius = 18.dp
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Default.Security,
                        contentDescription = null,
                        tint = colors.accentCyan,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "Cross-Network Bridge",
                        style = SnowTypography.titleSmall,
                        color = colors.textPrimary
                    )
                }
                if (isNetworkHead) {
                    SnowStatusBadge(text = "Head Control", type = SnowBadgeType.CONNECTED)
                }
            }

            if (!hasNetwork) {
                Text(
                    text = "Create or join a SNOW network to bridge with another network.",
                    style = SnowTypography.bodySmall,
                    color = colors.textSecondary
                )
            } else if (!isNetworkHead) {
                Text(
                    text = "Only the Network Head can create, refresh, join, or revoke Cross-Network Bridges.",
                    style = SnowTypography.bodySmall,
                    color = colors.textSecondary
                )
            } else {
                // 5-tier selector for outgoing bridge code / connection
                Text(
                    text = "Bridge Access Tier",
                    style = SnowTypography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                    color = colors.textMuted
                )
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    tierChoices.forEach { (tierKey, tierLabel) ->
                        TrustTierPill(
                            label = tierLabel,
                            selected = selectedTier == tierKey,
                            onClick = { onSelectTier(tierKey) }
                        )
                    }
                }

                // Active 10-min Bridge Code display OR Bridge Network button
                val displayCode = activeBridgeInvite?.code ?: legacyGeneratedInvite
                if (!displayCode.isNullOrBlank()) {
                    val remainingSec = activeBridgeInvite?.let {
                        ((it.expiresAtMs - nowMs) / 1000L).coerceAtLeast(0L)
                    } ?: 600L
                    val mm = remainingSec / 60L
                    val ss = remainingSec % 60L
                    val countdownText = String.format(java.util.Locale.US, "%02d:%02d", mm, ss)
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, colors.accentCyan.copy(alpha = 0.5f), RoundedCornerShape(14.dp)),
                        shape = RoundedCornerShape(14.dp),
                        color = colors.accentCyan.copy(alpha = 0.08f)
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column {
                                    Text(
                                        text = displayCode,
                                        style = SnowTypography.titleLarge.copy(fontWeight = FontWeight.Bold),
                                        color = colors.accentCyan
                                    )
                                    Text(
                                        text = "Expires in $countdownText • ${activeBridgeInvite?.usesRemaining ?: 10}/${activeBridgeInvite?.maxUses ?: 10} uses",
                                        style = SnowTypography.labelSmall,
                                        color = colors.textSecondary
                                    )
                                }
                                SnowTonalButton(
                                    text = "Copy",
                                    icon = Icons.Default.ContentCopy,
                                    onClick = { clipboard.setText(AnnotatedString(displayCode)) }
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                SnowTonalButton(
                                    text = "Refresh Code",
                                    icon = Icons.Default.Refresh,
                                    isLoading = isGeneratingCode,
                                    enabled = !isGeneratingCode,
                                    onClick = onRefreshBridgeCode,
                                    modifier = Modifier.weight(1f)
                                )
                                SnowOutlinedButton(
                                    text = "Cancel",
                                    onClick = onCancelBridgeCode,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    }
                } else {
                    val canMintCode = !isGeneratingCode
                    SnowGradientButton(
                        text = "Bridge Network",
                        enabled = canMintCode,
                        isLoading = isGeneratingCode,
                        onClick = onCreateBridgeCode,
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                Divider(color = colors.borderSubtle)

                // Join Bridge inputs
                Text(
                    text = "Join Bridge",
                    style = SnowTypography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = colors.textPrimary
                )
                OutlinedTextField(
                    value = targetNetIdInput,
                    onValueChange = { targetNetIdInput = it.uppercase() },
                    label = { Text("Target Network ID") },
                    placeholder = { Text("SNW-NET-XXXXXXXX") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.accentCyan,
                        unfocusedBorderColor = colors.border,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary
                    )
                )
                OutlinedTextField(
                    value = bridgeCodeInput,
                    onValueChange = { bridgeCodeInput = it },
                    label = { Text("9-Digit Bridge Code") },
                    placeholder = { Text("123-456-789") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = colors.accentCyan,
                        unfocusedBorderColor = colors.border,
                        focusedTextColor = colors.textPrimary,
                        unfocusedTextColor = colors.textPrimary
                    )
                )
                SnowTonalButton(
                    text = "Connect Bridge",
                    enabled = targetNetIdInput.isNotBlank() && bridgeCodeInput.filter(Char::isDigit).length == 9 && !isJoiningBridge,
                    isLoading = isJoiningBridge,
                    onClick = {
                        onConnectBridge(targetNetIdInput.trim(), bridgeCodeInput.trim(), selectedTier)
                    },
                    modifier = Modifier.fillMaxWidth()
                )
            }

            // Active Bridged Networks List
            val activeGrants = federationGrants.filter {
                (it["status"] as? String)?.equals("REVOKED", ignoreCase = true) != true
            }
            if (activeGrants.isNotEmpty()) {
                Divider(color = colors.borderSubtle)
                Text(
                    text = "Active Bridges (${activeGrants.size})",
                    style = SnowTypography.labelSmall.copy(fontWeight = FontWeight.Bold),
                    color = colors.textMuted
                )
                activeGrants.forEach { grant ->
                    val gid = (grant["grant_id"] as? String).orEmpty()
                    val peerNetId = ((grant["peer_network_id"] as? String) ?: (grant["network_id"] as? String)).orEmpty()
                    val peerNetName = ((grant["peer_network_name"] as? String) ?: (grant["network_name"] as? String)).orEmpty().ifBlank { peerNetId }
                    val curTier = SnowUiRepository.normalizeAccessProfile(
                        (grant["tier"] as? String) ?: (grant["permission_tier"] as? String) ?: "files_and_clipboard"
                    )
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, colors.borderSubtle, RoundedCornerShape(12.dp)),
                        shape = RoundedCornerShape(12.dp),
                        color = colors.surfaceElevated
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = peerNetName,
                                        style = SnowTypography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                                        color = colors.textPrimary
                                    )
                                    Text(
                                        text = "$peerNetId • Non-Transitive",
                                        style = SnowTypography.labelSmall,
                                        color = colors.textSecondary
                                    )
                                }
                                SnowStatusBadge(text = "ACTIVE", type = SnowBadgeType.CONNECTED)
                            }
                            if (isNetworkHead && gid.isNotBlank()) {
                                FlowRow(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    listOf(
                                        "full_control" to "Full Control",
                                        "files_and_clipboard" to "Files & Clip",
                                        "files_only" to "Files Only",
                                        "clipboard_only" to "Clip Only",
                                        "not_allowed" to "Not Allowed"
                                    ).forEach { (tk, tl) ->
                                        TrustTierPill(
                                            label = tl,
                                            selected = curTier == tk,
                                            onClick = { onUpdateBridgeTier(gid, tk) }
                                        )
                                    }
                                }
                                SnowOutlinedButton(
                                    text = "Revoke",
                                    enabled = !isActionInFlight,
                                    isLoading = isActionInFlight,
                                    onClick = { onRevokeGrant(gid) },
                                    modifier = Modifier.fillMaxWidth()
                                )
                            }
                        }
                    }
                }
            }

            if (isNetworkHead && (activeGrants.isNotEmpty() || activeBridgeInvite != null)) {
                SnowOutlinedButton(
                    text = "Kill Switch",
                    enabled = !isActionInFlight,
                    isLoading = isActionInFlight,
                    onClick = onKillSwitch,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        }
    }
}

@Composable
private fun JoinInviteQrDialog(
    invite: NetworkJoinInvite,
    onRegenerate: () -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalSnowColors.current
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(invite.pin, invite.expiresAtMs) {
        while (true) {
            nowMs = System.currentTimeMillis()
            delay(1000L)
        }
    }
    val remSec = ((invite.expiresAtMs - nowMs) / 1000L).coerceAtLeast(0L)
    val qrBmp = remember(invite.qrJson) { generateJoinQrBitmap(invite.qrJson) }
    val formattedPin = if (invite.pin.length == 6) "${invite.pin.take(3)} ${invite.pin.drop(3)}" else invite.pin

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = "Network Join PIN / QR",
                style = SnowTypography.titleMedium,
                color = colors.textPrimary
            )
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "${invite.networkName} (${invite.networkId})",
                    style = SnowTypography.bodySmall,
                    color = colors.textSecondary
                )
                if (qrBmp != null) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(12.dp))
                            .background(Color.White)
                            .padding(12.dp)
                    ) {
                        Image(
                            bitmap = qrBmp.asImageBitmap(),
                            contentDescription = "SNOW Network Join QR Code",
                            modifier = Modifier.size(180.dp)
                        )
                    }
                }
                Text(
                    text = "PIN: $formattedPin",
                    style = SnowTypography.titleLarge.copy(fontWeight = FontWeight.Bold),
                    color = colors.accentCyan
                )
                Text(
                    text = "Expires in ${remSec}s",
                    style = SnowTypography.labelSmall,
                    color = colors.textMuted
                )
            }
        },
        confirmButton = {
            SnowTonalButton(
                text = "Refresh PIN / QR",
                icon = Icons.Default.Refresh,
                onClick = onRegenerate
            )
        },
        dismissButton = {
            SnowOutlinedButton(
                text = "Close",
                onClick = onDismiss
            )
        },
        containerColor = if (colors.isDark) Color(0xFF1E1E1E) else Color.White
    )
}

private fun generateJoinQrBitmap(text: String): Bitmap? {
    if (text.isBlank()) return null
    return try {
        val bitMatrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 384, 384)
        val w = bitMatrix.width
        val h = bitMatrix.height
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.RGB_565)
        for (x in 0 until w) {
            for (y in 0 until h) {
                bmp.setPixel(x, y, if (bitMatrix.get(x, y)) android.graphics.Color.BLACK else android.graphics.Color.WHITE)
            }
        }
        bmp
    } catch (_: Exception) {
        null
    }
}

@Composable
private fun DeviceListItem(
    device: SavedDevice,
    isActive: Boolean,
    isBusy: Boolean = false,
    transportSnapshot: org.snow.network.DeviceTransportSnapshot? = null,
    liveSession: org.snow.ui.ConnectedPeerSession? = null,
    isRelayConfigured: Boolean = true,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onUnpair: () -> Unit,
    onUpdateTier: (String) -> Unit,
    onSelectTransport: (String) -> Unit = {}
) {
    val colors = LocalSnowColors.current
    val isPhone = device.isPhone
    val isDirectPeer = device.relationship.equals("direct_peer", ignoreCase = true)
    val transportLabel = transportSnapshot?.activeBadge
        ?: liveSession?.let {
            org.snow.network.TransportClassifier.classifyRoute(
                transport = it.transportKind,
                host = it.host,
                mode = device.connectionMode
            ).badge
        }
        ?: when {
            device.connectionMode in setOf("remote", "remote_relay", "remote_only") -> "Remote • Uses Data"
            isPhone -> "Direct Peer"
            else -> when (
                org.snow.network.TransportClassifier.classifyRoute(
                    transport = transportSnapshot?.activeRoute?.wireName,
                    host = device.host,
                    mode = device.connectionMode
                )
            ) {
                org.snow.network.TransportRoute.USB -> "USB • Zero Data"
                org.snow.network.TransportRoute.HOTSPOT -> "Hotspot • Zero Data"
                org.snow.network.TransportRoute.WIFI_LAN -> "Wi-Fi • Zero Data"
                org.snow.network.TransportRoute.REMOTE_RELAY -> "Remote • Uses Data"
            }
        }

    SnowCard(
        modifier = Modifier.fillMaxWidth(),
        cornerRadius = 18.dp
    ) {
        Column {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(CircleShape)
                            .background(if (isActive) colors.accentBlue.copy(alpha = 0.15f) else colors.surfaceElevated),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = if (isPhone) Icons.Default.PhoneAndroid else Icons.Default.Computer,
                            contentDescription = null,
                            tint = if (isActive) colors.accentBlue else colors.textSecondary,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = device.deviceName.ifBlank { device.host },
                                style = SnowTypography.titleSmall,
                                color = colors.textPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (isDirectPeer) {
                                Spacer(modifier = Modifier.width(6.dp))
                                SnowStatusBadge(text = "Direct Peer", type = SnowBadgeType.STANDBY)
                            }
                        }
                        val trustLabel = if (SnowUiRepository.normalizeTrustTier(device.trustTier) == "owner") "Owner" else "Peer"
                        val relTag = when {
                            isDirectPeer -> " • Direct Peer"
                            device.relationship.equals("external_network", ignoreCase = true) -> " • External"
                            else -> ""
                        }
                        Text(
                            text = "${if (isPhone) "Phone" else "PC"} • $transportLabel • $trustLabel$relTag",
                            style = SnowTypography.bodySmall,
                            color = colors.textSecondary
                        )
                    }
                }

                if (isActive) {
                    SnowStatusBadge(text = "ACTIVE", type = SnowBadgeType.CONNECTED)
                } else {
                    SnowStatusBadge(text = "STANDBY", type = SnowBadgeType.STANDBY)
                }
            }

            Spacer(modifier = Modifier.height(14.dp))
            Divider(color = colors.borderSubtle)
            Spacer(modifier = Modifier.height(10.dp))

            // Canonical 5-Tier Access Profile Pills (separated from device trustTier)
            val currentProfile = SnowUiRepository.normalizeAccessProfile(device.permissionProfile)
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TrustTierPill(
                        label = "Full Control",
                        selected = currentProfile == "full_control",
                        onClick = { onUpdateTier("full_control") }
                    )
                    TrustTierPill(
                        label = "Files & Clip",
                        selected = currentProfile == "files_and_clipboard",
                        onClick = { onUpdateTier("files_and_clipboard") }
                    )
                    TrustTierPill(
                        label = "Files Only",
                        selected = currentProfile == "files_only",
                        onClick = { onUpdateTier("files_only") }
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TrustTierPill(
                        label = "Clip Only",
                        selected = currentProfile == "clipboard_only",
                        onClick = { onUpdateTier("clipboard_only") }
                    )
                    TrustTierPill(
                        label = "Not Allowed",
                        selected = currentProfile == "not_allowed",
                        onClick = { onUpdateTier("not_allowed") }
                    )
                }

                // Transport Route Controls: strictly 5 canonical modes (Auto, USB, Wi-Fi, Hotspot, Remote)
                val rawModeWire = (transportSnapshot?.mode?.wireName ?: device.connectionMode.ifBlank { "auto" }).trim().lowercase()
                val canonicalSelectedWire = when (rawModeWire) {
                    "wifi_lan", "wifi" -> "wifi"
                    "remote_relay", "remote_only", "remote" -> "remote"
                    "usb", "usb_adb" -> "usb"
                    "hotspot" -> "hotspot"
                    "local_only" -> "auto"
                    else -> "auto"
                }
                val effectiveHost = liveSession?.host?.ifBlank { device.host } ?: device.host
                val routeMap = transportSnapshot?.routes?.associateBy { it.route } ?: emptyMap()
                val routeChoices = listOf(
                    Triple("auto", "Auto", true),
                    Triple("usb", "USB", routeMap[org.snow.network.TransportRoute.USB]?.verified == true || (isActive && effectiveHost == "127.0.0.1")),
                    Triple("wifi", "Wi-Fi", routeMap[org.snow.network.TransportRoute.WIFI_LAN]?.verified == true || (isActive && !org.snow.network.TransportClassifier.isHotspotHostOrHint(effectiveHost) && effectiveHost != "127.0.0.1" && !effectiveHost.contains("relay") && liveSession?.transportKind != "relay")),
                    Triple("hotspot", "Hotspot", routeMap[org.snow.network.TransportRoute.HOTSPOT]?.verified == true || (isActive && org.snow.network.TransportClassifier.isHotspotHostOrHint(effectiveHost))),
                    Triple("remote", "Remote", isRelayConfigured || routeMap[org.snow.network.TransportRoute.REMOTE_RELAY]?.verified == true || liveSession?.transportKind == "relay" || canonicalSelectedWire == "remote")
                )
                Spacer(modifier = Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    routeChoices.forEach { (key, label, isAvailable) ->
                        val isSwitching = transportSnapshot?.switching == true
                        TrustTierPill(
                            label = if (isSwitching && canonicalSelectedWire == key) "..." else label,
                            selected = canonicalSelectedWire == key,
                            enabled = (key == "auto" || isAvailable) && !isSwitching,
                            onClick = { onSelectTransport(key) }
                        )
                    }
                }
                transportSnapshot?.lastSwitchReason?.takeIf { it.isNotBlank() }?.let { reason ->
                    Text(
                        text = reason,
                        style = SnowTypography.bodySmall.copy(fontSize = 10.sp),
                        color = colors.textMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            val haptic = LocalHapticFeedback.current
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (isActive) {
                    SnowOutlinedButton(
                        text = "Disconnect",
                        enabled = !isBusy,
                        isLoading = isBusy,
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            onDisconnect()
                        }
                    )
                } else {
                    SnowTonalButton(
                        text = if (isBusy) "Connecting..." else "Reconnect",
                        enabled = !isBusy,
                        isLoading = isBusy,
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onConnect()
                        }
                    )
                }
                Surface(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(CircleShape)
                        .clickable {
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            onUnpair()
                        },
                    color = colors.surfaceElevated
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = Icons.Default.Delete,
                            contentDescription = "Unpair",
                            tint = Color(0xFFEF4444),
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun TrustTierPill(
    label: String,
    selected: Boolean,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    val colors = LocalSnowColors.current
    Surface(
        modifier = Modifier
            .alpha(if (enabled) 1f else 0.42f)
            .clip(RoundedCornerShape(9999.dp))
            .border(1.dp, if (selected) colors.accentCyan else colors.borderSubtle, RoundedCornerShape(9999.dp))
            .clickable(enabled = enabled, onClick = onClick),
        color = if (selected) (if (colors.isDark) Color(0xFF1E3A8A) else Color(0xFFEFF6FF)) else Color.Transparent
    ) {
        Text(
            text = label,
            style = SnowTypography.labelSmall.copy(fontSize = 10.sp),
            color = if (selected) (if (colors.isDark) Color(0xFF93C5FD) else Color(0xFF1D4ED8)) else colors.textMuted,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
        )
    }
}

@Composable
private fun ConnectionControlCard(
    isConnected: Boolean,
    autoConnectNearby: Boolean,
    onToggleAutoConnect: (Boolean) -> Unit,
    onDisconnectAll: () -> Unit
) {
    val colors = LocalSnowColors.current

    SnowCard(
        modifier = Modifier.fillMaxWidth(),
        cornerRadius = 20.dp
    ) {
        Column {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Auto-Reconnect",
                        style = SnowTypography.titleSmall,
                        color = colors.textPrimary
                    )
                    Text(
                        text = "Reconnect automatically on USB or trusted Wi-Fi",
                        style = SnowTypography.bodySmall,
                        color = colors.textSecondary
                    )
                }

                Spacer(modifier = Modifier.width(12.dp))

                Switch(
                    checked = autoConnectNearby,
                    onCheckedChange = onToggleAutoConnect,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = Color.White,
                        checkedTrackColor = colors.accentEmerald,
                        uncheckedThumbColor = colors.textMuted,
                        uncheckedTrackColor = colors.surfaceElevated
                    ),
                    modifier = Modifier.scale(0.85f)
                )
            }

            Spacer(modifier = Modifier.height(12.dp))
            Divider(color = colors.borderSubtle)
            Spacer(modifier = Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (isConnected) "Active sessions linked" else "Sessions standing by",
                        style = SnowTypography.bodySmall,
                        color = colors.textSecondary
                    )
                }
                SnowOutlinedButton(
                    text = "Disconnect All",
                    icon = Icons.Default.Close,
                    onClick = onDisconnectAll
                )
            }
        }
    }
}

@Composable
private fun DiscoveredPeerCard(
    peer: DiscoveredPeer,
    onPair: () -> Unit
) {
    val colors = LocalSnowColors.current

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .border(1.dp, colors.borderSubtle, RoundedCornerShape(14.dp)),
        color = colors.surface
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = Icons.Default.NearMe,
                contentDescription = null,
                tint = colors.accentCyan,
                modifier = Modifier.size(22.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = peer.deviceName.ifBlank { peer.ipAddress },
                    style = SnowTypography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = colors.textPrimary
                )
                Text(
                    text = "${peer.ipAddress}:${peer.port}",
                    style = SnowTypography.bodySmall,
                    color = colors.textSecondary
                )
            }
            SnowTonalButton(
                text = "Pair",
                onClick = onPair
            )
        }
    }
}
