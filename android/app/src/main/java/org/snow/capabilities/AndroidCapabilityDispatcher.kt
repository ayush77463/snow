package org.snow.capabilities

import android.app.NotificationManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.media.AudioManager
import android.net.Uri
import android.os.Build
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.snow.network.RelayClient
import org.snow.protocol.ErrorCode
import org.snow.protocol.SnowError
import org.snow.security.SafeLog
import org.snow.transfer.FileTransferClient
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Central router dispatching incoming SNOW Device Protocol v1 requests to
 * appropriate Android capability handlers.
 */
class AndroidCapabilityDispatcher(
    private val context: Context,
    private val transferClientProvider: () -> FileTransferClient?
) {
    var relayClientProvider: () -> RelayClient? = { null }
        set(value) {
            field = value
            fileHandler.relayClientProvider = value
            screenCaptureHandler.relayClientProvider = value
            cameraCaptureHandler.relayClientProvider = value
        }
    var transferStatusReporter: ((Map<String, Any?>) -> Unit)? = null
    val smartFilesHandler by lazy { AndroidSmartFilesHandler(context, fileHandler) }
    val workflowEngine by lazy { AndroidWorkflowEngine(context) }
    var notificationCanPostProvider: (() -> Boolean)? = null
    var notificationPosterOverride: ((title: String, message: String, intent: Intent, isSilent: Boolean) -> Boolean)? = null
    var audioVolumeSetterOverride: ((streamName: String, levelPercent: Int) -> Map<String, Any?>)? = null
    var ringerModeSetterOverride: ((modeName: String) -> Map<String, Any?>)? = null
    var dndHandlerFactory: (() -> DndHandler)? = null
    var clipboardBufferExecutor: (suspend (action: String, params: Map<String, Any?>) -> Pair<Map<String, Any?>?, String?>)? = null
    var stageDownloadHandler: ((sourceDeviceId: String, data: Map<String, Any?>) -> Pair<Map<String, Any?>?, SnowError?>)? = null
    private val stagedClipboardRelayFiles = ConcurrentHashMap<String, Pair<File, String>>()

    fun registerStagedClipboardFile(transferId: String, file: File, sha256: String) {
        val clean = transferId.trim()
        if (clean.isNotEmpty() && file.exists()) {
            stagedClipboardRelayFiles[clean] = file to sha256.trim().lowercase()
        }
    }

    fun consumeStagedClipboardFile(transferId: String): Pair<File, String>? =
        stagedClipboardRelayFiles.remove(transferId.trim())

    companion object {
        private const val TAG = "CapabilityDispatcher"
    }

    val batteryHandler = BatteryHandler(context)
    val ringerHandler = RingerHandler(context)
    val clipboardHandler = ClipboardHandler(context)
    val appLauncherHandler = AppLauncherHandler(context)
    val fileHandler = AndroidFileHandler(
        context = context,
        transferClientProvider = transferClientProvider
    )
    val messagingHandler = MessagingHandler(context)
    val mediaControlHandler = MediaControlHandler(context)
    val linkShareHandler = LinkShareHandler(context)
    val screenCaptureHandler = ScreenCaptureHandler(context, transferClientProvider)
    val cameraCaptureHandler = CameraCaptureHandler(context, transferClientProvider)
    val systemStatusHandler = SystemStatusHandler(context)

    var activePermissionProfile: String = "full_control"

    internal fun contextProviderForProfileCheck(): Context = context

    fun isActionAllowedByProfile(action: String): Boolean {
        val norm = activePermissionProfile.trim().lowercase()
        val telemetry = setOf(
            "battery_status", "android_battery", "android_battery_status", "snow_android_battery",
            "android_device_info", "snow_android_device_info",
            "android_audio_status", "snow_android_audio_status",
            "list_devices", "snow_list_devices",
            "mesh_topology", "snow_mesh_topology",
            "connection_diagnostics", "snow_connection_diagnostics",
            "device_storage_summary", "snow_device_storage_summary"
        )
        val clipboard = setOf(
            "clipboard_pull", "clipboard_push", "android_clipboard_pull",
            "android_clipboard_push", "android_clipboard_get", "snow_android_clipboard_get",
            "android_clipboard_set", "snow_android_clipboard_set",
            "clipboard_buffer_updated", "clipboard_buffer_list", "snow_clipboard_buffer_list",
            "clipboard_buffer_get", "snow_clipboard_buffer_get",
            "clipboard_buffer_add", "snow_clipboard_buffer_add",
            "clipboard_buffer_apply", "snow_clipboard_buffer_apply",
            "clipboard_search", "snow_clipboard_search", "clipboard_ack",
            "sync_clipboard", "snow_sync_clipboard"
        )
        val files = setOf(
            "file_list", "android_file_list", "file_send_request",
            "file_receive_request", "android_file_receive", "relay_file_pull",
            "file_stage_download", "desktop_file_stage_download",
            "ring_phone", "android_ring",
            "transfer_cancel", "file_transfer_cancel",
            "android_file_read", "snow_android_file_read",
            "android_file_write", "snow_android_file_write",
            "android_file_search", "snow_android_file_search",
            "smart_files", "snow_smart_files",
            "transfer_file", "snow_transfer_file"
        )
        val workflows = setOf(
            "workflow_manage", "snow_workflow_manage",
            "workflow_run", "snow_workflow_run"
        )
        return when (norm) {
            "not_allowed" -> false
            "clipboard_only" -> action in (telemetry + clipboard)
            "files_only" -> action in (telemetry + files)
            "files_and_clipboard" -> action in (telemetry + clipboard + files)
            "full_control" -> action in workflows || true
            else -> false // Fail closed on unknown tier
        }
    }

    /**
     * Centralized pre-execution contract check validating OS constraints, runtime
     * permissions, and foreground requirements before invoking any handler.
     *
     * Returns null if all execution contract requirements are satisfied.
     * Returns a structured rejection map if any requirement fails.
     */
    fun validateExecutionContract(action: String, data: Map<String, Any?>?): Map<String, Any?>? {
        if (!isActionAllowedByProfile(action)) {
            return mapOf(
                "success" to false,
                "status" to "PERMISSION_DENIED",
                "error" to "Action '$action' is blocked by permission profile '$activePermissionProfile'.",
                "remediation_hint" to "Switch permission profile to 'Full Control' in SNOW device settings."
            )
        }
        when (action) {
            "android_screenshot", "screen_capture" -> {
                if (!screenCaptureHandler.hasConsent()) {
                    val reqIntent = Intent(context, org.snow.ui.MainActivity::class.java).apply {
                        this.action = Intent.ACTION_MAIN
                        addCategory(Intent.CATEGORY_LAUNCHER)
                        flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                        putExtra("request_screen_capture", true)
                    }
                    ActionNotificationHelper.postActionNotification(
                        context = context,
                        title = "Screen Capture Requested",
                        content = "Your paired PC requested a one-time screen capture. Tap to review and grant permission.",
                        intent = reqIntent
                    )
                    return mapOf(
                        "success" to false,
                        "status" to "SCREEN_CAPTURE_CONSENT_REQUIRED",
                        "error" to "MediaProjection consent has not been granted by user. Action notification posted.",
                        "remediation_hint" to "Tap the notification on your Android device to authorize one-time screen capture."
                    )
                }
            }
            "android_camera_capture", "camera_capture" -> {
                if (!cameraCaptureHandler.hasCameraPermission()) {
                    val reqIntent = Intent(context, org.snow.ui.MainActivity::class.java).apply {
                        this.action = Intent.ACTION_MAIN
                        addCategory(Intent.CATEGORY_LAUNCHER)
                        flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                        putExtra("request_camera_capture", true)
                    }
                    if (ClipboardHandler.isAppInForeground) {
                        try {
                            context.startActivity(reqIntent)
                        } catch (_: Exception) {}
                    } else {
                        ActionNotificationHelper.postActionNotification(
                            context = context,
                            title = "Camera Photo Requested",
                            content = "Tap to grant camera permission and capture photo for PC",
                            intent = reqIntent
                        )
                    }
                    return mapOf(
                        "success" to false,
                        "status" to "CAMERA_PERMISSION_REQUIRED",
                        "error" to "Camera runtime permission has not been granted by user.",
                        "remediation_hint" to "Grant Camera permission in Android Settings."
                    )
                }
                if (!cameraCaptureHandler.isInteractionPermitted() && CameraCaptureHandler.mockBitmapProvider == null) {
                    val reqIntent = Intent(context, org.snow.ui.MainActivity::class.java).apply {
                        this.action = Intent.ACTION_MAIN
                        addCategory(Intent.CATEGORY_LAUNCHER)
                        flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                        putExtra("request_camera_capture", true)
                    }
                    if (ClipboardHandler.isAppInForeground) {
                        try {
                            context.startActivity(reqIntent)
                        } catch (_: Exception) {
                            ActionNotificationHelper.postActionNotification(
                                context = context,
                                title = "Camera Photo Requested",
                                content = "Tap to capture & send to PC",
                                intent = reqIntent
                            )
                        }
                        return mapOf(
                            "success" to false,
                            "status" to "FOREGROUND_USER_INTERACTION_REQUIRED",
                            "error" to "Camera shutter opened on phone; awaiting explicit user capture confirmation.",
                            "remediation_hint" to "Capture and confirm the photo on your phone camera screen."
                        )
                    } else {
                        ActionNotificationHelper.postActionNotification(
                            context = context,
                            title = "Camera Photo Requested",
                            content = "Tap to capture & send to PC",
                            intent = reqIntent
                        )
                        return mapOf(
                            "success" to false,
                            "status" to "FOREGROUND_USER_INTERACTION_REQUIRED",
                            "error" to "Camera capture requires SNOW to be in the foreground with active visible user interaction. Action notification posted.",
                            "remediation_hint" to "Tap 'Camera Photo Requested' on your phone to capture & send to PC."
                        )
                    }
                }
            }
            "clipboard_pull", "android_clipboard_get", "snow_android_clipboard_get" -> {
                if (!ClipboardHandler.isAppInForeground) {
                    return mapOf(
                        "success" to false,
                        "status" to "FOREGROUND_REQUIRED",
                        "error" to "Android OS requires SNOW to be in the foreground to access the clipboard.",
                        "remediation_hint" to "Bring SNOW to the foreground on the Android device."
                    )
                }
                val instantSyncEnabled = try {
                    context.getSharedPreferences(org.snow.ui.SnowUiRepository.PREFS_SETTINGS, android.content.Context.MODE_PRIVATE)
                        ?.getBoolean(org.snow.ui.SnowUiRepository.PREF_KEY_INSTANT_SYNC, true) ?: true
                } catch (_: Exception) {
                    true
                }
                if (!ClipboardHandler.isUserIntentGranted && !instantSyncEnabled) {
                    return mapOf(
                        "success" to false,
                        "status" to "USER_CONFIRMATION_REQUIRED",
                        "error" to "Explicit user confirmation is required to read Android clipboard.",
                        "remediation_hint" to "Confirm clipboard read intent on the Android device or enable Instant Sync in settings."
                    )
                }
            }
            "launch_app" -> {
                if (!ClipboardHandler.isAppInForeground &&
                    !appLauncherHandler.canLaunchFromBackgroundOverlay() &&
                    !ActionNotificationHelper.canPostNotifications(context)
                ) {
                    return mapOf(
                        "success" to false,
                        "status" to "FOREGROUND_REQUIRED",
                        "error" to "Background activity launch requires Notification permission for tap-to-open delivery.",
                        "remediation_hint" to "Enable Notifications for SNOW to open requested apps via tap-to-open notification."
                    )
                }
            }
            "send_message" -> {
                val mode = (data?.get("mode") as? String)?.trim()?.lowercase() ?: MessagingHandler.MODE_INTENT
                val userConfirmed = (data?.get("user_confirmed") as? Boolean) ?: false
                if (mode == MessagingHandler.MODE_SMS && !userConfirmed) {
                    return mapOf(
                        "success" to false,
                        "status" to "USER_CONFIRMATION_REQUIRED",
                        "error" to "Direct SMS dispatch requires explicit on-device user confirmation.",
                        "remediation_hint" to "Confirm SMS dispatch intent on the Android device."
                    )
                }
                if (!ClipboardHandler.isAppInForeground && !ActionNotificationHelper.canPostNotifications(context)) {
                    return mapOf(
                        "success" to false,
                        "status" to "FOREGROUND_REQUIRED",
                        "error" to "Background messaging compose restricted by Android OS. Notification permission is required to deliver tap action.",
                        "remediation_hint" to "Open SNOW on your phone or grant Notification permission in Android Settings to send messages."
                    )
                }
            }
        }
        return null
    }

    suspend fun dispatch(
        action: String,
        data: Map<String, Any?>?,
        serverHost: String = "127.0.0.1",
        defaultTransferPort: Int = 8766
    ): Pair<Map<String, Any?>?, SnowError?> {
        SafeLog.i(TAG, "Dispatching capability request action='$action'")

        // 1. Centralized execution contract check
        val contractViolation = validateExecutionContract(action, data)
        if (contractViolation != null) {
            val status = contractViolation["status"] as? String ?: "CONTRACT_VIOLATION"
            val errorMsg = contractViolation["error"] as? String ?: "Execution contract check failed."
            val hint = contractViolation["remediation_hint"] as? String ?: ""
            val code = when (status) {
                "FOREGROUND_REQUIRED",
                "RUNTIME_PERMISSION_REQUIRED",
                "PERMISSION_DENIED",
                "USER_CONFIRMATION_REQUIRED",
                "SCREEN_CAPTURE_CONSENT_REQUIRED",
                "CAMERA_PERMISSION_REQUIRED",
                "FOREGROUND_USER_INTERACTION_REQUIRED" -> ErrorCode.UNAUTHORIZED
                else -> ErrorCode.INVALID_PAYLOAD
            }
            return Pair(null, SnowError(code = code, message = "$status: $errorMsg ($hint)"))
        }

        // 2. Handler execution
        return when (action) {
            "battery_status", "android_battery", "android_battery_status", "snow_android_battery" -> {
                val res = batteryHandler.getBatteryStatus()
                Pair(res, null)
            }
            "ring_phone" -> {
                val duration = (data?.get("duration_seconds") as? Number)?.toInt() ?: RingerHandler.DEFAULT_DURATION_SECONDS
                val res = ringerHandler.ringPhone(duration)
                if (res["status"] == "success" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = res["error"] as? String ?: "Ring failed"))
                }
            }
            "clipboard_buffer_updated" -> {
                try {
                    org.snow.ui.SnowUiRepository.getInstance(context).fetchClipboardBuffer()
                } catch (_: Exception) {}
                Pair(mapOf("status" to "success", "action" to "clipboard_buffer_updated"), null)
            }
            "clipboard_push" -> {
                handleIncomingClipboardPush(
                    data = data,
                    serverHost = serverHost,
                    defaultTransferPort = defaultTransferPort,
                    transferClient = transferClientProvider()
                )
            }
            "clipboard_pull", "android_clipboard_get", "snow_android_clipboard_get" -> {
                val res = clipboardHandler.pullClipboard()
                if (res["status"] == "success" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    val errType = res["error"] as? String ?: "CLIPBOARD_PULL_FAILED"
                    val code = when (errType) {
                        "FOREGROUND_REQUIRED", "USER_CONFIRMATION_REQUIRED" -> ErrorCode.UNAUTHORIZED
                        else -> ErrorCode.INVALID_PAYLOAD
                    }
                    val msg = res["message"] as? String ?: errType
                    Pair(null, SnowError(code = code, message = "$errType: $msg"))
                }
            }
            "android_device_info", "snow_android_device_info" -> {
                Pair(systemStatusHandler.getDeviceInfo(), null)
            }
            "android_audio_status", "snow_android_audio_status" -> {
                Pair(systemStatusHandler.getAudioStatus(), null)
            }
            "android_file_read", "snow_android_file_read" -> {
                val res = fileHandler.readSafTextFile(data)
                if (res["status"] == "success") Pair(res, null) else {
                    val errType = res["status"] as? String ?: "ERROR"
                    val msg = res["error"] as? String ?: errType
                    val code = when (errType) {
                        "PATH_TRAVERSAL_DETECTED", "SAF_PERMISSION_REVOKED" -> ErrorCode.UNAUTHORIZED
                        "FILE_NOT_FOUND" -> ErrorCode.FILE_NOT_FOUND
                        else -> ErrorCode.INVALID_PAYLOAD
                    }
                    Pair(null, SnowError(code = code, message = "$errType: $msg"))
                }
            }
            "android_file_write", "snow_android_file_write" -> {
                val res = fileHandler.writeSafTextFile(data)
                if (res["status"] == "success") Pair(res, null) else {
                    val errType = res["status"] as? String ?: "ERROR"
                    val msg = res["error"] as? String ?: errType
                    val code = when (errType) {
                        "PATH_TRAVERSAL_DETECTED", "SAF_PERMISSION_REVOKED" -> ErrorCode.UNAUTHORIZED
                        else -> ErrorCode.INVALID_PAYLOAD
                    }
                    Pair(null, SnowError(code = code, message = "$errType: $msg"))
                }
            }
            "android_file_search", "snow_android_file_search" -> {
                val res = fileHandler.searchSafFileNames(data)
                if (res["status"] == "success") Pair(res, null) else {
                    val errType = res["status"] as? String ?: "ERROR"
                    val msg = res["error"] as? String ?: errType
                    val code = when (errType) {
                        "PATH_TRAVERSAL_DETECTED", "SAF_PERMISSION_REVOKED" -> ErrorCode.UNAUTHORIZED
                        else -> ErrorCode.INVALID_PAYLOAD
                    }
                    Pair(null, SnowError(code = code, message = "$errType: $msg"))
                }
            }
            "list_apps" -> {
                val limit = (data?.get("limit") as? Number)?.toInt() ?: AppLauncherHandler.DEFAULT_APP_LIMIT
                val res = appLauncherHandler.listApps(limit)
                if (res["status"] == "success" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = res["error"] as? String ?: "List apps failed"))
                }
            }
            "launch_app" -> {
                val packageName = data?.get("package_name") as? String
                val principal = data?.get("principal") as? String
                val res = appLauncherHandler.launchApp(packageName, principal)
                if (res["status"] == "success" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    val status = res["status"] as? String ?: "error"
                    val code = when (status) {
                        "POLICY_DENIED" -> ErrorCode.UNAUTHORIZED
                        "PERMISSION_DENIED" -> ErrorCode.UNAUTHORIZED
                        "FOREGROUND_REQUIRED" -> ErrorCode.UNAUTHORIZED
                        "MALFORMED_PACKAGE_NAME" -> ErrorCode.INVALID_PAYLOAD
                        else -> ErrorCode.FILE_NOT_FOUND
                    }
                    Pair(null, SnowError(code = code, message = "$status: ${res["message"] ?: res["error"] ?: "App launch failed"}"))
                }
            }
            "file_send_request" -> {
                val res = fileHandler.handleFileSendRequest(
                    data = data,
                    serverHost = serverHost,
                    defaultTransferPort = defaultTransferPort,
                    completionNotifier = transferStatusReporter
                )
                if (res["status"] == "success" || res["status"] == "accepted" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = res["error"] as? String ?: "File receive failed"))
                }
            }
            "transfer_cancel", "file_transfer_cancel" -> {
                val transferId = (data?.get("transfer_id") as? String)?.trim().orEmpty()
                if (transferId.isBlank()) {
                    Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "transfer_id is required"))
                } else {
                    val cancelled = fileHandler.cancelTransfer(transferId)
                    Pair(mapOf("status" to "cancelled", "transfer_id" to transferId, "cancelled" to cancelled), null)
                }
            }
            "file_receive_request" -> {
                val res = fileHandler.handleFileReceiveRequest(data, serverHost, defaultTransferPort)
                if (res["status"] == "success" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    Pair(null, SnowError(code = ErrorCode.FILE_NOT_FOUND, message = res["error"] as? String ?: "File send failed"))
                }
            }
            "relay_file_pull" -> {
                val res = fileHandler.handleRelayFilePull(data, defaultSourcePeerId = serverHost)
                if (res["status"] == "success" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    val code = if ((res["error"] as? String)?.contains("FILE_NOT_FOUND") == true) {
                        ErrorCode.FILE_NOT_FOUND
                    } else {
                        ErrorCode.INTERNAL_ERROR
                    }
                    Pair(null, SnowError(code = code, message = res["error"] as? String ?: "Relay file pull failed"))
                }
            }
            "send_message" -> {
                val recipient = data?.get("recipient") as? String
                val message = data?.get("message") as? String
                val mode = (data?.get("mode") as? String) ?: MessagingHandler.MODE_INTENT
                val userConfirmed = (data?.get("user_confirmed") as? Boolean) ?: false
                val res = messagingHandler.sendMessage(recipient, message, mode, userConfirmed)
                if (res["status"] == "success" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    val err = res["error"] as? String ?: "SEND_FAILED"
                    val isPerm = err in setOf("PERMISSION_REQUIRED", "USER_CONFIRMATION_REQUIRED", "FOREGROUND_REQUIRED", "UNSUPPORTED_MODE")
                    val code = if (isPerm) ErrorCode.UNAUTHORIZED else ErrorCode.INVALID_PAYLOAD
                    Pair(null, SnowError(code = code, message = "$err: ${res["message"] ?: res["error"] ?: "Send message failed"}"))
                }
            }
            "file_list" -> {
                val res = fileHandler.handleFileList(data)
                Pair(res, null)
            }
            "notifications_list" -> {
                val isOpted = org.snow.service.SnowNotificationListenerService.isOptedIn(context)
                val isGranted = org.snow.service.SnowNotificationListenerService.isNotificationServiceEnabled(context)
                if (!isGranted) {
                    Pair(mapOf("status" to "PERMISSION_NOT_GRANTED", "error" to "Notification access not granted in Android system settings.", "notifications" to emptyList<Any>(), "count" to 0), null)
                } else if (!isOpted) {
                    Pair(mapOf("status" to "SYNC_OPT_OUT", "error" to "Notification synchronization is disabled in SNOW settings.", "notifications" to emptyList<Any>(), "count" to 0), null)
                } else {
                    var notifs = org.snow.service.SnowNotificationListenerService.liveNotifications
                    if (notifs.isEmpty()) {
                        org.snow.service.SnowNotificationListenerService.instance?.refreshActiveNotifications()
                        notifs = org.snow.service.SnowNotificationListenerService.liveNotifications
                    }
                    Pair(mapOf("status" to "success", "notifications" to notifs, "count" to notifs.size), null)
                }
            }
            "notification_dismiss" -> {
                val key = data?.get("key") as? String ?: ""
                if (key.isBlank()) {
                    Pair(mapOf("status" to "error", "error" to "Notification key is required."), null)
                } else {
                    val res = org.snow.service.SnowNotificationListenerService.dismissNotification(key)
                    Pair(res, null)
                }
            }
            "notification_reply" -> {
                val key = (data?.get("key") as? String)
                    ?: (data?.get("notification_key") as? String)
                    ?: ""
                val text = (data?.get("text") as? String)
                    ?: (data?.get("reply_text") as? String)
                    ?: ""
                if (key.isBlank() || text.isBlank()) {
                    Pair(mapOf("status" to "error", "error" to "Notification key and non-empty reply text are required."), null)
                } else {
                    val res = org.snow.service.SnowNotificationListenerService.replyToNotification(key, text)
                    Pair(res, null)
                }
            }
            "whatsapp_send", "android_whatsapp_send", "snow_android_whatsapp_send" -> {
                val recipient = data?.get("recipient") as? String
                val message = data?.get("message") as? String
                val userConfirmed = (data?.get("user_confirmed") as? Boolean) ?: false
                val res = WhatsAppHandler(context).composeWhatsApp(recipient, message, userConfirmed)
                Pair(res, null)
            }
            "android_dnd_toggle", "snow_android_dnd_toggle", "dnd_toggle" -> {
                val enabled = data?.get("enabled") as? Boolean
                if (enabled == null) {
                    Pair(mapOf("status" to "error", "error" to "INVALID_ARGUMENT", "message" to "Boolean 'enabled' is required."), null)
                } else {
                    val res = (dndHandlerFactory?.invoke() ?: DndHandler(context)).toggleDnd(enabled)
                    Pair(res, null)
                }
            }
            "android_clipboard_set", "snow_android_clipboard_set" -> {
                val res = clipboardHandler.pushClipboard(data?.get("text") as? String)
                if (res["status"] == "success" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = res["error"] as? String ?: "Clipboard push failed"))
                }
            }
            "media_control" -> {
                val act = data?.get("action") as? String
                val volValue = data?.get("value") as? Number
                val res = mediaControlHandler.handleMediaControl(act, volValue)
                Pair(res, null)
            }
            "system_volume_set", "snow_system_volume_set" -> {
                val lvl = (data?.get("level") as? Number)?.toInt()
                if (lvl == null || lvl !in 0..100) {
                    Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "INVALID_VOLUME_LEVEL: Volume 'level' must be integer 0..100."))
                } else {
                    val res = executeVolumeSet("media", lvl)
                    if (res["status"] == "success" || res["success"] == true) {
                        Pair(res, null)
                    } else {
                        Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = (res["error"] ?: "Volume update failed").toString()))
                    }
                }
            }
            "share_link", "android_open_url", "snow_android_open_url", "web_open", "snow_web_open", "youtube_play", "snow_youtube_play" -> {
                val url = data?.get("url") as? String
                val text = data?.get("text") as? String
                val res = linkShareHandler.handleShareLink(url, text)
                Pair(res, null)
            }
            "android_notify", "snow_android_notify" -> {
                executeAndroidNotify(data)
            }
            "android_device_controls", "snow_android_device_controls" -> {
                executeAndroidDeviceControls(data)
            }
            "smart_files", "snow_smart_files" -> {
                val sub = (data?.get("action") as? String)?.trim().orEmpty()
                val res = smartFilesHandler.handleSmartFiles(sub, data)
                if (res["status"] == "success" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    val errStatus = (res["status"] as? String ?: "ERROR")
                    val errMsg = (res["error"] ?: res["message"] ?: errStatus).toString()
                    val code = when (errStatus) {
                        "ZIP_SLIP_DETECTED", "SYMLINK_FORBIDDEN", "PATH_TRAVERSAL_DETECTED", "SAF_PERMISSION_REVOKED" -> ErrorCode.UNAUTHORIZED
                        "FILE_NOT_FOUND", "NOT_FOUND" -> ErrorCode.FILE_NOT_FOUND
                        else -> ErrorCode.INVALID_PAYLOAD
                    }
                    Pair(null, SnowError(code = code, message = "$errStatus: $errMsg"))
                }
            }
            "android_screenshot", "screen_capture" -> {
                val rc = relayClientProvider()
                val relayMode = (data?.get("relay_mode") as? Boolean) == true ||
                    serverHost.equals("relay", ignoreCase = true) ||
                    (rc != null && rc.isPeerTunnelEstablished(serverHost))
                val targetPeer = (data?.get("relay_source_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: (data?.get("origin_device_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: (if (rc != null && rc.isPeerTunnelEstablished(serverHost)) serverHost else "")
                val res = screenCaptureHandler.captureScreen(
                    serverHost = serverHost,
                    transferPort = defaultTransferPort,
                    relayMode = relayMode,
                    targetPeerId = targetPeer
                )
                if (res["success"] == true) {
                    Pair(res, null)
                } else {
                    val code = if (res["status"] == "SCREEN_CAPTURE_CONSENT_REQUIRED") ErrorCode.UNAUTHORIZED else ErrorCode.INTERNAL_ERROR
                    Pair(null, SnowError(code = code, message = "${res["status"]}: ${res["error"] ?: "Screen capture failed"}"))
                }
            }
            "android_camera_capture", "camera_capture" -> {
                val rc = relayClientProvider()
                val relayMode = (data?.get("relay_mode") as? Boolean) == true ||
                    serverHost.equals("relay", ignoreCase = true) ||
                    (rc != null && rc.isPeerTunnelEstablished(serverHost))
                val targetPeer = (data?.get("relay_source_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: (data?.get("origin_device_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                    ?: (if (rc != null && rc.isPeerTunnelEstablished(serverHost)) serverHost else "")
                val res = cameraCaptureHandler.capturePhoto(
                    serverHost = serverHost,
                    transferPort = defaultTransferPort,
                    relayMode = relayMode,
                    targetPeerId = targetPeer
                )
                if (res["success"] == true) {
                    Pair(res, null)
                } else {
                    val code = when (res["status"]) {
                        "CAMERA_PERMISSION_REQUIRED", "FOREGROUND_USER_INTERACTION_REQUIRED" -> ErrorCode.UNAUTHORIZED
                        else -> ErrorCode.INTERNAL_ERROR
                    }
                    Pair(null, SnowError(code = code, message = "${res["status"]}: ${res["error"] ?: "Camera capture failed"}"))
                }
            }
            "screen_stream_stop", "android_screen_stream_stop" -> {
                org.snow.service.SnowForegroundService.stopScreenShare(context)
                Pair(mapOf("status" to "success", "action" to "screen_stream_stop"), null)
            }
            "screen_stream_event" -> {
                try {
                    org.snow.ui.SnowUiRepository.getInstance(context).onScreenStreamEvent(data ?: emptyMap())
                } catch (_: Exception) {}
                Pair(mapOf("status" to "success", "action" to "screen_stream_event"), null)
            }
            "screen_stream_status" -> {
                val active = org.snow.ui.SnowUiRepository.getInstance(context).screenShareState.value
                Pair(mapOf("status" to "success", "state" to active.name), null)
            }
            "desktop_file_stage_download", "file_stage_download" -> {
                val handler = stageDownloadHandler
                if (handler != null) {
                    val srcId = (data?.get("relay_source_id") as? String)?.trim()?.takeIf { it.isNotEmpty() }
                        ?: (data?.get("peer_device_id") as? String)?.trim()?.takeIf { it.isNotEmpty() }
                        ?: (data?.get("origin_device_id") as? String)?.trim()?.takeIf { it.isNotEmpty() }
                        ?: (data?.get("device_id") as? String)?.trim()?.takeIf { it.isNotEmpty() }
                        ?: serverHost
                    handler.invoke(srcId, data ?: emptyMap())
                } else {
                    Pair(
                        null,
                        SnowError(code = ErrorCode.DEVICE_NOT_FOUND, message = "Peer Host file staging handler is inactive.")
                    )
                }
            }
            "clipboard_search", "snow_clipboard_search",
            "clipboard_buffer_list", "snow_clipboard_buffer_list",
            "clipboard_buffer_get", "snow_clipboard_buffer_get",
            "clipboard_buffer_add", "snow_clipboard_buffer_add",
            "clipboard_buffer_apply", "snow_clipboard_buffer_apply",
            "sync_clipboard", "snow_sync_clipboard" -> {
                val canonicalAction = action.removePrefix("snow_")
                val exec = clipboardBufferExecutor ?: { act, params ->
                    try {
                        org.snow.ui.SnowUiRepository.getInstance(context)
                            .executeLocalClipboardBufferAction(act, params)
                    } catch (e: Exception) {
                        null to "CLIPBOARD_BUFFER_UNAVAILABLE: ${e.message ?: "Clipboard buffer executor unavailable."}"
                    }
                }
                val (res, errMsg) = exec.invoke(canonicalAction, data ?: emptyMap())
                if (errMsg == null && res != null) {
                    Pair(res, null)
                } else {
                    val errStatus = errMsg?.substringBefore(':')?.trim().orEmpty()
                    val code = when (errStatus) {
                        "NOT_FOUND", "FILE_NOT_FOUND" -> ErrorCode.FILE_NOT_FOUND
                        "PERMISSION_DENIED", "UNAUTHORIZED" -> ErrorCode.UNAUTHORIZED
                        "DEVICE_OFFLINE" -> ErrorCode.DEVICE_NOT_FOUND
                        else -> ErrorCode.INVALID_PAYLOAD
                    }
                    Pair(null, SnowError(code = code, message = errMsg ?: "Clipboard buffer action '$canonicalAction' failed."))
                }
            }
            "workflow_manage", "snow_workflow_manage",
            "workflow_run", "snow_workflow_run" -> {
                executeDispatchedWorkflow(action, data, serverHost, defaultTransferPort)
            }
            "approval_event" -> {
                val eventType = data?.get("event_type") as? String ?: ""
                val appReq = data?.get("request") as? Map<*, *>
                val reqId = appReq?.get("request_id") as? String ?: ""
                if (eventType == "APPROVAL_REQUESTED" && reqId.isNotBlank() && appReq != null) {
                    val principal = appReq["principal"] as? String ?: "AI Assistant"
                    val operation = appReq["action"] as? String ?: "Operation"
                    val riskLevel = appReq["risk_level"] as? String ?: "MEDIUM"
                    ActionNotificationHelper.postApprovalNotification(
                        context = context,
                        requestId = reqId,
                        principal = principal,
                        operation = operation,
                        riskLevel = riskLevel,
                    )
                } else if ((eventType == "APPROVAL_RESOLVED" || eventType == "APPROVAL_EXPIRED") && reqId.isNotBlank()) {
                    ActionNotificationHelper.cancelApprovalNotification(context, reqId)
                }
                try {
                    org.snow.ui.SnowUiRepository.getInstance(context).onApprovalEventReceived()
                } catch (_: Exception) {}
                Pair(mapOf("status" to "success"), null)
            }
            else -> {
                Pair(
                    null,
                    SnowError(
                        code = ErrorCode.UNSUPPORTED_ACTION,
                        message = "Unsupported action '$action' on Android client."
                    )
                )
            }
        }
    }

    suspend fun handleIncomingClipboardPush(
        data: Map<String, Any?>?,
        serverHost: String,
        defaultTransferPort: Int,
        transferClient: FileTransferClient?,
        repoOverride: org.snow.ui.SnowUiRepository? = null,
        clipboardHandlerOverride: ClipboardHandler? = null,
        imageClipApplierOverride: ((File, String) -> Unit)? = null
    ): Pair<Map<String, Any?>?, SnowError?> {
        val repo = repoOverride ?: try {
            org.snow.ui.SnowUiRepository.getInstance(context)
        } catch (_: Exception) {
            null
        }
        val originDeviceId = (data?.get("origin_device_id") as? String)?.trim()
        val eventId = (data?.get("event_id") as? String)?.trim() ?: ""
        val seq = (data?.get("seq") as? Number)?.toLong() ?: 0L

        if (repo != null && repo.isSelfOriginClipboardEvent(originDeviceId)) {
            SafeLog.i(TAG, "Suppressed self-origin clipboard_push echo (event=$eventId).")
            return Pair(mapOf("status" to "success", "ignored_echo" to true), null)
        }
        val sourceCaller = (data?.get("relay_source_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
            ?: (data?.get("peer_device_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
            ?: originDeviceId?.takeIf { it.isNotBlank() }
            ?: serverHost
        if (repo != null && repo.isClipboardEventSeen(eventId, originDeviceId ?: sourceCaller)) {
            SafeLog.i(TAG, "Suppressed duplicate inbound clipboard_push (event=$eventId, origin=$originDeviceId).")
            return Pair(mapOf("status" to "success", "ignored_duplicate" to true), null)
        }

        val type = (data?.get("type") as? String)?.trim()?.lowercase() ?: "text"
        val rc = relayClientProvider()
        val isRelayCtx = (data?.get("relay_mode") as? Boolean) == true ||
            (data?.get("relay_staged") as? Boolean) == true ||
            serverHost.equals("relay", ignoreCase = true) ||
            (rc != null && rc.isPeerTunnelEstablished(serverHost))
        if (type == "file" || type == "file_bundle") {
            if (repo == null || (!isRelayCtx && (transferClient == null || serverHost.isBlank()))) {
                return Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = "Transfer client or repository not ready"))
            }
            val bundleResult = repo.handleIncomingClipboardFilePush(
                data = data ?: emptyMap(),
                transferClient = transferClient ?: FileTransferClient(context, ""),
                serverHost = serverHost,
                defaultTransferPort = defaultTransferPort
            )
            return if (bundleResult.isSuccess) {
                val saved = bundleResult.getOrNull().orEmpty()
                Pair(
                    mapOf(
                        "status" to "success",
                        "type" to type,
                        "saved_files" to saved,
                        "file_count" to saved.size
                    ),
                    null
                )
            } else {
                Pair(
                    null,
                    SnowError(
                        code = ErrorCode.INTERNAL_ERROR,
                        message = bundleResult.exceptionOrNull()?.message ?: "Failed saving clipboard files"
                    )
                )
            }
        }

        if (type == "image") {
            val transferId = data?.get("transfer_id") as? String
            val sha256 = data?.get("sha256") as? String ?: ""
            val declaredSize = (data?.get("size") as? Number)?.toLong() ?: 0L
            if (declaredSize > ClipboardHandler.MAX_IMAGE_BYTES) {
                return Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "Clipboard image exceeds 15 MiB limit"))
            }
            val transferPort = (data?.get("transfer_port") as? Number)?.toInt() ?: defaultTransferPort
            val mimeType = (data?.get("mime_type") as? String)?.lowercase() ?: "image/png"
            val ext = if (mimeType.contains("jpeg") || mimeType.contains("jpg")) "jpg" else "png"
            val cacheDir = ClipboardHandler.getClipboardCacheDir(context)
            val fileName = "clip_${sha256.take(16)}.$ext"
            val localFile = File(cacheDir, fileName)
            ClipboardHandler.pruneImageCache(cacheDir, preserveFileName = fileName)

            // Check relay-staged clipboard file first
            var dlRes: FileTransferClient.TransferResult? = null
            if (!transferId.isNullOrBlank()) {
                var stagedPair = consumeStagedClipboardFile(transferId)
                if (stagedPair == null && isRelayCtx) {
                    val waitEnd = System.currentTimeMillis() + 2_000L
                    while (stagedPair == null && System.currentTimeMillis() < waitEnd) {
                        delay(50L)
                        stagedPair = consumeStagedClipboardFile(transferId)
                    }
                }
                if (stagedPair != null) {
                    val (stagedF, stagedSha) = stagedPair
                    val actualSha = try { FileTransferClient.computeSha256(stagedF) } catch (_: Exception) { stagedSha }
                    if (sha256.isBlank() || actualSha.equals(sha256, ignoreCase = true)) {
                        stagedF.copyTo(localFile, overwrite = true)
                        try { stagedF.delete() } catch (_: Exception) {}
                        dlRes = FileTransferClient.TransferResult.Success(transferId = transferId, sha256 = actualSha, file = localFile)
                    } else {
                        try { stagedF.delete() } catch (_: Exception) {}
                    }
                }
            }

            if (dlRes == null) {
                if (!isRelayCtx && transferClient != null && !transferId.isNullOrBlank() && serverHost.isNotBlank()) {
                    val dlTargetId = (data?.get("peer_device_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                        ?: (data?.get("relay_source_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                        ?: originDeviceId?.takeIf { it.isNotBlank() }
                    dlRes = transferClient.downloadFile(
                        serverHost = serverHost,
                        transferPort = transferPort,
                        transferId = transferId,
                        destinationFile = localFile,
                        expectedSha256 = sha256,
                        targetDeviceId = dlTargetId
                    )
                }
                if (dlRes !is FileTransferClient.TransferResult.Success && !transferId.isNullOrBlank() && rc != null && rc.isSessionAndTunnelVerified()) {
                    val pullPeer = (data?.get("relay_source_id") as? String)?.trim()?.takeIf { it.isNotBlank() }
                        ?: originDeviceId?.takeIf { rc.isPeerTunnelEstablished(it) }
                        ?: (if (rc.isPeerTunnelEstablished(serverHost)) serverHost else "")
                        ?: rc.targetPeerId
                    if (pullPeer.isNotBlank()) {
                        val pullResp = rc.sendRequestAwait(pullPeer, "relay_file_pull", mapOf("transfer_id" to transferId, "sha256" to sha256, "file_name" to fileName), 15_000L)
                        if (pullResp != null && pullResp.isSuccess) {
                            val waitEnd = System.currentTimeMillis() + 10_000L
                            var staged = consumeStagedClipboardFile(transferId)
                            while (staged == null && System.currentTimeMillis() < waitEnd) {
                                delay(60L)
                                staged = consumeStagedClipboardFile(transferId)
                            }
                            if (staged != null && (sha256.isBlank() || staged.second.equals(sha256, true))) {
                                staged.first.copyTo(localFile, overwrite = true)
                                try { staged.first.delete() } catch (_: Exception) {}
                                dlRes = FileTransferClient.TransferResult.Success(transferId = transferId, sha256 = staged.second, file = localFile)
                            }
                        }
                    }
                }
            }
            if (dlRes !is FileTransferClient.TransferResult.Success) {
                if (transferClient == null && !isRelayCtx) {
                    return Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = "Transfer client not ready"))
                }
                return Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = "Failed downloading clipboard image"))
            }
            if (dlRes.file.length() > ClipboardHandler.MAX_IMAGE_BYTES) {
                dlRes.file.delete()
                return Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "Downloaded image exceeds 15 MiB limit"))
            }
            return try {
                val resolvedMime = if (ext == "jpg") "image/jpeg" else "image/png"
                val effSha = sha256.ifBlank { dlRes.sha256 }
                val computedCanonical = CanonicalImageDigest.computeFromFile(dlRes.file)
                    ?: (data?.get("canonical_sha256") as? String)?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
                val itemId = (data?.get("item_id") as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    ?: eventId.ifBlank { "cb_${effSha.take(16)}" }
                val effectiveOrigin = originDeviceId?.takeIf { it.isNotBlank() } ?: sourceCaller

                // Record dedup & cache preview BEFORE writing system clipboard so listeners never echo it
                repo?.recordIncomingClipboardImageSha256(effSha, computedCanonical)
                repo?.markClipboardEventSeen(eventId.ifBlank { itemId }, effectiveOrigin)
                repo?.cacheAndStoreIncomingClipboardImage(
                    itemId = itemId,
                    sourceFile = dlRes.file,
                    ext = ext,
                    sourceDevice = sourceCaller,
                    sizeBytes = dlRes.file.length(),
                    eventId = eventId.ifBlank { itemId },
                    seq = seq,
                    originDeviceId = effectiveOrigin,
                    sha256 = effSha,
                    mimeType = resolvedMime
                )

                if (imageClipApplierOverride != null) {
                    withContext(Dispatchers.Main) {
                        imageClipApplierOverride.invoke(dlRes.file, resolvedMime)
                    }
                } else {
                    val contentUri = FileProvider.getUriForFile(
                        context,
                        "${context.packageName}.fileprovider",
                        dlRes.file
                    )
                    withContext(Dispatchers.Main) {
                        val clip = ClipData(
                            android.content.ClipDescription("SNOW Image", arrayOf(resolvedMime)),
                            ClipData.Item(contentUri)
                        )
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(clip)
                    }
                    ClipboardHandler.grantImeUriPermission(context, contentUri)
                    val isUserInitiated = (data?.get("user_initiated") == true)
                    ClipboardHandler.postShareFallbackNotification(
                        context,
                        contentUri,
                        resolvedMime,
                        isUserInitiated = isUserInitiated
                    )
                }
                if (seq > 0L && eventId.isNotBlank()) {
                    repo?.sendClipboardAck(seq, eventId)
                }
                repo?.onInboundPeerClipboardEvent(sourceCaller, "clipboard_push", data ?: emptyMap(), skipSeenCheck = true)
                SafeLog.i(TAG, "Pushed image to Android clipboard via FileProvider ($resolvedMime).")
                Pair(mapOf("status" to "success", "type" to "image"), null)
            } catch (e: Exception) {
                SafeLog.e(TAG, "Failed placing image on Android clipboard: ${e.message}", e)
                Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = "Failed setting image clip"))
            }
        }

        val text = data?.get("text") as? String
        if (!ClipboardHandler.isTextWithinLimit(text)) {
            return Pair(
                null,
                SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "Clipboard text missing or exceeds 64 KiB limit.")
            )
        }
        val effectiveOrigin = originDeviceId?.takeIf { it.isNotBlank() } ?: sourceCaller
        // Record dedup BEFORE writing system clipboard so OnPrimaryClipChangedListener cannot echo it
        repo?.recordIncomingClipboardText(text)
        repo?.markClipboardEventSeen(eventId, effectiveOrigin)
        val effectiveClipboard = clipboardHandlerOverride ?: clipboardHandler
        val res = effectiveClipboard.pushClipboard(text)
        return if (res["status"] == "success" || res["success"] == true) {
            try {
                if (seq > 0L && eventId.isNotBlank()) {
                    repo?.sendClipboardAck(seq, eventId)
                }
                repo?.onInboundPeerClipboardEvent(sourceCaller, "clipboard_push", data ?: emptyMap(), skipSeenCheck = true)
            } catch (_: Exception) {}
            Pair(res, null)
        } else {
            Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = res["error"] as? String ?: "Clipboard push failed"))
        }
    }

    private fun executeAndroidNotify(data: Map<String, Any?>?): Pair<Map<String, Any?>?, SnowError?> {
        val title = (data?.get("title") as? String)?.trim().orEmpty()
        val message = (data?.get("message") as? String)?.trim().orEmpty()
        if (title.isEmpty() || message.isEmpty()) {
            return Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "INVALID_ARGUMENT: Both 'title' and 'message' are required."))
        }
        val cleanTitle = title.take(120)
        val cleanMsg = message.take(1000)
        val rawUrl = (data?.get("url") as? String)?.trim()?.takeIf { it.isNotEmpty() }
        val cleanUrl = if (rawUrl != null) {
            if (rawUrl.contains("\n") || rawUrl.contains("\r") || rawUrl.contains("\u0000")) {
                return Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "MALFORMED_URL: URL contains control characters."))
            }
            val parsed = try {
                java.net.URI(rawUrl)
            } catch (_: Exception) {
                return Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "MALFORMED_URL: Invalid URL syntax."))
            }
            val scheme = parsed.scheme?.lowercase().orEmpty()
            if (scheme !in setOf("http", "https") || parsed.host.isNullOrBlank()) {
                return Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "INVALID_URL_SCHEME: Only http:// and https:// URLs with a valid host are allowed."))
            }
            rawUrl
        } else {
            null
        }

        val canPost = notificationCanPostProvider?.invoke()
            ?: ActionNotificationHelper.canPostNotifications(context)
        if (!canPost) {
            return Pair(
                null,
                SnowError(
                    code = ErrorCode.UNAUTHORIZED,
                    message = "RUNTIME_PERMISSION_REQUIRED: Android POST_NOTIFICATIONS permission or app notifications toggle is disabled."
                )
            )
        }

        val silent = (data?.get("silent") as? Boolean) == true
        val tapIntent = if (cleanUrl != null) {
            Intent(Intent.ACTION_VIEW, Uri.parse(cleanUrl)).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        } else {
            try {
                context.packageManager?.getLaunchIntentForPackage(context.packageName)?.apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                } ?: Intent()
            } catch (_: Throwable) {
                Intent()
            }
        }

        val posted = notificationPosterOverride?.invoke(cleanTitle, cleanMsg, tapIntent, silent)
            ?: ActionNotificationHelper.postActionNotification(
                context = context,
                title = cleanTitle,
                content = cleanMsg,
                intent = tapIntent,
                isSilent = silent
            )
        return if (posted) {
            Pair(
                linkedMapOf<String, Any?>(
                    "status" to "success",
                    "success" to true,
                    "title" to cleanTitle,
                    "message" to cleanMsg,
                    "url" to cleanUrl,
                    "silent" to silent
                ),
                null
            )
        } else {
            Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = "NOTIFICATION_POST_FAILED: Failed posting Android notification."))
        }
    }

    private fun executeVolumeSet(streamName: String, levelPercent: Int): Map<String, Any?> {
        val normStream = when (streamName.trim().lowercase()) {
            "music", "media", "" -> "media"
            "ring", "alarm", "notification" -> streamName.trim().lowercase()
            else -> return mapOf(
                "status" to "error",
                "error" to "INVALID_ARGUMENT",
                "message" to "Unsupported audio stream '$streamName'. Allowed: media, ring, alarm, notification."
            )
        }
        audioVolumeSetterOverride?.let { override ->
            return override.invoke(normStream, levelPercent.coerceIn(0, 100))
        }
        val appCtx = try {
            context.applicationContext ?: context
        } catch (_: Throwable) {
            context
        }
        val am = appCtx.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            ?: return mapOf("status" to "error", "error" to "AUDIO_UNAVAILABLE", "message" to "AudioManager is unavailable.")
        val streamType = when (normStream) {
            "ring" -> AudioManager.STREAM_RING
            "alarm" -> AudioManager.STREAM_ALARM
            "notification" -> AudioManager.STREAM_NOTIFICATION
            else -> AudioManager.STREAM_MUSIC
        }
        val uiFlags = if (ClipboardHandler.isAppInForeground) AudioManager.FLAG_SHOW_UI else 0
        return try {
            val bounded = levelPercent.coerceIn(0, 100)
            val maxVol = am.getStreamMaxVolume(streamType).coerceAtLeast(1)
            val targetIdx = kotlin.math.round((bounded * maxVol) / 100.0).toInt().coerceIn(0, maxVol)
            am.setStreamVolume(streamType, targetIdx, uiFlags)
            mapOf(
                "status" to "success",
                "success" to true,
                "action" to "set_volume",
                "stream" to normStream,
                "level" to bounded,
                "volume_index" to targetIdx,
                "max_index" to maxVol
            )
        } catch (e: SecurityException) {
            mapOf("status" to "error", "error" to "RUNTIME_PERMISSION_REQUIRED", "message" to (e.message ?: "Do Not Disturb access required to adjust ringer volume."))
        } catch (e: Exception) {
            mapOf("status" to "error", "error" to "AUDIO_ERROR", "message" to (e.message ?: "Failed setting stream volume."))
        }
    }

    private suspend fun executeAndroidDeviceControls(data: Map<String, Any?>?): Pair<Map<String, Any?>?, SnowError?> {
        val sub = ((data?.get("action") as? String) ?: "status").trim().lowercase()
        return when (sub) {
            "status" -> Pair(systemStatusHandler.getAudioStatus() + mapOf("success" to true, "action" to "status"), null)
            "set_volume" -> {
                val lvl = (data?.get("level") as? Number)?.toInt()
                if (lvl == null || lvl !in 0..100) {
                    return Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "INVALID_ARGUMENT: 'level' must be integer 0..100."))
                }
                val stream = ((data["stream"] as? String) ?: "media").trim().lowercase()
                val res = executeVolumeSet(stream, lvl)
                if (res["status"] == "success" || res["success"] == true) {
                    Pair(res, null)
                } else {
                    val errCode = if (res["error"] == "RUNTIME_PERMISSION_REQUIRED") ErrorCode.UNAUTHORIZED else ErrorCode.INVALID_PAYLOAD
                    Pair(null, SnowError(code = errCode, message = "${res["error"]}: ${res["message"] ?: "Volume update failed"}"))
                }
            }
            "set_ringer_mode" -> {
                val modeRaw = ((data?.get("ringer_mode") as? String) ?: (data?.get("mode") as? String) ?: "")
                    .trim().lowercase()
                if (modeRaw !in setOf("normal", "vibrate", "silent")) {
                    return Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "INVALID_ARGUMENT: 'ringer_mode' must be normal, vibrate, or silent."))
                }
                ringerModeSetterOverride?.let { override ->
                    val ov = override.invoke(modeRaw)
                    return if (ov["status"] == "success" || ov["success"] == true) {
                        Pair(ov, null)
                    } else {
                        val c = if (ov["error"] == "RUNTIME_PERMISSION_REQUIRED") ErrorCode.UNAUTHORIZED else ErrorCode.INTERNAL_ERROR
                        Pair(null, SnowError(code = c, message = "${ov["error"]}: ${ov["message"] ?: "Ringer update failed"}"))
                    }
                }
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                if (modeRaw == "silent" && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && nm?.isNotificationPolicyAccessGranted != true) {
                    return Pair(
                        null,
                        SnowError(
                            code = ErrorCode.UNAUTHORIZED,
                            message = "RUNTIME_PERMISSION_REQUIRED: Notification Policy Access (DND) is required before switching Android ringer to silent."
                        )
                    )
                }
                val appCtx = try {
                    context.applicationContext ?: context
                } catch (_: Throwable) {
                    context
                }
                val am = appCtx.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
                    ?: return Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = "AudioManager unavailable."))
                val targetConst = when (modeRaw) {
                    "normal" -> AudioManager.RINGER_MODE_NORMAL
                    "vibrate" -> AudioManager.RINGER_MODE_VIBRATE
                    else -> AudioManager.RINGER_MODE_SILENT
                }
                try {
                    am.ringerMode = targetConst
                    val readBack = when (am.ringerMode) {
                        AudioManager.RINGER_MODE_NORMAL -> "normal"
                        AudioManager.RINGER_MODE_VIBRATE -> "vibrate"
                        AudioManager.RINGER_MODE_SILENT -> "silent"
                        else -> modeRaw
                    }
                    Pair(
                        mapOf(
                            "status" to "success",
                            "success" to true,
                            "action" to "set_ringer_mode",
                            "requested_mode" to modeRaw,
                            "ringer_mode" to readBack
                        ),
                        null
                    )
                } catch (e: SecurityException) {
                    Pair(null, SnowError(code = ErrorCode.UNAUTHORIZED, message = "RUNTIME_PERMISSION_REQUIRED: ${e.message ?: "Ringer mode update denied."}"))
                }
            }
            "set_dnd" -> {
                val enabled = data?.get("enabled") as? Boolean
                    ?: return Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "INVALID_ARGUMENT: Boolean 'enabled' is required for set_dnd."))
                val res = (dndHandlerFactory?.invoke() ?: DndHandler(context)).toggleDnd(enabled)
                if (res["status"] == "success") {
                    Pair(res + mapOf("success" to true, "action" to "set_dnd"), null)
                } else {
                    val code = if (res["error"] == "RUNTIME_PERMISSION_REQUIRED") ErrorCode.UNAUTHORIZED else ErrorCode.INTERNAL_ERROR
                    Pair(null, SnowError(code = code, message = "${res["error"]}: ${res["message"] ?: "DND toggle failed."}"))
                }
            }
            "wake_alert" -> {
                val dur = ((data?.get("duration_seconds") as? Number)?.toInt() ?: RingerHandler.DEFAULT_DURATION_SECONDS)
                    .coerceIn(RingerHandler.MIN_DURATION_SECONDS, RingerHandler.MAX_DURATION_SECONDS)
                val res = ringerHandler.ringPhone(dur)
                if (res["status"] == "success") {
                    Pair(res + mapOf("success" to true, "action" to "wake_alert"), null)
                } else {
                    Pair(null, SnowError(code = ErrorCode.INTERNAL_ERROR, message = (res["error"] ?: "Wake alert failed").toString()))
                }
            }
            else -> Pair(null, SnowError(code = ErrorCode.INVALID_PAYLOAD, message = "INVALID_ARGUMENT: action must be status, set_volume, set_ringer_mode, set_dnd, or wake_alert."))
        }
    }

    private suspend fun executeDispatchedWorkflow(
        action: String,
        data: Map<String, Any?>?,
        serverHost: String,
        defaultTransferPort: Int
    ): Pair<Map<String, Any?>?, SnowError?> {
        val params = (data ?: emptyMap()).toMutableMap()
        val isRunAlias = action == "workflow_run" || action == "snow_workflow_run"
        if (isRunAlias) {
            if (params["params"] == null && params["arguments"] is Map<*, *>) {
                params["params"] = params["arguments"]
            }
            params["action"] = "run"
        }
        val subAct = ((params["action"] as? String) ?: "list").trim().lowercase()
        val resMap: Map<String, Any?> = when (subAct) {
            "list" -> workflowEngine.listWorkflows()
            "create" -> workflowEngine.createOrUpdateWorkflow(params, isUpdate = false)
            "update" -> workflowEngine.createOrUpdateWorkflow(params, isUpdate = true)
            "delete" -> workflowEngine.deleteWorkflow((params["workflow_id"] as? String).orEmpty())
            "status" -> workflowEngine.getStatus(
                runId = params["run_id"] as? String,
                workflowId = params["workflow_id"] as? String,
                limit = (params["limit"] as? Number)?.toInt() ?: 20
            )
            "cancel" -> workflowEngine.cancelRun((params["run_id"] as? String).orEmpty())
            "run" -> {
                val localDevId = try {
                    org.snow.security.DeviceIdentity.getOrCreate(context).deviceId
                } catch (_: Exception) {
                    ""
                }
                workflowEngine.runWorkflow(
                    params = params,
                    approvalGate = { _, _, _, _, _ -> null },
                    stepExecutor = { stepAction, stepParams, stepTarget ->
                        val isLocalStep = stepTarget.isNullOrBlank() ||
                            stepTarget.equals("local", ignoreCase = true) ||
                            (localDevId.isNotBlank() && stepTarget.equals(localDevId, ignoreCase = true))
                        if (!isLocalStep) {
                            null to "REMOTE_TARGET_UNSUPPORTED: Peer-dispatched workflow step target '$stepTarget' is not local."
                        } else {
                            val (sRes, sErr) = dispatch(stepAction, stepParams, serverHost, defaultTransferPort)
                            if (sErr != null) {
                                null to "${sErr.code}: ${sErr.message}"
                            } else {
                                sRes to null
                            }
                        }
                    }
                )
            }
            else -> mapOf("status" to "INVALID_PAYLOAD", "error" to "Unsupported workflow_manage action '$subAct'.")
        }

        val statusStr = (resMap["status"] as? String) ?: "ERROR"
        val isSuccess = resMap["success"] == true || statusStr.equals("success", ignoreCase = true)
        return if (isSuccess) {
            Pair(resMap, null)
        } else {
            val code = when (statusStr) {
                "NOT_FOUND" -> ErrorCode.FILE_NOT_FOUND
                "PERMISSION_DENIED", "PROTECTED_PRESET", "RECURSIVE_WORKFLOW_FORBIDDEN", "UNAUTHORIZED" -> ErrorCode.UNAUTHORIZED
                "INVALID_PAYLOAD", "INVALID_STATE", "INVALID_TEMPLATE_REF", "ALREADY_EXISTS" -> ErrorCode.INVALID_PAYLOAD
                else -> ErrorCode.INTERNAL_ERROR
            }
            val msg = (resMap["error"] ?: "Workflow '$subAct' failed.").toString()
            Pair(null, SnowError(code = code, message = "$statusStr: $msg"))
        }
    }
}
