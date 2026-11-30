package org.snow.capabilities

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import org.snow.security.SafeLog
import java.io.File
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Persistent standalone Android multi-step Workflow Engine (`snow_workflow_manage`, `snow_workflow_run`).
 *
 * Persists user workflows (1..15 non-recursive steps) and checkpointed run history in app-private storage,
 * supports dry-run planning, owner-approval pause/resume (`PENDING_APPROVAL`), and run cancellation,
 * and ships 4 ready-to-use Android/mesh preset workflows.
 */
class AndroidWorkflowEngine(
    private val context: Context,
    private val storageFileOverride: File? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    companion object {
        private const val TAG = "AndroidWorkflowEngine"
        const val MIN_STEPS = 1
        const val MAX_STEPS = 15
        const val MAX_RUNS_KEPT = 60
        const val MAX_TEMPLATE_DEPTH = 6

        private val STEP_ID_REGEX = Regex("^[a-zA-Z0-9_-]{1,64}$")
        private val TEMPLATE_EXPR_REGEX = Regex("^[a-zA-Z0-9_-]+(?:\\.[a-zA-Z0-9_-]+){1,6}$")
        private val FULL_TEMPLATE_REGEX = Regex("^\\$\\{([a-zA-Z0-9_-]+(?:\\.[a-zA-Z0-9_-]+){1,6})\\}$")
        private val ANY_TEMPLATE_REGEX = Regex("\\$\\{([^}]*)\\}")

        private val RECURSIVE_ACTIONS = setOf(
            "workflow_manage", "snow_workflow_manage",
            "workflow_run", "snow_workflow_run"
        )

        private val MUTATING_OR_GATED_ACTIONS = setOf(
            "android_file_write", "snow_android_file_write",
            "android_dnd_toggle", "snow_android_dnd_toggle",
            "launch_app", "snow_android_launch_app",
            "notification_dismiss", "snow_android_notification_dismiss",
            "notification_reply", "snow_android_notification_reply",
            "send_message", "snow_android_send_message",
            "whatsapp_send", "snow_android_whatsapp_send",
            "android_screenshot", "snow_android_screenshot",
            "android_camera_capture", "snow_android_camera_capture",
            "clipboard_buffer_add", "snow_clipboard_buffer_add",
            "clipboard_buffer_apply", "snow_clipboard_buffer_apply",
            "windows_lock_screen", "snow_windows_lock_screen",
            "windows_power_action", "snow_windows_power_action",
            "windows_screenshot", "snow_windows_screenshot",
            "windows_file_write", "snow_windows_file_write",
            "windows_clipboard_set", "snow_windows_clipboard_set",
            "transfer_file", "snow_transfer_file"
        )
    }

    data class WorkflowStepDef(
        val action: String,
        val params: Map<String, Any?> = emptyMap(),
        val targetDevice: String? = null,
        val stepId: String = "",
        val continueOnError: Boolean = false
    )

    data class WorkflowDef(
        val workflowId: String,
        val name: String,
        val description: String,
        val steps: List<WorkflowStepDef>,
        val isPreset: Boolean,
        val requiresApproval: Boolean,
        val updatedAtMs: Long = 0L
    )

    private val lock = Any()
    private val cancelFlags = ConcurrentHashMap<String, Boolean>()

    private val presetWorkflows: List<WorkflowDef> = listOf(
        WorkflowDef(
            workflowId = "android_health_snapshot",
            name = "Android Health Snapshot",
            description = "Inspect Android battery, device telemetry, storage, and audio status in one step.",
            steps = listOf(
                WorkflowStepDef(action = "battery_status"),
                WorkflowStepDef(action = "android_device_info"),
                WorkflowStepDef(action = "android_audio_status")
            ),
            isPreset = true,
            requiresApproval = false
        ),
        WorkflowDef(
            workflowId = "android_focus_mode",
            name = "Android Focus Mode",
            description = "Enable Do Not Disturb (requires owner approval) and pause media playback.",
            steps = listOf(
                WorkflowStepDef(action = "android_device_controls", params = mapOf("action" to "set_dnd", "enabled" to true)),
                WorkflowStepDef(action = "media_control", params = mapOf("action" to "pause"))
            ),
            isPreset = true,
            requiresApproval = true
        ),
        WorkflowDef(
            workflowId = "mesh_battery_check",
            name = "Mesh Battery Check",
            description = "Read local Android battery status and aggregate SNOW mesh health summary.",
            steps = listOf(
                WorkflowStepDef(action = "battery_status"),
                WorkflowStepDef(action = "mesh_health_summary")
            ),
            isPreset = true,
            requiresApproval = false
        ),
        WorkflowDef(
            workflowId = "share_clipboard_to_peer",
            name = "Share Clipboard to Peer",
            description = "Read Android clipboard text (requires foreground) and save/share via clipboard buffer (requires approval).",
            steps = listOf(
                WorkflowStepDef(action = "clipboard_pull"),
                WorkflowStepDef(action = "clipboard_buffer_add", params = mapOf("use_previous_clipboard" to true))
            ),
            isPreset = true,
            requiresApproval = true
        )
    )

    fun isStepApprovalGated(action: String, params: Map<String, Any?>): Boolean {
        val norm = action.trim().lowercase(Locale.ROOT)
        if (norm in MUTATING_OR_GATED_ACTIONS) return true
        val sub = (params["action"] as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
        if (norm in setOf("smart_files", "snow_smart_files") && sub in setOf("organize_apply", "unzip")) return true
        if (norm in setOf("clipboard_search", "snow_clipboard_search") && sub == "broadcast") return true
        if (norm in setOf("android_device_controls", "snow_android_device_controls") &&
            sub in setOf("set_dnd", "set_ringer_mode")
        ) return true
        if (norm in setOf("windows_hotkey", "snow_windows_hotkey") &&
            (params["shortcut"] as? String)?.trim()?.lowercase(Locale.ROOT) == "alt+f4"
        ) return true
        return false
    }

    fun doesWorkflowRequireApproval(workflowId: String, stepOverrides: Map<String, Any?> = emptyMap()): Boolean {
        val wf = findWorkflow(workflowId) ?: return true
        if (wf.requiresApproval) return true
        return wf.steps.any { step ->
            val merged = LinkedHashMap<String, Any?>(step.params).apply { putAll(stepOverrides) }
            isStepApprovalGated(step.action, merged)
        }
    }

    fun listWorkflows(): Map<String, Any?> = synchronized(lock) {
        val store = readStoreLocked()
        val customs = parseCustomWorkflows(store)
        val presetsArr = presetWorkflows.map { workflowToMap(it) }
        val customArr = customs.map { workflowToMap(it) }
        mapOf(
            "status" to "success",
            "success" to true,
            "action" to "list",
            "presets" to presetsArr,
            "custom_workflows" to customArr,
            "count" to (presetsArr.size + customArr.size),
            "storage_mode" to "android_local"
        )
    }

    fun createOrUpdateWorkflow(params: Map<String, Any?>, isUpdate: Boolean): Map<String, Any?> = synchronized(lock) {
        val rawId = (params["workflow_id"] as? String)?.trim().orEmpty()
        val wfId = if (rawId.isNotEmpty()) {
            rawId
        } else if (!isUpdate) {
            "wf_" + UUID.randomUUID().toString().replace("-", "").take(10)
        } else {
            return mapOf("status" to "INVALID_PAYLOAD", "error" to "'workflow_id' is required for update.")
        }

        if (!wfId.matches(Regex("^[a-zA-Z0-9_-]{2,64}$"))) {
            return mapOf("status" to "INVALID_PAYLOAD", "error" to "'workflow_id' must match [a-zA-Z0-9_-]{2,64}.")
        }
        if (presetWorkflows.any { it.workflowId.equals(wfId, ignoreCase = true) }) {
            return mapOf("status" to "PROTECTED_PRESET", "error" to "Built-in preset '$wfId' cannot be modified.")
        }

        val parsedSteps = parseAndValidateSteps(params["steps"])
        if (parsedSteps.second != null) return parsedSteps.second!!
        val steps = parsedSteps.first!!

        val name = (params["name"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: wfId
        val description = (params["description"] as? String)?.trim().orEmpty()
        val requiresAppr = steps.any { isStepApprovalGated(it.action, it.params) }
        val now = clockMs()

        val store = readStoreLocked()
        val customArr = store.optJSONArray("custom_workflows") ?: JSONArray()
        val existingIdx = (0 until customArr.length()).firstOrNull {
            customArr.optJSONObject(it)?.optString("workflow_id")?.equals(wfId, ignoreCase = true) == true
        }
        if (isUpdate && existingIdx == null) {
            return mapOf("status" to "NOT_FOUND", "error" to "Custom workflow '$wfId' was not found.")
        }
        if (!isUpdate && existingIdx != null) {
            return mapOf("status" to "ALREADY_EXISTS", "error" to "Custom workflow '$wfId' already exists.")
        }

        val def = WorkflowDef(
            workflowId = wfId,
            name = name,
            description = description,
            steps = steps,
            isPreset = false,
            requiresApproval = requiresAppr,
            updatedAtMs = now
        )
        val wfJson = workflowToJson(def)
        if (existingIdx != null) {
            customArr.put(existingIdx, wfJson)
        } else {
            customArr.put(wfJson)
        }
        store.put("custom_workflows", customArr)
        writeStoreLocked(store)

        SafeLog.i(TAG, "${if (isUpdate) "Updated" else "Created"} workflow '$wfId' with ${steps.size} step(s).")
        return mapOf(
            "status" to "success",
            "success" to true,
            "action" to if (isUpdate) "update" else "create",
            "workflow" to workflowToMap(def),
            "storage_mode" to "android_local"
        )
    }

    fun deleteWorkflow(workflowId: String): Map<String, Any?> = synchronized(lock) {
        val wfId = workflowId.trim()
        if (wfId.isEmpty()) {
            return mapOf("status" to "INVALID_PAYLOAD", "error" to "'workflow_id' is required for delete.")
        }
        if (presetWorkflows.any { it.workflowId.equals(wfId, ignoreCase = true) }) {
            return mapOf("status" to "PROTECTED_PRESET", "error" to "Built-in preset '$wfId' cannot be deleted.")
        }
        val store = readStoreLocked()
        val customArr = store.optJSONArray("custom_workflows") ?: JSONArray()
        val filtered = JSONArray()
        var removed = false
        for (i in 0 until customArr.length()) {
            val item = customArr.optJSONObject(i) ?: continue
            if (item.optString("workflow_id").equals(wfId, ignoreCase = true)) {
                removed = true
            } else {
                filtered.put(item)
            }
        }
        if (!removed) {
            return mapOf("status" to "NOT_FOUND", "error" to "Custom workflow '$wfId' was not found.")
        }
        store.put("custom_workflows", filtered)
        writeStoreLocked(store)
        return mapOf("status" to "success", "success" to true, "action" to "delete", "workflow_id" to wfId)
    }

    fun getStatus(runId: String?, workflowId: String?, limit: Int): Map<String, Any?> = synchronized(lock) {
        val store = readStoreLocked()
        val runsArr = store.optJSONArray("runs") ?: JSONArray()
        val cleanRunId = runId?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanRunId != null) {
            for (i in 0 until runsArr.length()) {
                val obj = runsArr.optJSONObject(i) ?: continue
                if (obj.optString("run_id") == cleanRunId) {
                    return mapOf(
                        "status" to "success",
                        "success" to true,
                        "action" to "status",
                        "run" to jsonToMap(obj)
                    )
                }
            }
            return mapOf("status" to "NOT_FOUND", "error" to "Workflow run '$cleanRunId' was not found.")
        }

        val wfFilter = workflowId?.trim()?.takeIf { it.isNotEmpty() }
        val bounded = limit.coerceIn(1, 50)
        val out = mutableListOf<Map<String, Any?>>()
        for (i in runsArr.length() - 1 downTo 0) {
            if (out.size >= bounded) break
            val obj = runsArr.optJSONObject(i) ?: continue
            if (wfFilter != null && !obj.optString("workflow_id").equals(wfFilter, ignoreCase = true)) continue
            out.add(jsonToMap(obj))
        }
        return mapOf(
            "status" to "success",
            "success" to true,
            "action" to "status",
            "runs" to out,
            "count" to out.size
        )
    }

    fun cancelRun(runId: String): Map<String, Any?> = synchronized(lock) {
        val cleanRunId = runId.trim()
        if (cleanRunId.isEmpty()) {
            return mapOf("status" to "INVALID_PAYLOAD", "error" to "'run_id' is required for cancel.")
        }
        cancelFlags[cleanRunId] = true
        val store = readStoreLocked()
        val runsArr = store.optJSONArray("runs") ?: JSONArray()
        for (i in 0 until runsArr.length()) {
            val obj = runsArr.optJSONObject(i) ?: continue
            if (obj.optString("run_id") == cleanRunId) {
                val curStatus = obj.optString("status")
                if (curStatus in setOf("COMPLETED", "PARTIAL", "FAILED", "CANCELLED")) {
                    return mapOf(
                        "status" to "success",
                        "success" to true,
                        "action" to "cancel",
                        "run" to jsonToMap(obj),
                        "note" to "Run already in terminal state '$curStatus'."
                    )
                }
                obj.put("status", "CANCELLED")
                obj.put("updated_at_ms", clockMs())
                writeStoreLocked(store)
                return mapOf(
                    "status" to "success",
                    "success" to true,
                    "action" to "cancel",
                    "run_id" to cleanRunId,
                    "run" to jsonToMap(obj)
                )
            }
        }
        return mapOf("status" to "NOT_FOUND", "error" to "Workflow run '$cleanRunId' was not found.")
    }

    suspend fun runWorkflow(
        params: Map<String, Any?>,
        approvalGate: (wfId: String, stepIndex: Int, stepAction: String, stepParams: Map<String, Any?>, targetDevice: String?) -> String?,
        stepExecutor: suspend (stepAction: String, stepParams: Map<String, Any?>, targetDevice: String?) -> Pair<Map<String, Any?>?, String?>
    ): Map<String, Any?> {
        val requestedRunId = (params["run_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
        val dryRun = (params["dry_run"] as? Boolean) == true
        val defaultTarget = (params["target_device"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
            ?: (params["device_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
        @Suppress("UNCHECKED_CAST")
        val paramOverrides = (params["params"] as? Map<String, Any?>) ?: emptyMap()

        var resumeFromIndex = 0
        val priorResults = mutableListOf<Map<String, Any?>>()
        var runId: String
        val wf: WorkflowDef

        synchronized(lock) {
            if (requestedRunId != null) {
                val existingRun = findRunLocked(requestedRunId)
                    ?: return mapOf("status" to "NOT_FOUND", "error" to "Workflow run '$requestedRunId' was not found.")
                val wfId = existingRun.optString("workflow_id")
                wf = findWorkflowLocked(wfId)
                    ?: return mapOf("status" to "NOT_FOUND", "error" to "Workflow '$wfId' no longer exists.")
                val curStatus = existingRun.optString("status")
                if (curStatus != "PENDING_APPROVAL") {
                    return mapOf(
                        "status" to "INVALID_STATE",
                        "error" to "Run '$requestedRunId' has status '$curStatus' and cannot be resumed."
                    )
                }
                runId = requestedRunId
                resumeFromIndex = existingRun.optInt("paused_step_index", 0).coerceIn(0, wf.steps.size)
                val resArr = existingRun.optJSONArray("step_results") ?: JSONArray()
                for (i in 0 until resArr.length()) {
                    resArr.optJSONObject(i)?.let { priorResults.add(jsonToMap(it)) }
                }
            } else {
                val rawWfId = (params["workflow_id"] as? String)?.trim().orEmpty()
                if (rawWfId.isEmpty()) {
                    return mapOf("status" to "INVALID_PAYLOAD", "error" to "'workflow_id' or 'run_id' is required.")
                }
                wf = findWorkflowLocked(rawWfId)
                    ?: return mapOf("status" to "NOT_FOUND", "error" to "Workflow '$rawWfId' was not found.")
                runId = "wfrun_" + UUID.randomUUID().toString().replace("-", "").take(12)
            }
        }

        if (dryRun) {
            val planned = wf.steps.mapIndexed { idx, s ->
                val merged = LinkedHashMap<String, Any?>(s.params).apply { putAll(paramOverrides) }
                mapOf(
                    "step_index" to idx,
                    "step_id" to s.stepId.ifBlank { "step_${idx + 1}" },
                    "action" to s.action,
                    "target_device" to (s.targetDevice ?: defaultTarget ?: "local"),
                    "continue_on_error" to s.continueOnError,
                    "requires_approval" to isStepApprovalGated(s.action, merged)
                )
            }
            return mapOf(
                "status" to "success",
                "success" to true,
                "action" to "run",
                "dry_run" to true,
                "workflow_id" to wf.workflowId,
                "workflow_name" to wf.name,
                "requires_approval" to doesWorkflowRequireApproval(wf.workflowId, paramOverrides),
                "planned_steps" to planned,
                "step_count" to planned.size,
                "storage_mode" to "android_local"
            )
        }

        val startedMs = clockMs()
        val stepOutputs = LinkedHashMap<String, Any?>()
        var lastClipText: String? = null
        var succeededCount = 0
        var failedCount = 0
        for (pr in priorResults) {
            if (pr["success"] == true) {
                succeededCount++
                val resData = pr["result"]
                if (resData != null) {
                    val pIdx = (pr["step_index"] as? Number)?.toInt()
                    if (pIdx != null) {
                        stepOutputs["step_${pIdx + 1}"] = resData
                        wf.steps.getOrNull(pIdx)?.stepId?.takeIf { it.isNotBlank() }?.let { stepOutputs[it] = resData }
                    }
                    (pr["step_id"] as? String)?.takeIf { it.isNotBlank() }?.let { stepOutputs[it] = resData }
                    if (resData is Map<*, *>) {
                        val c = (resData["text"] as? String) ?: (resData["clipboard_text"] as? String)
                        if (!c.isNullOrEmpty()) lastClipText = c
                    }
                }
            } else if (pr["success"] == false) {
                failedCount++
            }
        }

        saveRunLocked(
            runId = runId,
            workflowId = wf.workflowId,
            status = "RUNNING",
            totalSteps = wf.steps.size,
            completedSteps = succeededCount,
            pausedStepIndex = -1,
            approvalRequestId = null,
            stepResults = priorResults,
            startedAtMs = startedMs,
            errorMsg = null
        )

        var lastErrorMsg: String? = null
        for (idx in resumeFromIndex until wf.steps.size) {
            if (cancelFlags.remove(runId) == true || isRunCancelledLocked(runId)) {
                val cancelledMap = saveRunLocked(
                    runId = runId,
                    workflowId = wf.workflowId,
                    status = "CANCELLED",
                    totalSteps = wf.steps.size,
                    completedSteps = succeededCount,
                    pausedStepIndex = -1,
                    approvalRequestId = null,
                    stepResults = priorResults,
                    startedAtMs = startedMs,
                    errorMsg = "Workflow run cancelled."
                )
                return mapOf(
                    "status" to "CANCELLED",
                    "success" to false,
                    "run_id" to runId,
                    "workflow_id" to wf.workflowId,
                    "run" to cancelledMap
                )
            }

            val step = wf.steps[idx]
            val stepIdStr = step.stepId.ifBlank { "step_${idx + 1}" }
            val rawMergedParams = LinkedHashMap<String, Any?>(step.params).apply {
                putAll(paramOverrides)
                if (remove("use_previous_clipboard") == true && !lastClipText.isNullOrEmpty() && !containsKey("text")) {
                    put("text", lastClipText)
                }
            }
            val (resolvedAny, templateErr) = resolveParamValue(rawMergedParams, stepOutputs, depth = 0)
            if (templateErr != null) {
                lastErrorMsg = templateErr
                priorResults.add(
                    mapOf(
                        "step_index" to idx,
                        "step_id" to stepIdStr,
                        "action" to step.action,
                        "success" to false,
                        "status" to "INVALID_TEMPLATE_REF",
                        "error" to templateErr
                    )
                )
                failedCount++
                if (step.continueOnError) {
                    saveRunLocked(
                        runId = runId,
                        workflowId = wf.workflowId,
                        status = "RUNNING",
                        totalSteps = wf.steps.size,
                        completedSteps = succeededCount,
                        pausedStepIndex = -1,
                        approvalRequestId = null,
                        stepResults = priorResults,
                        startedAtMs = startedMs,
                        errorMsg = null
                    )
                    continue
                }
                val failedMap = saveRunLocked(
                    runId = runId,
                    workflowId = wf.workflowId,
                    status = "FAILED",
                    totalSteps = wf.steps.size,
                    completedSteps = succeededCount,
                    pausedStepIndex = idx,
                    approvalRequestId = null,
                    stepResults = priorResults,
                    startedAtMs = startedMs,
                    errorMsg = templateErr
                )
                return mapOf(
                    "status" to "INVALID_TEMPLATE_REF",
                    "success" to false,
                    "error" to templateErr,
                    "run_id" to runId,
                    "workflow_id" to wf.workflowId,
                    "failed_step_index" to idx,
                    "failed_step_id" to stepIdStr,
                    "run" to failedMap
                )
            }
            @Suppress("UNCHECKED_CAST")
            val mergedParams = (resolvedAny as? Map<String, Any?>) ?: rawMergedParams
            val effectiveTarget = step.targetDevice?.takeIf { it.isNotBlank() } ?: defaultTarget

            val pendingApprovalReqId = if (isStepApprovalGated(step.action, mergedParams)) {
                approvalGate(wf.workflowId, idx, step.action, mergedParams, effectiveTarget)
            } else {
                null
            }
            if (!pendingApprovalReqId.isNullOrBlank()) {
                val pausedMap = saveRunLocked(
                    runId = runId,
                    workflowId = wf.workflowId,
                    status = "PENDING_APPROVAL",
                    totalSteps = wf.steps.size,
                    completedSteps = succeededCount,
                    pausedStepIndex = idx,
                    approvalRequestId = pendingApprovalReqId,
                    stepResults = priorResults,
                    startedAtMs = startedMs,
                    errorMsg = "Paused for owner approval at step $idx ('${step.action}')."
                )
                return mapOf(
                    "status" to "PENDING_APPROVAL",
                    "success" to false,
                    "run_id" to runId,
                    "workflow_id" to wf.workflowId,
                    "paused_step_index" to idx,
                    "paused_step_id" to stepIdStr,
                    "paused_action" to step.action,
                    "request_id" to pendingApprovalReqId,
                    "approval_request_id" to pendingApprovalReqId,
                    "next_action" to "Ask the owner to approve request '$pendingApprovalReqId' in SNOW Web Dashboard or Android app, then retry this exact tool call with approval_id='$pendingApprovalReqId'. Do not auto-retry.",
                    "completed_steps" to succeededCount,
                    "total_steps" to wf.steps.size,
                    "run" to pausedMap
                )
            }

            val (resMap, errMsg) = stepExecutor(step.action, mergedParams, effectiveTarget)
            val ok = errMsg == null && resMap != null && (
                (resMap["status"] as? String).equals("success", ignoreCase = true) ||
                    resMap["success"] == true
                )
            if (!ok) {
                val finalErr = errMsg ?: (resMap?.get("error")?.toString() ?: "Step '${step.action}' failed.")
                lastErrorMsg = finalErr
                priorResults.add(
                    mapOf(
                        "step_index" to idx,
                        "step_id" to stepIdStr,
                        "action" to step.action,
                        "success" to false,
                        "error" to finalErr
                    )
                )
                failedCount++
                if (step.continueOnError) {
                    saveRunLocked(
                        runId = runId,
                        workflowId = wf.workflowId,
                        status = "RUNNING",
                        totalSteps = wf.steps.size,
                        completedSteps = succeededCount,
                        pausedStepIndex = -1,
                        approvalRequestId = null,
                        stepResults = priorResults,
                        startedAtMs = startedMs,
                        errorMsg = null
                    )
                    continue
                }
                val failedMap = saveRunLocked(
                    runId = runId,
                    workflowId = wf.workflowId,
                    status = "FAILED",
                    totalSteps = wf.steps.size,
                    completedSteps = succeededCount,
                    pausedStepIndex = idx,
                    approvalRequestId = null,
                    stepResults = priorResults,
                    startedAtMs = startedMs,
                    errorMsg = finalErr
                )
                return mapOf(
                    "status" to "WORKFLOW_STEP_FAILED",
                    "success" to false,
                    "error" to finalErr,
                    "run_id" to runId,
                    "workflow_id" to wf.workflowId,
                    "failed_step_index" to idx,
                    "failed_step_id" to stepIdStr,
                    "run" to failedMap
                )
            }

            succeededCount++
            stepOutputs[stepIdStr] = resMap
            stepOutputs["step_${idx + 1}"] = resMap
            val maybeClip = (resMap?.get("text") as? String) ?: (resMap?.get("clipboard_text") as? String)
            if (!maybeClip.isNullOrEmpty()) {
                lastClipText = maybeClip
            }
            priorResults.add(
                mapOf(
                    "step_index" to idx,
                    "step_id" to stepIdStr,
                    "action" to step.action,
                    "success" to true,
                    "result" to resMap
                )
            )
            saveRunLocked(
                runId = runId,
                workflowId = wf.workflowId,
                status = "RUNNING",
                totalSteps = wf.steps.size,
                completedSteps = succeededCount,
                pausedStepIndex = -1,
                approvalRequestId = null,
                stepResults = priorResults,
                startedAtMs = startedMs,
                errorMsg = null
            )
        }

        if (failedCount > 0 && succeededCount > 0) {
            val partialMap = saveRunLocked(
                runId = runId,
                workflowId = wf.workflowId,
                status = "PARTIAL",
                totalSteps = wf.steps.size,
                completedSteps = succeededCount,
                pausedStepIndex = -1,
                approvalRequestId = null,
                stepResults = priorResults,
                startedAtMs = startedMs,
                errorMsg = "Workflow completed partially ($succeededCount succeeded, $failedCount failed)."
            )
            return mapOf(
                "status" to "PARTIAL",
                "success" to true,
                "partial" to true,
                "action" to "run",
                "run_id" to runId,
                "workflow_id" to wf.workflowId,
                "completed_steps" to succeededCount,
                "failed_steps" to failedCount,
                "total_steps" to wf.steps.size,
                "run" to partialMap,
                "storage_mode" to "android_local"
            )
        }
        if (failedCount > 0) {
            val finalErr = lastErrorMsg ?: "All workflow steps failed."
            val failedMap = saveRunLocked(
                runId = runId,
                workflowId = wf.workflowId,
                status = "FAILED",
                totalSteps = wf.steps.size,
                completedSteps = 0,
                pausedStepIndex = wf.steps.size - 1,
                approvalRequestId = null,
                stepResults = priorResults,
                startedAtMs = startedMs,
                errorMsg = finalErr
            )
            return mapOf(
                "status" to "WORKFLOW_STEP_FAILED",
                "success" to false,
                "error" to finalErr,
                "run_id" to runId,
                "workflow_id" to wf.workflowId,
                "failed_steps" to failedCount,
                "run" to failedMap
            )
        }

        val doneMap = saveRunLocked(
            runId = runId,
            workflowId = wf.workflowId,
            status = "COMPLETED",
            totalSteps = wf.steps.size,
            completedSteps = wf.steps.size,
            pausedStepIndex = -1,
            approvalRequestId = null,
            stepResults = priorResults,
            startedAtMs = startedMs,
            errorMsg = null
        )
        return mapOf(
            "status" to "success",
            "success" to true,
            "action" to "run",
            "run_id" to runId,
            "workflow_id" to wf.workflowId,
            "completed_steps" to wf.steps.size,
            "total_steps" to wf.steps.size,
            "run" to doneMap,
            "storage_mode" to "android_local"
        )
    }

    private fun resolveParamValue(
        value: Any?,
        stepOutputs: Map<String, Any?>,
        depth: Int
    ): Pair<Any?, String?> {
        if (depth > MAX_TEMPLATE_DEPTH) {
            return null to "Workflow parameter nesting exceeded maximum depth of $MAX_TEMPLATE_DEPTH."
        }
        return when (value) {
            is String -> {
                val fullMatch = FULL_TEMPLATE_REGEX.matchEntire(value)
                if (fullMatch != null) {
                    val expr = fullMatch.groupValues[1]
                    val (ok, resolved) = resolveTemplatePath(expr, stepOutputs)
                    if (!ok) {
                        return null to "Unresolved workflow template reference '\${$expr}'."
                    }
                    return resolved to null
                }
                if (!value.contains("\${")) {
                    return value to null
                }
                val sb = StringBuilder()
                var cursor = 0
                for (m in ANY_TEMPLATE_REGEX.findAll(value)) {
                    sb.append(value, cursor, m.range.first)
                    val inner = m.groupValues[1]
                    if (!TEMPLATE_EXPR_REGEX.matches(inner)) {
                        return null to "Invalid workflow template reference '\${$inner}'."
                    }
                    val (ok, resolved) = resolveTemplatePath(inner, stepOutputs)
                    if (!ok) {
                        return null to "Unresolved workflow template reference '\${$inner}'."
                    }
                    sb.append(resolved?.toString() ?: "")
                    cursor = m.range.last + 1
                }
                if (ANY_TEMPLATE_REGEX.replace(value, "").contains("\${")) {
                    return null to "Unclosed workflow template reference in '$value'."
                }
                sb.append(value, cursor, value.length)
                sb.toString() to null
            }
            is Map<*, *> -> {
                val out = LinkedHashMap<String, Any?>()
                for ((k, v) in value) {
                    val keyStr = k?.toString() ?: continue
                    val (rv, err) = resolveParamValue(v, stepOutputs, depth + 1)
                    if (err != null) return null to err
                    out[keyStr] = rv
                }
                out to null
            }
            is List<*> -> {
                val out = ArrayList<Any?>(value.size)
                for (item in value) {
                    val (rv, err) = resolveParamValue(item, stepOutputs, depth + 1)
                    if (err != null) return null to err
                    out.add(rv)
                }
                out to null
            }
            else -> value to null
        }
    }

    private fun resolveTemplatePath(
        expr: String,
        stepOutputs: Map<String, Any?>
    ): Pair<Boolean, Any?> {
        val parts = expr.split('.')
        if (parts.size !in 2..7) return false to null
        val stepKey = parts[0]
        if (!stepOutputs.containsKey(stepKey)) return false to null
        var cur: Any? = stepOutputs[stepKey]
        for (i in 1 until parts.size) {
            val seg = parts[i]
            cur = when (cur) {
                is Map<*, *> -> {
                    if (!cur.containsKey(seg)) return false to null
                    cur[seg]
                }
                is List<*> -> {
                    val idx = seg.toIntOrNull()
                    if (idx == null || idx < 0 || idx >= cur.size) return false to null
                    cur[idx]
                }
                is JSONObject -> {
                    if (!cur.has(seg)) return false to null
                    unwrapJson(cur.opt(seg))
                }
                is JSONArray -> {
                    val idx = seg.toIntOrNull()
                    if (idx == null || idx < 0 || idx >= cur.length()) return false to null
                    unwrapJson(cur.opt(idx))
                }
                else -> return false to null
            }
        }
        return true to cur
    }

    private fun parseAndValidateSteps(rawSteps: Any?): Pair<List<WorkflowStepDef>?, Map<String, Any?>?> {
        val list = rawSteps as? List<*>
            ?: return null to mapOf("status" to "INVALID_PAYLOAD", "error" to "'steps' must be an array of $MIN_STEPS..$MAX_STEPS objects.")
        if (list.size !in MIN_STEPS..MAX_STEPS) {
            return null to mapOf("status" to "INVALID_PAYLOAD", "error" to "'steps' must contain between $MIN_STEPS and $MAX_STEPS steps.")
        }
        val out = mutableListOf<WorkflowStepDef>()
        for ((idx, item) in list.withIndex()) {
            val map = item as? Map<*, *>
                ?: return null to mapOf("status" to "INVALID_PAYLOAD", "error" to "Step $idx must be an object.")
            val act = ((map["action"] as? String)
                ?: (map["tool"] as? String)
                ?: (map["capability"] as? String))?.trim().orEmpty()
            if (act.isEmpty()) {
                return null to mapOf("status" to "INVALID_PAYLOAD", "error" to "Step $idx is missing 'action' (or 'capability').")
            }
            if (act.lowercase(Locale.ROOT) in RECURSIVE_ACTIONS) {
                return null to mapOf(
                    "status" to "RECURSIVE_WORKFLOW_FORBIDDEN",
                    "error" to "Step $idx action '$act' cannot nest workflow execution."
                )
            }
            val rawStepId = (map["step_id"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: "step_${idx + 1}"
            if (!STEP_ID_REGEX.matches(rawStepId)) {
                return null to mapOf(
                    "status" to "INVALID_PAYLOAD",
                    "error" to "Step $idx 'step_id' must match [a-zA-Z0-9_-]{1,64}."
                )
            }
            val continueOnError = (map["continue_on_error"] as? Boolean) ?: false
            @Suppress("UNCHECKED_CAST")
            val rawParams = (map["params"] as? Map<String, Any?>)
                ?: (map["params_template"] as? Map<String, Any?>)
                ?: emptyMap()
            val cleanParams = LinkedHashMap<String, Any?>()
            for ((k, v) in rawParams) {
                if (k !in setOf("principal", "trust_tier", "execution_principal", "origin_device_id")) {
                    cleanParams[k] = v
                }
            }
            val tgt = ((map["target_device"] as? String) ?: (map["device_id"] as? String))?.trim()?.takeIf { it.isNotEmpty() }
            out.add(
                WorkflowStepDef(
                    action = act,
                    params = cleanParams,
                    targetDevice = tgt,
                    stepId = rawStepId,
                    continueOnError = continueOnError
                )
            )
        }
        return out to null
    }

    private fun findWorkflow(workflowId: String): WorkflowDef? = synchronized(lock) { findWorkflowLocked(workflowId) }

    private fun findWorkflowLocked(workflowId: String): WorkflowDef? {
        val clean = workflowId.trim()
        presetWorkflows.firstOrNull { it.workflowId.equals(clean, ignoreCase = true) }?.let { return it }
        return parseCustomWorkflows(readStoreLocked()).firstOrNull { it.workflowId.equals(clean, ignoreCase = true) }
    }

    private fun findRunLocked(runId: String): JSONObject? {
        val store = readStoreLocked()
        val arr = store.optJSONArray("runs") ?: return null
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            if (obj.optString("run_id") == runId) return obj
        }
        return null
    }

    private fun isRunCancelledLocked(runId: String): Boolean = synchronized(lock) {
        findRunLocked(runId)?.optString("status") == "CANCELLED"
    }

    private fun saveRunLocked(
        runId: String,
        workflowId: String,
        status: String,
        totalSteps: Int,
        completedSteps: Int,
        pausedStepIndex: Int,
        approvalRequestId: String?,
        stepResults: List<Map<String, Any?>>,
        startedAtMs: Long,
        errorMsg: String?
    ): Map<String, Any?> = synchronized(lock) {
        val store = readStoreLocked()
        val arr = store.optJSONArray("runs") ?: JSONArray()
        val runObj = JSONObject()
            .put("run_id", runId)
            .put("workflow_id", workflowId)
            .put("status", status)
            .put("total_steps", totalSteps)
            .put("completed_steps", completedSteps)
            .put("paused_step_index", pausedStepIndex)
            .put("approval_request_id", approvalRequestId ?: JSONObject.NULL)
            .put("step_results", JSONArray(stepResults.map { mapToJson(it) }))
            .put("started_at_ms", startedAtMs)
            .put("updated_at_ms", clockMs())
            .put("error", errorMsg ?: JSONObject.NULL)

        var existingIdx = -1
        for (i in 0 until arr.length()) {
            if (arr.optJSONObject(i)?.optString("run_id") == runId) {
                existingIdx = i
                break
            }
        }
        if (existingIdx >= 0) {
            arr.put(existingIdx, runObj)
        } else {
            arr.put(runObj)
        }
        val trimmed = JSONArray()
        val startIdx = (arr.length() - MAX_RUNS_KEPT).coerceAtLeast(0)
        for (i in startIdx until arr.length()) {
            arr.optJSONObject(i)?.let { trimmed.put(it) }
        }
        store.put("runs", trimmed)
        writeStoreLocked(store)
        jsonToMap(runObj)
    }

    private fun storageFile(): File {
        storageFileOverride?.let { return it }
        val baseDir = context.filesDir ?: File(System.getProperty("java.io.tmpdir"))
        return File(baseDir, "snow_workflows.json")
    }

    private fun readStoreLocked(): JSONObject {
        val f = storageFile()
        if (!f.exists()) return JSONObject()
        return try {
            val txt = f.readText(Charsets.UTF_8)
            if (txt.isBlank()) JSONObject() else JSONObject(txt)
        } catch (_: Exception) {
            JSONObject()
        }
    }

    private fun writeStoreLocked(obj: JSONObject) {
        val target = storageFile()
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, "${target.name}.tmp")
        tmp.writeText(obj.toString(2), Charsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(obj.toString(2), Charsets.UTF_8)
            try { tmp.delete() } catch (_: Exception) {}
        }
    }

    private fun parseCustomWorkflows(store: JSONObject): List<WorkflowDef> {
        val arr = store.optJSONArray("custom_workflows") ?: return emptyList()
        val out = mutableListOf<WorkflowDef>()
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val wfId = obj.optString("workflow_id").trim()
            if (wfId.isEmpty()) continue
            val stepsArr = obj.optJSONArray("steps") ?: JSONArray()
            val steps = mutableListOf<WorkflowStepDef>()
            for (j in 0 until stepsArr.length()) {
                val s = stepsArr.optJSONObject(j) ?: continue
                val act = (s.optString("action").takeIf { it.isNotBlank() }
                    ?: s.optString("tool").takeIf { it.isNotBlank() }
                    ?: s.optString("capability")).trim()
                if (act.isEmpty()) continue
                val pObj = s.optJSONObject("params")
                val pMap = if (pObj != null) jsonToMap(pObj) else emptyMap()
                val tgt = s.optString("target_device", "").trim().takeIf { it.isNotEmpty() }
                val stepId = s.optString("step_id", "").trim().takeIf { it.isNotEmpty() } ?: "step_${j + 1}"
                val contOnErr = s.optBoolean("continue_on_error", false)
                steps.add(
                    WorkflowStepDef(
                        action = act,
                        params = pMap,
                        targetDevice = tgt,
                        stepId = stepId,
                        continueOnError = contOnErr
                    )
                )
            }
            if (steps.isEmpty()) continue
            out.add(
                WorkflowDef(
                    workflowId = wfId,
                    name = obj.optString("name", wfId),
                    description = obj.optString("description", ""),
                    steps = steps,
                    isPreset = false,
                    requiresApproval = obj.optBoolean("requires_approval", steps.any { isStepApprovalGated(it.action, it.params) }),
                    updatedAtMs = obj.optLong("updated_at_ms", 0L)
                )
            )
        }
        return out
    }

    private fun workflowToJson(wf: WorkflowDef): JSONObject {
        val stepsArr = JSONArray()
        for ((idx, s) in wf.steps.withIndex()) {
            stepsArr.put(
                JSONObject()
                    .put("step_id", s.stepId.ifBlank { "step_${idx + 1}" })
                    .put("action", s.action)
                    .put("params", mapToJson(s.params))
                    .put("target_device", s.targetDevice ?: JSONObject.NULL)
                    .put("continue_on_error", s.continueOnError)
            )
        }
        return JSONObject()
            .put("workflow_id", wf.workflowId)
            .put("name", wf.name)
            .put("description", wf.description)
            .put("steps", stepsArr)
            .put("is_preset", wf.isPreset)
            .put("requires_approval", wf.requiresApproval)
            .put("updated_at_ms", wf.updatedAtMs)
    }

    private fun workflowToMap(wf: WorkflowDef): Map<String, Any?> = mapOf(
        "workflow_id" to wf.workflowId,
        "name" to wf.name,
        "description" to wf.description,
        "steps" to wf.steps.mapIndexed { idx, s ->
            mapOf(
                "step_id" to s.stepId.ifBlank { "step_${idx + 1}" },
                "action" to s.action,
                "params" to s.params,
                "target_device" to s.targetDevice,
                "continue_on_error" to s.continueOnError
            )
        },
        "step_count" to wf.steps.size,
        "is_preset" to wf.isPreset,
        "requires_approval" to wf.requiresApproval,
        "updated_at_ms" to wf.updatedAtMs
    )

    private fun mapToJson(map: Map<String, Any?>): JSONObject {
        val obj = JSONObject()
        for ((k, v) in map) {
            obj.put(k, wrapJson(v))
        }
        return obj
    }

    private fun wrapJson(v: Any?): Any = when (v) {
        null -> JSONObject.NULL
        is JSONObject, is JSONArray, is String, is Number, is Boolean -> v
        is Map<*, *> -> {
            val o = JSONObject()
            for ((k, mv) in v) {
                if (k != null) o.put(k.toString(), wrapJson(mv))
            }
            o
        }
        is Iterable<*> -> JSONArray(v.map { wrapJson(it) })
        else -> v.toString()
    }

    private fun jsonToMap(obj: JSONObject): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            out[k] = unwrapJson(obj.opt(k))
        }
        return out
    }

    private fun unwrapJson(v: Any?): Any? = when (v) {
        null, JSONObject.NULL -> null
        is JSONObject -> jsonToMap(v)
        is JSONArray -> (0 until v.length()).map { unwrapJson(v.opt(it)) }
        else -> v
    }
}
