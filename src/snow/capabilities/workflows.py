"""Declarative, bounded multi-step workflow orchestrator for SNOW.

Executes predefined workflows through CapabilityEngine and ApprovalPolicyEngine.
Strictly prohibits arbitrary script execution, shell execution, expression evaluation,
or dynamic imports. Enforces least-privilege principal boundaries, fail-fast behavior,
step-level auditing, and approval pauses.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import datetime
import json
import logging
import re
import time
from typing import Any, Callable, Dict, List, Optional
import uuid

from snow.capabilities.engine import CapabilityRequest, CapabilityResponse
from snow.security.context import ExecutionContext, ExecutionPrincipal

logger = logging.getLogger(__name__)

MAX_WORKFLOW_STEPS = 10
MAX_WORKFLOW_TIMEOUT_SECONDS = 120.0


@dataclass
class WorkflowStep:
    """Declarative specification for a single workflow step."""

    step_id: str
    capability: str
    name: str
    description: str
    target_device: Optional[str] = None
    params_template: dict[str, Any] = field(default_factory=dict)
    is_mutating: bool = False
    requires_approval: bool = False

    def __post_init__(self) -> None:
        from snow.mcp.registry import CAPABILITY_REGISTRY
        norm = self.capability if self.capability.startswith("snow_") else f"snow_{self.capability}"
        if norm not in CAPABILITY_REGISTRY and self.capability not in CAPABILITY_REGISTRY:
            raise ValueError(f"Disallowed capability '{self.capability}' in WorkflowStep: must be a registered capability.")


@dataclass
class WorkflowDefinition:
    """Immutable specification for a registered workflow."""

    workflow_id: str
    name: str
    description: str
    steps: list[WorkflowStep]
    is_mutating: bool = False
    requires_approval: bool = False
    max_timeout_seconds: float = 60.0


@dataclass
class WorkflowStepResult:
    """Execution telemetry and outcome for a single workflow step."""

    step_id: str
    order: int
    capability: str
    name: str
    status: str  # "SUCCESS", "FAILED", "PENDING_APPROVAL", "SKIPPED", "CANCELLED"
    start_time: str
    finish_time: str
    duration_seconds: float
    data: Optional[dict[str, Any]] = None
    error: Optional[str] = None
    approval_request: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class WorkflowExecutionReport:
    """Structured report returned upon workflow execution."""

    workflow_id: str
    name: str
    status: str  # "COMPLETED", "PARTIAL", "FAILED", "PENDING_APPROVAL", "CANCELLED"
    start_time: str
    finish_time: str
    total_duration_seconds: float
    current_step_index: int
    total_steps: int
    step_results: list[dict[str, Any]]
    final_output: dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# -----------------------------------------------------------------------------
# Workflow Presets
# -----------------------------------------------------------------------------

PRESET_DEVICE_HEALTH = WorkflowDefinition(
    workflow_id="device_health_snapshot",
    name="Device Health Snapshot",
    description="Collect Windows and connected phone system health, battery, and transport diagnostics.",
    steps=[
        WorkflowStep(
            step_id="step_windows_telemetry",
            capability="windows_system_info",
            name="Windows System Info",
            description="Collect Windows OS, CPU, RAM, and load metrics.",
            is_mutating=False,
            requires_approval=False,
        ),
        WorkflowStep(
            step_id="step_device_status",
            capability="list_devices",
            name="Connected Devices Status",
            description="Verify reachability and transport state of connected peer nodes.",
            is_mutating=False,
            requires_approval=False,
        ),
        WorkflowStep(
            step_id="step_phone_battery",
            capability="android_battery",
            name="Phone Battery Status",
            description="Query connected Android phone battery level and charging state.",
            target_device="android",
            is_mutating=False,
            requires_approval=False,
        ),
    ],
    is_mutating=False,
    requires_approval=False,
    max_timeout_seconds=30.0,
)

PRESET_CAPTURE_PC_TO_PHONE = WorkflowDefinition(
    workflow_id="capture_pc_to_phone",
    name="Capture PC Screen → Phone",
    description="Capture the primary Windows display and deliver the screenshot to the connected phone.",
    steps=[
        WorkflowStep(
            step_id="step_capture_screen",
            capability="windows_screenshot",
            name="Capture Windows Display",
            description="Acquire and encode the primary desktop screen as a bounded PNG.",
            is_mutating=False,
            requires_approval=True,
        ),
        WorkflowStep(
            step_id="step_deliver_to_phone",
            capability="android_file_send",
            name="Deliver Image to Phone",
            description="Transfer the staged screenshot PNG to the connected Android device.",
            target_device="android",
            is_mutating=True,
            requires_approval=True,
        ),
    ],
    is_mutating=True,
    requires_approval=True,
    max_timeout_seconds=45.0,
)

PRESET_SHARE_CLIPBOARD = WorkflowDefinition(
    workflow_id="share_clipboard_and_notify",
    name="Sync Clipboard & Notify",
    description="Synchronize Windows clipboard text to the connected Android phone and record a redacted completion event.",
    steps=[
        WorkflowStep(
            step_id="step_read_clipboard",
            capability="windows_clipboard_get",
            name="Read Windows Clipboard",
            description="Safely inspect local clipboard availability.",
            is_mutating=False,
            requires_approval=False,
        ),
        WorkflowStep(
            step_id="step_push_to_phone",
            capability="android_clipboard_push",
            name="Push Clipboard to Phone",
            description="Transfer the clipboard text directly to the connected Android phone.",
            target_device="android",
            is_mutating=True,
            requires_approval=False,
        ),
        WorkflowStep(
            step_id="step_record_audit",
            capability="activity_history",
            name="Audit Verification",
            description="Record a secret-redacted completion audit record.",
            params_template={"limit": 1},
            is_mutating=False,
            requires_approval=False,
        ),
    ],
    is_mutating=True,
    requires_approval=False,
    max_timeout_seconds=25.0,
)

PRESET_PC_SCREENSHOT = WorkflowDefinition(
    workflow_id="pc_screenshot",
    name="Capture PC Screen",
    description="Capture the primary Windows display screen and stage as an encoded PNG.",
    steps=[
        WorkflowStep(
            step_id="step_pc_screenshot",
            capability="windows_screenshot",
            name="Capture PC Screenshot",
            description="Acquire and encode desktop screen as a bounded PNG.",
            is_mutating=False,
            requires_approval=True,
        ),
    ],
    is_mutating=False,
    requires_approval=True,
    max_timeout_seconds=30.0,
)

PRESET_STUDY_MODE = WorkflowDefinition(
    workflow_id="study_mode",
    name="Study Mode",
    description="Enable distraction-free focus: optionally enable phone DND when permitted, adjust Windows volume down cleanly, and post a desktop summary notification.",
    steps=[
        WorkflowStep(
            step_id="step_phone_dnd",
            capability="android_dnd_toggle",
            name="Enable Phone Do Not Disturb",
            description="Request Do Not Disturb mode on the connected Android phone if permitted.",
            params_template={"enabled": True},
            target_device="android",
            is_mutating=True,
            requires_approval=False,
        ),
        WorkflowStep(
            step_id="step_desktop_volume",
            capability="media_control",
            name="Quiet Windows Volume",
            description="Lower Windows master volume to a distraction-free study level.",
            params_template={"action": "volume_set", "value": 15},
            is_mutating=True,
            requires_approval=False,
        ),
        WorkflowStep(
            step_id="step_study_notify",
            capability="windows_notify",
            name="Notify Study Mode Active",
            description="Post a confirmation toast on Windows.",
            params_template={"title": "SNOW Study Mode", "message": "Study Mode active."},
            is_mutating=False,
            requires_approval=False,
        ),
    ],
    is_mutating=True,
    requires_approval=False,
    max_timeout_seconds=25.0,
)

PRESET_FIND_AND_SEND_FILE = WorkflowDefinition(
    workflow_id="find_and_send_file",
    name="Find & Send File to Phone",
    description="Search allowed Windows roots for a matching file query and transfer the first match securely over HTTPS to Android.",
    steps=[
        WorkflowStep(
            step_id="step_find_file",
            capability="windows_file_search",
            name="Search Allowed PC Files",
            description="Search scoped PC roots for the requested file query.",
            params_template={"limit": 5},
            is_mutating=False,
            requires_approval=False,
        ),
        WorkflowStep(
            step_id="step_deliver_to_phone",
            capability="android_file_send",
            name="Deliver File to Phone",
            description="Deliver the matched PC file securely over HTTPS to the connected Android phone.",
            target_device="android",
            is_mutating=True,
            requires_approval=True,
        ),
    ],
    is_mutating=True,
    requires_approval=True,
    max_timeout_seconds=45.0,
)

PRESET_CAPTURE_AND_SHARE = WorkflowDefinition(
    workflow_id="capture_and_share",
    name="Capture & Share Screenshot",
    description="Capture the Windows desktop screenshot with consent and share/deliver it to the connected Android device.",
    steps=[
        WorkflowStep(
            step_id="step_capture_screen",
            capability="windows_screenshot",
            name="Capture Windows Screen",
            description="Acquire desktop screen capture as an encoded PNG.",
            is_mutating=False,
            requires_approval=True,
        ),
        WorkflowStep(
            step_id="step_deliver_to_phone",
            capability="android_file_send",
            name="Send Capture to Phone",
            description="Deliver the captured PNG over HTTPS to the connected Android device.",
            target_device="android",
            is_mutating=True,
            requires_approval=True,
        ),
    ],
    is_mutating=True,
    requires_approval=True,
    max_timeout_seconds=45.0,
)

# Immutable fixed registry of allowable workflows
WORKFLOW_REGISTRY: dict[str, WorkflowDefinition] = {
    PRESET_DEVICE_HEALTH.workflow_id: PRESET_DEVICE_HEALTH,
    PRESET_CAPTURE_PC_TO_PHONE.workflow_id: PRESET_CAPTURE_PC_TO_PHONE,
    PRESET_SHARE_CLIPBOARD.workflow_id: PRESET_SHARE_CLIPBOARD,
    PRESET_PC_SCREENSHOT.workflow_id: PRESET_PC_SCREENSHOT,
    PRESET_STUDY_MODE.workflow_id: PRESET_STUDY_MODE,
    PRESET_FIND_AND_SEND_FILE.workflow_id: PRESET_FIND_AND_SEND_FILE,
    PRESET_CAPTURE_AND_SHARE.workflow_id: PRESET_CAPTURE_AND_SHARE,
}


MAX_CUSTOM_WORKFLOW_STEPS = 15
_DISALLOWED_CUSTOM_STEP_CAPABILITIES = frozenset({
    "workflow_run",
    "snow_workflow_run",
    "workflow_manage",
    "snow_workflow_manage",
})
_WORKFLOW_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,62}$")
_TEMPLATE_SEGMENT_BODY = r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+){1,6}"
_TEMPLATE_EXACT_RE = re.compile(rf"^\$\{{({_TEMPLATE_SEGMENT_BODY})\}}$")
_TEMPLATE_INLINE_RE = re.compile(rf"\$\{{({_TEMPLATE_SEGMENT_BODY})\}}")
_TEMPLATE_ANY_RE = re.compile(r"\$\{([^}]*)\}")
_TEMPLATE_VALID_PATH_RE = re.compile(rf"^{_TEMPLATE_SEGMENT_BODY}$")
_MAX_TEMPLATE_DEPTH = 6


class TemplateRefError(ValueError):
    """Raised when a workflow parameter contains an invalid or missing template reference."""


def _lookup_template_path(ref_path: str, step_outputs: dict[str, Any]) -> Any:
    """Resolve a dotted step output reference without any code or attribute evaluation."""
    parts = ref_path.split(".")
    step_key = parts[0]
    if not isinstance(step_outputs, dict) or step_key not in step_outputs:
        raise TemplateRefError(f"Referenced workflow step '{step_key}' has no completed output.")
    cur: Any = step_outputs[step_key]
    for seg in parts[1:]:
        if isinstance(cur, dict):
            if seg not in cur:
                raise TemplateRefError(f"Missing field '{seg}' in template reference '{ref_path}'.")
            cur = cur[seg]
        elif isinstance(cur, (list, tuple)):
            if not seg.isdigit():
                raise TemplateRefError(f"List index '{seg}' must be non-negative integer in '{ref_path}'.")
            idx_num = int(seg)
            if idx_num < 0 or idx_num >= len(cur):
                raise TemplateRefError(f"Index {idx_num} out of range in template reference '{ref_path}'.")
            cur = cur[idx_num]
        else:
            raise TemplateRefError(f"Cannot traverse field '{seg}' on non-container in '{ref_path}'.")
    return cur


def _resolve_step_templates(obj: Any, step_outputs: dict[str, Any], _depth: int = 0) -> Any:
    """Safely resolve `${step_id.field.subfield}` templates (zero eval, bounded depth)."""
    if _depth > _MAX_TEMPLATE_DEPTH:
        raise TemplateRefError(f"Template recursion depth exceeded maximum ({_MAX_TEMPLATE_DEPTH}).")
    if isinstance(obj, str):
        exact = _TEMPLATE_EXACT_RE.match(obj)
        if exact:
            return _lookup_template_path(exact.group(1), step_outputs)
        if "${" in obj:
            for m in _TEMPLATE_ANY_RE.finditer(obj):
                if not _TEMPLATE_VALID_PATH_RE.match(m.group(1)):
                    raise TemplateRefError(f"Malformed template reference '${{{m.group(1)}}}' in '{obj}'.")
            if "${" in _TEMPLATE_ANY_RE.sub("", obj):
                raise TemplateRefError(f"Unclosed template reference in '{obj}'.")
            return _TEMPLATE_INLINE_RE.sub(
                lambda m: str(_lookup_template_path(m.group(1), step_outputs)),
                obj,
            )
        return obj
    if isinstance(obj, dict):
        return {k: _resolve_step_templates(v, step_outputs, _depth + 1) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_resolve_step_templates(item, step_outputs, _depth + 1) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_resolve_step_templates(item, step_outputs, _depth + 1) for item in obj)
    return obj


class WorkflowOrchestrator:
    """Declarative workflow execution engine delegating all actions to CapabilityEngine."""

    _resolve_step_templates = staticmethod(_resolve_step_templates)

    def __init__(self, capability_engine: Any) -> None:
        self.capability_engine = capability_engine
        self._cancel_flags: dict[str, bool] = {}

    def _find_connected_android_node(self) -> tuple[Optional[str], Optional[str], Optional[str]]:
        """Find an active connected Android node, returning (device_id, device_name, transport)."""
        node_reg = getattr(self.capability_engine, "node_registry", None)
        if not node_reg and hasattr(self.capability_engine, "session_router"):
            sr = getattr(self.capability_engine, "session_router", None)
            if sr:
                node_reg = getattr(sr, "node_registry", None)

        if node_reg and hasattr(node_reg, "list_nodes"):
            nodes = node_reg.list_nodes()

            def _is_android(node: Any) -> bool:
                plat = str(getattr(node, "platform", "") or "").lower()
                dev_type = str(getattr(node, "device_type", "") or "").lower()
                name = str(getattr(node, "device_name", "") or "").lower()
                dev_id = str(getattr(node, "device_id", "") or "").lower()
                return (
                    plat == "android"
                    or dev_type in ("android", "phone")
                    or "android" in name
                    or "realme" in name
                    or "phone" in name
                    or "android" in dev_id
                )

            # Pass 1: connected / reachable android nodes
            for n in nodes:
                if _is_android(n):
                    is_conn = getattr(n, "is_connected", False)
                    reach = getattr(n, "reachability", None) or getattr(n, "reachability_state", None)
                    st_val = str(getattr(reach, "value", reach) or "").upper()
                    if is_conn or any(k in st_val for k in ("ONLINE", "REACHABLE", "CONNECTED")):
                        trans = getattr(n, "transport", None) or getattr(n, "transport_type", None) or "USB ADB / Wi-Fi LAN"
                        dev_name = getattr(n, "device_name", None) or n.device_id
                        return (n.device_id, dev_name, str(trans))

            # Pass 2: any android node
            for n in nodes:
                if _is_android(n):
                    trans = getattr(n, "transport", None) or getattr(n, "transport_type", None) or "Offline"
                    dev_name = getattr(n, "device_name", None) or n.device_id
                    return (n.device_id, dev_name, str(trans))

        return (None, None, None)

    def _find_connected_android_device_id(self) -> Optional[str]:
        """Find an active connected Android node from NodeRegistry or SessionRouter."""
        dev_id, _, _ = self._find_connected_android_node()
        return dev_id

    def list_workflows(self) -> list[dict[str, Any]]:
        """List all available workflow presets and their metadata."""
        return [
            {
                "workflow_id": wf.workflow_id,
                "name": wf.name,
                "description": wf.description,
                "is_mutating": wf.is_mutating,
                "requires_approval": wf.requires_approval,
                "step_count": len(wf.steps),
                "steps": [
                    {
                        "step_id": s.step_id,
                        "name": s.name,
                        "capability": s.capability,
                        "is_mutating": s.is_mutating,
                        "requires_approval": s.requires_approval,
                    }
                    for s in wf.steps
                ],
            }
            for wf in WORKFLOW_REGISTRY.values()
        ]

    def get_workflow(self, workflow_id: str) -> Optional[WorkflowDefinition]:
        """Retrieve workflow definition by ID."""
        return WORKFLOW_REGISTRY.get((workflow_id or "").strip())

    def _get_db_manager(self) -> Any:
        return getattr(self.capability_engine, "db_manager", None)

    @staticmethod
    def _normalize_custom_steps(raw_steps: Any, approval_engine: Any = None) -> list[dict[str, Any]]:
        """Validate and normalize 1..15 custom workflow steps against CAPABILITY_REGISTRY."""
        if not isinstance(raw_steps, list) or not raw_steps:
            raise ValueError("'steps' must be a non-empty list of 1 to 15 workflow steps.")
        if len(raw_steps) > MAX_CUSTOM_WORKFLOW_STEPS:
            raise ValueError(
                f"Custom workflow exceeds maximum {MAX_CUSTOM_WORKFLOW_STEPS} steps ({len(raw_steps)} provided)."
            )

        from snow.mcp.registry import CAPABILITY_REGISTRY

        normalized: list[dict[str, Any]] = []
        for idx, raw in enumerate(raw_steps):
            if not isinstance(raw, dict):
                raise ValueError(f"Step at index {idx} must be an object.")
            raw_cap = str(raw.get("capability") or "").strip()
            if not raw_cap:
                raise ValueError(f"Step at index {idx} is missing a 'capability' string.")
            norm_cap = raw_cap.lower()
            prefixed = norm_cap if norm_cap.startswith("snow_") else f"snow_{norm_cap}"
            if norm_cap not in CAPABILITY_REGISTRY and prefixed not in CAPABILITY_REGISTRY:
                raise ValueError(
                    f"Disallowed capability '{raw_cap}' at step {idx}: must exist in CAPABILITY_REGISTRY."
                )
            if norm_cap in _DISALLOWED_CUSTOM_STEP_CAPABILITIES or prefixed in _DISALLOWED_CUSTOM_STEP_CAPABILITIES:
                raise ValueError(
                    f"Recursive workflow capability '{raw_cap}' cannot be nested inside workflow steps."
                )
            step_params = raw.get("params") if raw.get("params") is not None else raw.get("params_template", {})
            if not isinstance(step_params, dict):
                raise ValueError(f"Step '{raw_cap}' params must be a dictionary.")
            clean_params = dict(step_params)
            for spoof_key in ("principal", "trust_tier", "execution_principal"):
                clean_params.pop(spoof_key, None)
            if approval_engine and hasattr(approval_engine, "is_catastrophic"):
                if approval_engine.is_catastrophic(norm_cap, clean_params):
                    raise ValueError(f"Step {idx} ('{norm_cap}') contains permanently blocked catastrophic parameters.")

            step_id = str(raw.get("step_id") or f"step_{idx + 1}").strip() or f"step_{idx + 1}"
            step_name = str(raw.get("name") or raw_cap).strip()
            step_desc = str(raw.get("description") or "").strip()
            target_dev = raw.get("target_device")
            if target_dev is not None:
                target_dev = str(target_dev).strip() or None
            continue_on_error = bool(raw.get("continue_on_error", False))
            normalized.append(
                {
                    "step_id": step_id,
                    "capability": norm_cap,
                    "name": step_name,
                    "description": step_desc,
                    "params": clean_params,
                    "target_device": target_dev,
                    "continue_on_error": continue_on_error,
                }
            )
        return normalized

    async def manage_workflows(
        self,
        action: str,
        params: Optional[dict[str, Any]] = None,
        ctx: Optional[ExecutionContext] = None,
    ) -> dict[str, Any]:
        """Unified CRUD, dry-run, checkpointed execution, status, and cancel handler for `snow_workflow_manage`."""
        from snow.security.db import current_utc_timestamp, redact_sensitive_data

        p = dict(params or {})
        act = (action or "").strip().lower()
        db = self._get_db_manager()
        effective_ctx = ctx or ExecutionContext(
            principal=ExecutionPrincipal.AI_MCP, origin="workflow_manage"
        )

        if act == "list":
            presets = self.list_workflows()
            customs = db.list_custom_workflows() if db and hasattr(db, "list_custom_workflows") else []
            return {
                "success": True,
                "status": "SUCCESS",
                "action": "list",
                "presets": presets,
                "custom_workflows": customs,
                "workflows": presets + customs,
                "preset_count": len(presets),
                "custom_count": len(customs),
                "count": len(presets) + len(customs),
            }

        if act == "create":
            if not db or not hasattr(db, "create_custom_workflow"):
                return {"success": False, "status": "DATABASE_UNAVAILABLE", "error": "Database manager is required to store workflows."}
            name = str(p.get("name") or "").strip()
            if not name:
                return {"success": False, "status": "INVALID_PAYLOAD", "error": "'name' is required to create a workflow."}
            raw_wf_id = str(p.get("workflow_id") or "").strip()
            wf_id = raw_wf_id or f"wf_{uuid.uuid4().hex[:8]}"
            if not _WORKFLOW_ID_RE.match(wf_id):
                return {"success": False, "status": "INVALID_PAYLOAD", "error": "Invalid workflow_id format (use 2..63 alphanumeric, '_', '-' chars)."}
            if wf_id in WORKFLOW_REGISTRY:
                return {"success": False, "status": "CONFLICT", "error": f"'{wf_id}' is a built-in preset ID and cannot be overwritten."}
            if db.get_custom_workflow(wf_id):
                return {"success": False, "status": "CONFLICT", "error": f"Custom workflow '{wf_id}' already exists."}
            try:
                steps = self._normalize_custom_steps(
                    p.get("steps"),
                    approval_engine=getattr(self.capability_engine, "approval_engine", None),
                )
            except ValueError as v_err:
                return {"success": False, "status": "INVALID_PAYLOAD", "error": str(v_err)}
            desc = str(p.get("description") or "").strip()
            created = db.create_custom_workflow(wf_id, name, desc, steps)
            return {
                "success": True,
                "status": "SUCCESS",
                "action": "create",
                "workflow_id": wf_id,
                "workflow": created,
            }

        if act == "update":
            if not db or not hasattr(db, "update_custom_workflow"):
                return {"success": False, "status": "DATABASE_UNAVAILABLE", "error": "Database manager is required."}
            wf_id = str(p.get("workflow_id") or "").strip()
            if not wf_id:
                return {"success": False, "status": "INVALID_PAYLOAD", "error": "'workflow_id' is required for update."}
            if wf_id in WORKFLOW_REGISTRY:
                return {"success": False, "status": "READ_ONLY_PRESET", "error": f"Built-in preset '{wf_id}' cannot be modified."}
            if not db.get_custom_workflow(wf_id):
                return {"success": False, "status": "NOT_FOUND", "error": f"Custom workflow '{wf_id}' not found."}
            steps = None
            if "steps" in p and p.get("steps") is not None:
                try:
                    steps = self._normalize_custom_steps(
                        p.get("steps"),
                        approval_engine=getattr(self.capability_engine, "approval_engine", None),
                    )
                except ValueError as v_err:
                    return {"success": False, "status": "INVALID_PAYLOAD", "error": str(v_err)}
            new_name = str(p["name"]).strip() if p.get("name") is not None else None
            if new_name == "":
                return {"success": False, "status": "INVALID_PAYLOAD", "error": "'name' cannot be empty."}
            new_desc = str(p["description"]).strip() if p.get("description") is not None else None
            updated = db.update_custom_workflow(wf_id, name=new_name, description=new_desc, steps=steps)
            return {
                "success": True,
                "status": "SUCCESS",
                "action": "update",
                "workflow_id": wf_id,
                "workflow": updated,
            }

        if act == "delete":
            if not db or not hasattr(db, "delete_custom_workflow"):
                return {"success": False, "status": "DATABASE_UNAVAILABLE", "error": "Database manager is required."}
            wf_id = str(p.get("workflow_id") or "").strip()
            if not wf_id:
                return {"success": False, "status": "INVALID_PAYLOAD", "error": "'workflow_id' is required for delete."}
            if wf_id in WORKFLOW_REGISTRY:
                return {"success": False, "status": "READ_ONLY_PRESET", "error": f"Built-in preset '{wf_id}' cannot be deleted."}
            deleted = db.delete_custom_workflow(wf_id)
            if not deleted:
                return {"success": False, "status": "NOT_FOUND", "error": f"Custom workflow '{wf_id}' not found."}
            return {
                "success": True,
                "status": "SUCCESS",
                "action": "delete",
                "workflow_id": wf_id,
                "deleted": True,
            }

        if act == "status":
            if not db or not hasattr(db, "get_workflow_run"):
                return {"success": False, "status": "DATABASE_UNAVAILABLE", "error": "Database manager is required."}
            run_id = str(p.get("run_id") or "").strip()
            if run_id:
                rec = db.get_workflow_run(run_id)
                if not rec:
                    return {"success": False, "status": "NOT_FOUND", "error": f"Workflow run '{run_id}' not found."}
                return {"success": True, "status": "SUCCESS", "action": "status", "run": rec}
            wf_filter = str(p.get("workflow_id") or "").strip() or None
            limit = int(p.get("limit") or 20)
            runs = db.list_workflow_runs(workflow_id=wf_filter, limit=limit)
            return {"success": True, "status": "SUCCESS", "action": "status", "runs": runs, "count": len(runs)}

        if act == "cancel":
            if not db or not hasattr(db, "request_workflow_run_cancel"):
                return {"success": False, "status": "DATABASE_UNAVAILABLE", "error": "Database manager is required."}
            run_id = str(p.get("run_id") or "").strip()
            if not run_id:
                return {"success": False, "status": "INVALID_PAYLOAD", "error": "'run_id' is required for cancel."}
            self._cancel_flags[run_id] = True
            updated = db.request_workflow_run_cancel(run_id)
            if not updated:
                return {"success": False, "status": "NOT_FOUND", "error": f"Workflow run '{run_id}' not found."}
            return {
                "success": True,
                "status": "SUCCESS",
                "action": "cancel",
                "run_id": run_id,
                "run": updated,
            }

        if act == "run":
            from snow.capabilities.engine import CapabilityRequest, CapabilityResponse

            resume_run_id = str(p.get("run_id") or "").strip()
            resumed_row = db.get_workflow_run(resume_run_id) if (resume_run_id and db and hasattr(db, "get_workflow_run")) else None
            wf_id = str(p.get("workflow_id") or (resumed_row["workflow_id"] if resumed_row else "")).strip()
            if not wf_id:
                return {"success": False, "status": "INVALID_PAYLOAD", "error": "'workflow_id' (or valid paused 'run_id') is required to run."}

            preset = self.get_workflow(wf_id)
            custom = db.get_custom_workflow(wf_id) if (not preset and db and hasattr(db, "get_custom_workflow")) else None
            if not preset and not custom:
                return {"success": False, "status": "NOT_FOUND", "error": f"Workflow '{wf_id}' not found."}

            wf_name = preset.name if preset else str(custom["name"])
            raw_step_list: list[dict[str, Any]]
            if preset:
                raw_step_list = [
                    {
                        "step_id": s.step_id,
                        "capability": s.capability,
                        "name": s.name,
                        "description": s.description,
                        "params": dict(s.params_template),
                        "target_device": s.target_device,
                        "continue_on_error": False,
                    }
                    for s in preset.steps
                ]
            else:
                try:
                    raw_step_list = self._normalize_custom_steps(
                        custom.get("steps"),
                        approval_engine=getattr(self.capability_engine, "approval_engine", None),
                    )
                except ValueError as v_err:
                    return {"success": False, "status": "INVALID_PAYLOAD", "error": str(v_err)}

            dry_run = bool(p.get("dry_run", False))
            run_id = resume_run_id if resumed_row else f"wfr_{uuid.uuid4().hex[:12]}"
            if dry_run:
                planned = [
                    {
                        "step_id": s["step_id"],
                        "order": idx + 1,
                        "capability": s["capability"],
                        "name": s["name"],
                        "target_device": s.get("target_device") or p.get("target_device"),
                        "params_keys": sorted(list((s.get("params") or {}).keys())),
                        "status": "PLANNED",
                    }
                    for idx, s in enumerate(raw_step_list)
                ]
                now_iso = current_utc_timestamp()
                if db and hasattr(db, "create_workflow_run") and not resumed_row:
                    db.create_workflow_run(
                        run_id=run_id,
                        workflow_id=wf_id,
                        workflow_name=wf_name,
                        status="DRY_RUN",
                        total_steps=len(raw_step_list),
                        dry_run=True,
                        step_results=planned,
                        final_output={"dry_run": True, "step_count": len(raw_step_list)},
                        finished_timestamp=now_iso,
                    )
                return {
                    "success": True,
                    "status": "DRY_RUN",
                    "action": "run",
                    "dry_run": True,
                    "run_id": run_id,
                    "workflow_id": wf_id,
                    "workflow_name": wf_name,
                    "total_steps": len(raw_step_list),
                    "planned_steps": planned,
                }

            start_idx = 0
            step_results: list[dict[str, Any]] = []
            final_output: dict[str, Any] = {}
            step_outputs: dict[str, Any] = {}
            succeeded_count = 0
            failed_count = 0
            if resumed_row:
                if resumed_row.get("status") != "PENDING_APPROVAL":
                    return {
                        "success": False,
                        "status": "INVALID_STATE",
                        "error": f"Run '{resume_run_id}' is in status '{resumed_row.get('status')}', not 'PENDING_APPROVAL'.",
                    }
                prior = list(resumed_row.get("step_results") or [])
                if prior and prior[-1].get("status") == "PENDING_APPROVAL":
                    prior.pop()
                step_results = prior
                start_idx = max(0, len(step_results))
                prior_out = resumed_row.get("final_output")
                if isinstance(prior_out, dict):
                    for k, v in prior_out.items():
                        if k != "approval_request":
                            final_output[k] = v
                            step_outputs[k] = v
                for sr in step_results:
                    st_sr = sr.get("status")
                    if st_sr == "SUCCESS":
                        succeeded_count += 1
                        sr_data = sr.get("data")
                        if sr_data is not None:
                            if sr.get("step_id"):
                                step_outputs[str(sr["step_id"])] = sr_data
                            if sr.get("order"):
                                step_outputs[f"step_{sr['order']}"] = sr_data
                    elif st_sr == "FAILED":
                        failed_count += 1
                if db and hasattr(db, "update_workflow_run"):
                    db.update_workflow_run(
                        run_id=run_id,
                        status="RUNNING",
                        current_step_index=start_idx,
                        step_results=step_results,
                        final_output=final_output,
                    )
            elif db and hasattr(db, "create_workflow_run"):
                db.create_workflow_run(
                    run_id=run_id,
                    workflow_id=wf_id,
                    workflow_name=wf_name,
                    status="RUNNING",
                    total_steps=len(raw_step_list),
                    dry_run=False,
                )

            self._cancel_flags[run_id] = False
            caller_approval_id = p.get("approval_id")
            override_params = p.get("params") if isinstance(p.get("params"), dict) else {}
            overall_status = "COMPLETED"
            overall_error: Optional[str] = None
            pending_approval_payload: Optional[dict[str, Any]] = None

            try:
                for idx in range(start_idx, len(raw_step_list)):
                    step = raw_step_list[idx]
                    db_run_snap = db.get_workflow_run(run_id) if (db and hasattr(db, "get_workflow_run")) else None
                    if self._cancel_flags.get(run_id) or (db_run_snap and db_run_snap.get("cancel_requested")):
                        overall_status = "CANCELLED"
                        overall_error = f"Workflow run '{run_id}' cancelled before step {idx + 1}."
                        step_results.append(
                            {
                                "step_id": step["step_id"],
                                "order": idx + 1,
                                "capability": step["capability"],
                                "name": step["name"],
                                "status": "CANCELLED",
                                "error": "Cancelled prior to step execution.",
                            }
                        )
                        break

                    step_params = dict(step.get("params") or {})
                    if override_params:
                        step_params.update(override_params)
                    # Inject caller approval_id only for the step currently unblocking owner approval
                    if caller_approval_id and (not resumed_row or idx == start_idx):
                        step_params["approval_id"] = caller_approval_id
                        caller_approval_id = None

                    target_dev = step.get("target_device") or p.get("target_device")
                    if target_dev == "android":
                        actual_android = self._find_connected_android_device_id()
                        if actual_android:
                            target_dev = actual_android
                            step_params["device_id"] = actual_android

                    try:
                        step_params = _resolve_step_templates(step_params, step_outputs)
                    except TemplateRefError as tref_err:
                        failed_count += 1
                        err_msg = f"INVALID_TEMPLATE_REF: {tref_err}"
                        step_results.append(
                            {
                                "step_id": step["step_id"],
                                "order": idx + 1,
                                "capability": step["capability"],
                                "name": step["name"],
                                "status": "FAILED",
                                "error_code": "INVALID_TEMPLATE_REF",
                                "duration_seconds": 0.0,
                                "error": err_msg,
                            }
                        )
                        overall_error = f"Step '{step['name']}' template resolution failed: {err_msg}"
                        if step.get("continue_on_error"):
                            if db and hasattr(db, "update_workflow_run"):
                                db.update_workflow_run(
                                    run_id=run_id,
                                    status="RUNNING",
                                    current_step_index=idx + 1,
                                    step_results=step_results,
                                    final_output=final_output,
                                )
                            continue
                        overall_status = "INVALID_TEMPLATE_REF"
                        if db and hasattr(db, "update_workflow_run"):
                            db.update_workflow_run(
                                run_id=run_id,
                                status="FAILED",
                                current_step_index=idx + 1,
                                step_results=step_results,
                                final_output=final_output,
                                error=overall_error,
                                finished_timestamp=current_utc_timestamp(),
                            )
                        break

                    req = CapabilityRequest(
                        action=step["capability"],
                        params=step_params,
                        target_device=target_dev,
                    )
                    t0 = time.monotonic()
                    try:
                        resp: CapabilityResponse = await self.capability_engine.execute(req, ctx=effective_ctx)
                    except Exception as step_exc:
                        resp = CapabilityResponse(success=False, status="STEP_EXCEPTION", error=str(step_exc))
                    dur = round(time.monotonic() - t0, 4)

                    if resp.status == "APPROVAL_REQUIRED":
                        pending_approval_payload = resp.data if isinstance(resp.data, dict) else {}
                        step_results.append(
                            {
                                "step_id": step["step_id"],
                                "order": idx + 1,
                                "capability": step["capability"],
                                "name": step["name"],
                                "status": "PENDING_APPROVAL",
                                "duration_seconds": dur,
                                "approval_request": pending_approval_payload,
                                "error": resp.error,
                            }
                        )
                        overall_status = "PENDING_APPROVAL"
                        overall_error = f"Workflow paused at step '{step['name']}' awaiting owner approval."
                        if db and hasattr(db, "update_workflow_run"):
                            db.update_workflow_run(
                                run_id=run_id,
                                status="PENDING_APPROVAL",
                                current_step_index=idx + 1,
                                step_results=step_results,
                                final_output={"approval_request": pending_approval_payload},
                                error=overall_error,
                            )
                        break

                    if not resp.success:
                        failed_count += 1
                        err_msg = resp.error or f"Capability '{step['capability']}' failed ({resp.status})."
                        step_results.append(
                            {
                                "step_id": step["step_id"],
                                "order": idx + 1,
                                "capability": step["capability"],
                                "name": step["name"],
                                "status": "FAILED",
                                "duration_seconds": dur,
                                "error": err_msg,
                            }
                        )
                        overall_error = f"Step '{step['name']}' failed: {resp.error or resp.status}"
                        if step.get("continue_on_error"):
                            if db and hasattr(db, "update_workflow_run"):
                                db.update_workflow_run(
                                    run_id=run_id,
                                    status="RUNNING",
                                    current_step_index=idx + 1,
                                    step_results=step_results,
                                    final_output=final_output,
                                )
                            continue
                        overall_status = "FAILED"
                        if db and hasattr(db, "update_workflow_run"):
                            db.update_workflow_run(
                                run_id=run_id,
                                status="FAILED",
                                current_step_index=idx + 1,
                                step_results=step_results,
                                final_output=final_output,
                                error=overall_error,
                                finished_timestamp=current_utc_timestamp(),
                            )
                        break

                    succeeded_count += 1
                    clean_step_data = redact_sensitive_data(resp.data if isinstance(resp.data, dict) else {"result": resp.data})
                    final_output[step["step_id"]] = clean_step_data
                    step_outputs[step["step_id"]] = clean_step_data
                    step_outputs[f"step_{idx + 1}"] = clean_step_data
                    step_results.append(
                        {
                            "step_id": step["step_id"],
                            "order": idx + 1,
                            "capability": step["capability"],
                            "name": step["name"],
                            "status": "SUCCESS",
                            "duration_seconds": dur,
                            "data": clean_step_data,
                        }
                    )
                    if db and hasattr(db, "update_workflow_run"):
                        db.update_workflow_run(
                            run_id=run_id,
                            status="RUNNING",
                            current_step_index=idx + 1,
                            step_results=step_results,
                            final_output=final_output,
                        )

                if overall_status == "COMPLETED" and failed_count > 0:
                    if succeeded_count > 0:
                        overall_status = "PARTIAL"
                    else:
                        overall_status = "FAILED"
                        overall_error = overall_error or "All workflow steps failed."

                if overall_status == "COMPLETED":
                    if db and hasattr(db, "update_workflow_run"):
                        db.update_workflow_run(
                            run_id=run_id,
                            status="COMPLETED",
                            current_step_index=len(raw_step_list),
                            step_results=step_results,
                            final_output=final_output,
                            finished_timestamp=current_utc_timestamp(),
                        )
                elif overall_status == "PARTIAL":
                    if db and hasattr(db, "update_workflow_run"):
                        db.update_workflow_run(
                            run_id=run_id,
                            status="PARTIAL",
                            current_step_index=len(step_results),
                            step_results=step_results,
                            final_output=final_output,
                            error=overall_error,
                            finished_timestamp=current_utc_timestamp(),
                        )
                elif overall_status == "FAILED":
                    if db and hasattr(db, "update_workflow_run"):
                        db.update_workflow_run(
                            run_id=run_id,
                            status="FAILED",
                            current_step_index=len(step_results),
                            step_results=step_results,
                            final_output=final_output,
                            error=overall_error,
                            finished_timestamp=current_utc_timestamp(),
                        )
                elif overall_status == "CANCELLED":
                    if db and hasattr(db, "update_workflow_run"):
                        db.update_workflow_run(
                            run_id=run_id,
                            status="CANCELLED",
                            current_step_index=len(step_results),
                            step_results=step_results,
                            final_output=final_output,
                            error=overall_error,
                            finished_timestamp=current_utc_timestamp(),
                        )
            finally:
                self._cancel_flags.pop(run_id, None)

            out: dict[str, Any] = {
                "success": overall_status in ("COMPLETED", "PARTIAL"),
                "status": overall_status,
                "action": "run",
                "run_id": run_id,
                "workflow_id": wf_id,
                "workflow_name": wf_name,
                "current_step_index": len(step_results),
                "total_steps": len(raw_step_list),
                "step_results": step_results,
                "final_output": final_output,
                "error": overall_error,
            }
            if pending_approval_payload:
                out["approval_request"] = pending_approval_payload
                if pending_approval_payload.get("request_id"):
                    out["approval_request_id"] = pending_approval_payload["request_id"]
                if pending_approval_payload.get("next_action"):
                    out["next_action"] = pending_approval_payload["next_action"]
            return out

        return {
            "success": False,
            "status": "INVALID_ACTION",
            "error": f"Unsupported workflow_manage action '{action}'. Allowed: create, list, update, delete, run, status, cancel.",
        }

    async def run_workflow(
        self,
        workflow_id: str,
        params: Optional[dict[str, Any]] = None,
        ctx: Optional[ExecutionContext] = None,
        workflow_approved: bool = False,
    ) -> WorkflowExecutionReport:
        """Execute a declared workflow in sequential steps through CapabilityEngine.

        Args:
            workflow_id: Registered preset identifier.
            params: Optional caller arguments mapped to steps.
            ctx: ExecutionContext (derives caller principal, e.g. OWNER_MANUAL or AI_MCP).
            workflow_approved: Trusted flag from CapabilityEngine indicating that human owner
                               approval for this workflow was verified and consumed.

        Returns:
            Structured WorkflowExecutionReport.
        """
        effective_ctx = ctx or ExecutionContext(
            principal=ExecutionPrincipal.AI_MCP, origin="workflow_default"
        )
        wf = self.get_workflow(workflow_id)
        if not wf:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            return WorkflowExecutionReport(
                workflow_id=workflow_id or "unknown",
                name="Unknown Workflow",
                status="FAILED",
                start_time=now_iso,
                finish_time=now_iso,
                total_duration_seconds=0.0,
                current_step_index=0,
                total_steps=0,
                step_results=[],
                error=f"Workflow '{workflow_id}' is not registered. Allowed: {list(WORKFLOW_REGISTRY.keys())}",
            )

        start_time_mono = time.monotonic()
        start_time_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        step_results: list[WorkflowStepResult] = []
        overall_status = "COMPLETED"
        overall_error: Optional[str] = None
        accumulated_data: dict[str, Any] = {}
        raw_clipboard_text: str = ""

        input_params = dict(params or {})
        # Strip spoofable security keys
        input_params.pop("principal", None)
        input_params.pop("trust_tier", None)
        input_params.pop("execution_principal", None)

        # Security Policy: A caller-supplied approval_id in input_params NEVER independently grants
        # OWNER_MANUAL privileges. Privileges are ONLY promoted to OWNER_MANUAL if the caller is
        # already OWNER_MANUAL or if CapabilityEngine verified and consumed an authentic owner approval
        # token (workflow_approved=True).
        is_owner_authorized = (
            effective_ctx.principal == ExecutionPrincipal.OWNER_MANUAL
            or workflow_approved is True
        )
        step_execution_ctx = (
            ExecutionContext(
                principal=ExecutionPrincipal.OWNER_MANUAL,
                origin=f"workflow:{workflow_id}",
                device_id=effective_ctx.device_id,
            )
            if is_owner_authorized
            else effective_ctx
        )

        for idx, step in enumerate(wf.steps):
            step_order = idx + 1
            step_start_mono = time.monotonic()
            step_start_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

            # Merge step template with validated parameters
            step_params = dict(step.params_template)
            if step.step_id == "step_find_file":
                if "query" in input_params:
                    step_params["query"] = str(input_params["query"])
                if "root_path" in input_params:
                    step_params["root_path"] = str(input_params["root_path"])
            # Propagate outputs from previous steps when relevant
            if step.step_id == "step_deliver_to_phone" and "step_capture_screen" in accumulated_data:
                cap_data = accumulated_data["step_capture_screen"]
                if "file_path" in cap_data:
                    step_params["file_path"] = cap_data["file_path"]
                if "file_name" in cap_data:
                    step_params["file_name"] = cap_data["file_name"]
                if "sha256" in cap_data:
                    step_params["sha256"] = cap_data["sha256"]
                if "transfer_id" in cap_data:
                    step_params["transfer_id"] = cap_data["transfer_id"]
            elif step.step_id == "step_deliver_to_phone" and "step_find_file" in accumulated_data:
                find_data = accumulated_data["step_find_file"]
                matches = find_data.get("matches") if isinstance(find_data, dict) else None
                if isinstance(matches, list) and matches:
                    first_match = matches[0]
                    if isinstance(first_match, dict):
                        fp = first_match.get("full_path") or first_match.get("path")
                        if fp:
                            step_params["file_path"] = fp
                        if first_match.get("name"):
                            step_params["file_name"] = first_match["name"]
                elif "file_path" in input_params:
                    step_params["file_path"] = input_params["file_path"]

            target_dev = step.target_device or input_params.get("target_device")

            # Check if workflow timeout exceeded
            if (time.monotonic() - start_time_mono) > wf.max_timeout_seconds:
                overall_status = "FAILED"
                overall_error = f"Workflow exceeded timeout limit ({wf.max_timeout_seconds}s)."
                step_results.append(
                    WorkflowStepResult(
                        step_id=step.step_id,
                        order=step_order,
                        capability=step.capability,
                        name=step.name,
                        status="CANCELLED",
                        start_time=step_start_iso,
                        finish_time=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        duration_seconds=0.0,
                        error="Cancelled due to workflow timeout.",
                    )
                )
                break

            # Handle clipboard push step specifically
            if step.step_id == "step_push_to_phone":
                actual_android_id, actual_android_name, _ = self._find_connected_android_node()
                if not raw_clipboard_text or len(raw_clipboard_text.strip()) == 0:
                    # Clipboard is empty: record clean empty summary without failing
                    step_finish_mono = time.monotonic()
                    step_finish_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
                    empty_data = {
                        "status": "EMPTY",
                        "synced_chars": 0,
                        "is_empty": True,
                        "message": "Clipboard is empty; no text to synchronize.",
                        "device_name": actual_android_name or "Android Phone",
                    }
                    accumulated_data[step.step_id] = empty_data
                    accumulated_data["sync_summary"] = empty_data
                    step_results.append(
                        WorkflowStepResult(
                            step_id=step.step_id,
                            order=step_order,
                            capability=step.capability,
                            name=step.name,
                            status="SUCCESS",
                            start_time=step_start_iso,
                            finish_time=step_finish_iso,
                            duration_seconds=step_finish_mono - step_start_mono,
                            data=empty_data,
                        )
                    )
                    continue

                if not actual_android_id:
                    # Non-empty clipboard but peer is offline: report partial failure honestly
                    step_finish_mono = time.monotonic()
                    step_finish_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
                    offline_data = {"status": "DEVICE_OFFLINE", "synced_chars": 0, "is_empty": False}
                    step_results.append(
                        WorkflowStepResult(
                            step_id=step.step_id,
                            order=step_order,
                            capability=step.capability,
                            name=step.name,
                            status="FAILED",
                            start_time=step_start_iso,
                            finish_time=step_finish_iso,
                            duration_seconds=step_finish_mono - step_start_mono,
                            data=offline_data,
                            error="Connected Android phone is offline or unreachable.",
                        )
                    )
                    overall_status = "PARTIAL"
                    overall_error = "Connected Android phone is offline or unreachable; clipboard could not be synchronized."
                    break

                target_dev = actual_android_id
                step_params["target"] = actual_android_id
                step_params["text"] = raw_clipboard_text
            elif target_dev == "android":
                # Resolve dynamic Android target device ID when available
                actual_android_id = self._find_connected_android_device_id()
                if actual_android_id:
                    target_dev = actual_android_id
                    step_params["device_id"] = actual_android_id

            # Execute step through CapabilityEngine
            req = CapabilityRequest(
                action=step.capability,
                params=step_params,
                target_device=target_dev,
            )

            try:
                resp: CapabilityResponse = await self.capability_engine.execute(req, ctx=step_execution_ctx)
            except Exception as step_exc:
                resp = CapabilityResponse(
                    success=False,
                    status="STEP_EXCEPTION",
                    error=f"Step execution error: {step_exc}",
                )

            step_finish_mono = time.monotonic()
            step_finish_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            duration = step_finish_mono - step_start_mono

            if resp.status == "APPROVAL_REQUIRED":
                # Workflow paused awaiting human owner approval
                app_data = resp.data if isinstance(resp.data, dict) else {}
                step_results.append(
                    WorkflowStepResult(
                        step_id=step.step_id,
                        order=step_order,
                        capability=step.capability,
                        name=step.name,
                        status="PENDING_APPROVAL",
                        start_time=step_start_iso,
                        finish_time=step_finish_iso,
                        duration_seconds=duration,
                        approval_request=app_data,
                        error=resp.error,
                    )
                )
                overall_status = "PENDING_APPROVAL"
                overall_error = f"Workflow paused at step '{step.name}' awaiting owner approval."
                break

            elif not resp.success:
                # If non-critical cross-device peer is offline, mark as PARTIAL instead of failing entire workflow
                is_optional_peer_step = step.step_id in (
                    "step_phone_battery",
                    "step_deliver_to_phone",
                    "step_phone_dnd",
                ) and resp.status in (
                    "DEVICE_NOT_FOUND",
                    "NO_DEVICES_PAIRED",
                    "ROUTER_UNAVAILABLE",
                    "PEER_OFFLINE",
                    "OFFLINE",
                    "DEVICE_OFFLINE",
                    "DEVICE_UNREACHABLE",
                )
                if is_optional_peer_step:
                    step_results.append(
                        WorkflowStepResult(
                            step_id=step.step_id,
                            order=step_order,
                            capability=step.capability,
                            name=step.name,
                            status="SKIPPED",
                            start_time=step_start_iso,
                            finish_time=step_finish_iso,
                            duration_seconds=duration,
                            data={"status": resp.status, "message": "Phone is offline or unreachable; diagnostics unavailable."},
                            error=resp.error,
                        )
                    )
                    overall_status = "PARTIAL"
                    continue

                # Step failed: record failure and fail-fast
                step_results.append(
                    WorkflowStepResult(
                        step_id=step.step_id,
                        order=step_order,
                        capability=step.capability,
                        name=step.name,
                        status="FAILED",
                        start_time=step_start_iso,
                        finish_time=step_finish_iso,
                        duration_seconds=duration,
                        error=resp.error or f"Capability '{step.capability}' failed with status {resp.status}.",
                    )
                )
                overall_status = "FAILED"
                overall_error = f"Workflow step '{step.name}' failed: {resp.error}"
                break

            else:
                # Step succeeded
                clean_data = resp.data if isinstance(resp.data, dict) else {"result": resp.data}
                # Capture raw clipboard text safely before redacting report output
                if step.step_id == "step_read_clipboard":
                    raw_clipboard_text = str((resp.data or {}).get("text", "") or "")
                # Prevent leaking raw clipboard text
                if "text" in clean_data and (step.capability.startswith("windows_clipboard") or "clipboard" in step.capability):
                    clean_data = dict(clean_data)
                    clean_data["text"] = "[REDACTED_CLIPBOARD_TEXT]"

                accumulated_data[step.step_id] = clean_data
                step_results.append(
                    WorkflowStepResult(
                        step_id=step.step_id,
                        order=step_order,
                        capability=step.capability,
                        name=step.name,
                        status="SUCCESS",
                        start_time=step_start_iso,
                        finish_time=step_finish_iso,
                        duration_seconds=duration,
                        data=clean_data,
                    )
                )

        total_duration = time.monotonic() - start_time_mono
        finish_time_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        # Build consumer-friendly workflow summary metadata
        actual_id, actual_name, actual_trans = self._find_connected_android_node()
        if wf.workflow_id == "device_health_snapshot":
            win_data = accumulated_data.get("step_windows_telemetry", {})
            cpu_obj = win_data.get("cpu") if isinstance(win_data.get("cpu"), dict) else {}
            mem_obj = win_data.get("memory") if isinstance(win_data.get("memory"), dict) else {}
            disk_obj = win_data.get("disk") if isinstance(win_data.get("disk"), dict) else {}

            cpu_pct = cpu_obj.get("utilization_percent") if cpu_obj.get("utilization_percent") is not None else win_data.get("cpu_percent")
            ram_used = mem_obj.get("used_mb") if mem_obj.get("used_mb") is not None else (
                round(win_data["ram_used_bytes"] / (1024 * 1024), 2) if "ram_used_bytes" in win_data else None
            )
            ram_total = mem_obj.get("total_mb") if mem_obj.get("total_mb") is not None else (
                round(win_data["ram_total_bytes"] / (1024 * 1024), 2) if "ram_total_bytes" in win_data else None
            )
            ram_pct = mem_obj.get("percent") if mem_obj.get("percent") is not None else win_data.get("ram_percent")
            disk_pct = disk_obj.get("percent") if disk_obj.get("percent") is not None else win_data.get("disk_c_percent")

            phone_battery = accumulated_data.get("step_phone_battery", {})
            accumulated_data["health_summary"] = {
                "windows": {
                    "hostname": win_data.get("hostname") or win_data.get("node_name") or "Windows Laptop",
                    "cpu_percent": cpu_pct,
                    "ram_used_mb": ram_used,
                    "ram_total_mb": ram_total,
                    "ram_percent": ram_pct,
                    "disk_percent": disk_pct,
                },
                "phone": {
                    "device_name": actual_name or "Android Phone",
                    "battery_percent": phone_battery.get("battery_level") or phone_battery.get("battery_percent") or phone_battery.get("level"),
                    "charging": phone_battery.get("is_charging") or phone_battery.get("charging"),
                    "transport": actual_trans or "USB ADB / Wi-Fi LAN",
                    "ram_total_bytes": phone_battery.get("ram_total_bytes"),
                    "ram_available_bytes": phone_battery.get("ram_available_bytes"),
                    "storage_total_bytes": phone_battery.get("storage_total_bytes"),
                    "storage_available_bytes": phone_battery.get("storage_available_bytes"),
                    "is_online": actual_id is not None and "step_phone_battery" in accumulated_data,
                },
            }
        elif wf.workflow_id == "pc_screenshot":
            cap_data = accumulated_data.get("step_pc_screenshot") or accumulated_data.get("step_capture_screen", {})
            w = cap_data.get("width")
            h = cap_data.get("height")
            dims = f"{w} × {h}" if (w is not None and h is not None) else (cap_data.get("dimensions") or cap_data.get("resolution"))
            accumulated_data["capture_summary"] = {
                "dimensions": dims,
                "file_size_bytes": cap_data.get("size_bytes") if cap_data.get("size_bytes") is not None else cap_data.get("file_size_bytes"),
                "file_name": cap_data.get("file_name"),
                "captured_at": cap_data.get("captured_at") or finish_time_iso,
            }
        elif wf.workflow_id == "capture_pc_to_phone":
            cap_data = accumulated_data.get("step_pc_screenshot") or accumulated_data.get("step_capture_screen", {})
            del_data = accumulated_data.get("step_deliver_to_phone", {})
            w = cap_data.get("width")
            h = cap_data.get("height")
            dims = f"{w} × {h}" if (w is not None and h is not None) else (cap_data.get("dimensions") or cap_data.get("resolution"))
            accumulated_data["delivery_summary"] = {
                "dimensions": dims,
                "file_size_bytes": cap_data.get("size_bytes") if cap_data.get("size_bytes") is not None else cap_data.get("file_size_bytes"),
                "file_name": cap_data.get("file_name"),
                "destination_device": actual_name or "realme RMX5110",
                "transfer_status": del_data.get("status") or "SUCCESS",
                "duration_seconds": del_data.get("duration_seconds"),
            }
        elif wf.workflow_id == "share_clipboard_and_notify":
            if "sync_summary" not in accumulated_data:
                push_res = accumulated_data.get("step_push_to_phone", {})
                synced_chars = len(raw_clipboard_text) if raw_clipboard_text else 0
                accumulated_data["sync_summary"] = {
                    "synced_chars": synced_chars,
                    "is_empty": not bool(raw_clipboard_text),
                    "device_name": actual_name or "realme RMX5110",
                    "status": "SUCCESS" if raw_clipboard_text else "EMPTY",
                }

        return WorkflowExecutionReport(
            workflow_id=wf.workflow_id,
            name=wf.name,
            status=overall_status,
            start_time=start_time_iso,
            finish_time=finish_time_iso,
            total_duration_seconds=total_duration,
            current_step_index=len(step_results),
            total_steps=len(wf.steps),
            step_results=[s.to_dict() for s in step_results],
            final_output=accumulated_data,
            error=overall_error,
        )

