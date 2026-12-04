"""Authenticated loopback IPC bridge connecting the SNOW MCP server to SNOW Core.

In Phase 8 (SNOW V2), the bridge implements dual-tier capability execution:
1. Local Windows Execution (In-Process):
   For local Windows capabilities (telemetry, processes, files, apps, terminal, clipboard),
   the bridge executes directly in-process against local Windows capability instances.
   The absence of the Core daemon or an offline phone NEVER prevents local execution.
   If Core IPC is actively running, requests may seamlessly leverage the Core or in-process
   execution without distinction.
2. Cross-Device Execution (Auto-Daemon Lifecycle):
   For tools that genuinely require cross-device state (Android operations, device list,
   status, clipboard sync), the bridge checks IPC readiness and automatically spawns the
   headless Core daemon via CoreDaemonManager if Core is currently offline.

SECURITY INVARIANTS:
1. Local Loopback Only: Connects exclusively to 127.0.0.1.
2. Secret Authentication: Automatically loads and presents ~/.snow/ipc.secret for IPC.
3. Strict Stdio Isolation: Daemon output is directed to log files; MCP stdio is never polluted.
4. Fail-Safe Error Handling: Converts transport dropouts and offline states into structured errors.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional
import urllib.parse
import uuid

from snow.capabilities.engine import CapabilityEngine, CapabilityRequest, CapabilityResponse
from snow.capabilities.windows.apps import WindowsAppLauncher
from snow.capabilities.windows.clipboard import WindowsClipboardManager
from snow.capabilities.windows.files import WindowsFileManager
from snow.capabilities.windows.processes import WindowsProcessMonitor
from snow.capabilities.windows.telemetry import WindowsTelemetry
from snow.capabilities.windows.terminal import WindowsTerminalExecutor
from snow.core.ipc import (
    DEFAULT_IPC_SECRET_FILENAME,
    IPC_PROTOCOL_VERSION,
    MAX_IPC_MESSAGE_SIZE,
    get_default_secret_path,
)
from snow.daemon import CoreDaemonManager
from snow.mcp.registry import ToolCategory, get_tool_category, is_local_windows_tool
from snow.security import ExecutionContext, ExecutionPrincipal

logger = logging.getLogger(__name__)


def resolve_target_device(
    devices: list[dict[str, Any]],
    target_query: str = "",
    platform: Optional[str] = None,
) -> tuple[Optional[str], Optional[dict[str, Any]]]:
    """Resolve a target device query into a concrete device_id or structured error.

    Resolution rules:
    - If platform is specified (e.g., 'android'):
      - Exclude local Windows host node.
      - Exclude nodes where is_local == True.
      - Exclude nodes whose transport is 'local'.
      - Exclude reserved local IDs such as 'local' and 'desktop-core'.
      - Exclude non-matching platforms (e.g. windows when targeting android).
      - Never silently route an Android operation to the Windows host.
    - If target_query is empty, 'default', or None:
      - Filter to paired devices among eligible candidates.
      - If 0 paired devices:
        - Check connected devices among eligible candidates.
        - If exactly 1 connected: return (device_id, None).
        - If > 1 connected: return DEVICE_REQUIRED.
        - If 0 connected: return NO_DEVICES_PAIRED.
      - If exactly 1 paired device: return (device_id, None).
      - If > 1 paired devices:
        - Check connected devices among paired devices.
        - If exactly 1 is connected: return (device_id, None).
        - If > 1 connected: return DEVICE_REQUIRED with available_devices: connected.
        - If 0 connected: return DEVICE_REQUIRED with available_devices: paired.
    - If target_query is specified:
      - If target_query specifically targets an excluded local Windows node when targeting android:
        return (None, {"success": False, "status": "DEVICE_NOT_FOUND", "error": f"Cannot route Android operation to local Windows node '{clean_q}'."}).
      - Check exact device_id match among eligible devices.
      - Check exact device_name match (case-insensitive) among eligible devices.
      - Check substring or prefix match (case-insensitive, min 3 chars) among eligible devices.
      - If multiple matches: return AMBIGUOUS_DEVICE.
      - If no matches: return DEVICE_NOT_FOUND.
    """
    clean_q = (target_query or "").strip()

    def is_local_windows_node(d: dict[str, Any]) -> bool:
        dev_id = str(d.get("device_id") or "").lower()
        return bool(
            d.get("is_local") is True
            or str(d.get("transport") or "").lower() == "local"
            or dev_id in ("local", "desktop-core")
        )

    # Determine candidate devices based on platform constraints and local node exclusion
    eligible: list[dict[str, Any]] = []
    for d in devices:
        if platform and platform.lower() == "android":
            if is_local_windows_node(d):
                continue
            p = str(d.get("platform") or "").lower()
            if p in ("windows", "desktop", "pc"):
                continue
            eligible.append(d)
        else:
            if not clean_q and is_local_windows_node(d):
                continue
            eligible.append(d)

    if not clean_q or clean_q.lower() == "default":
        paired = [d for d in eligible if d.get("is_paired")]
        if not paired:
            connected = [d for d in eligible if d.get("is_connected")]
            if len(connected) == 1:
                return connected[0]["device_id"], None
            elif len(connected) > 1:
                return None, {
                    "success": False,
                    "status": "DEVICE_REQUIRED",
                    "error": f"Multiple {platform + ' ' if platform else ''}devices available ({len(connected)} connected). Please specify device ID or name.",
                    "data": {"available_devices": connected},
                }
            return None, {
                "success": False,
                "status": "NO_DEVICES_PAIRED",
                "error": f"No paired {platform + ' ' if platform else ''}devices found. Pair a device with SNOW first.",
            }

        if len(paired) == 1:
            return paired[0]["device_id"], None

        connected = [d for d in paired if d.get("is_connected")]
        if len(connected) == 1:
            return connected[0]["device_id"], None
        elif len(connected) > 1:
            return None, {
                "success": False,
                "status": "DEVICE_REQUIRED",
                "error": f"Multiple {platform + ' ' if platform else ''}devices available ({len(paired)} paired, {len(connected)} connected). Please specify device ID or name.",
                "data": {"available_devices": connected},
            }

        return None, {
            "success": False,
            "status": "DEVICE_REQUIRED",
            "error": f"Multiple {platform + ' ' if platform else ''}devices available ({len(paired)} paired). Please specify device ID or name.",
            "data": {"available_devices": paired},
        }

    # Explicit query provided
    # Check if query specifically targeted an excluded local/windows node
    if platform and platform.lower() == "android":
        for d in devices:
            if d.get("device_id") == clean_q or str(d.get("device_name") or "").lower() == clean_q.lower():
                if is_local_windows_node(d) or str(d.get("platform") or "").lower() in ("windows", "desktop", "pc"):
                    return None, {
                        "success": False,
                        "status": "DEVICE_NOT_FOUND",
                        "error": f"Cannot route Android operation to local Windows node '{clean_q}'.",
                    }

    # 1. Exact match on device_id among eligible
    for d in eligible:
        if d.get("device_id") == clean_q:
            return d["device_id"], None

    # 2. Exact match on device_name (case-insensitive) among eligible
    exact_names = [d for d in eligible if str(d.get("device_name") or "").lower() == clean_q.lower()]
    if len(exact_names) == 1:
        return exact_names[0]["device_id"], None
    elif len(exact_names) > 1:
        return None, {
            "success": False,
            "status": "AMBIGUOUS_DEVICE",
            "error": f"Target '{clean_q}' matches multiple devices with the same name.",
            "data": {"matches": exact_names},
        }

    # 3. Substring match on name or ID (minimum 3 characters) among eligible
    if len(clean_q) >= 3:
        matches = [
            d for d in eligible
            if clean_q.lower() in str(d.get("device_name") or "").lower()
            or clean_q.lower() in str(d.get("device_id") or "").lower()
        ]
        if len(matches) == 1:
            return matches[0]["device_id"], None
        elif len(matches) > 1:
            return None, {
                "success": False,
                "status": "AMBIGUOUS_DEVICE",
                "error": f"Target '{clean_q}' matches multiple devices.",
                "data": {"matches": matches},
            }

    return None, {
        "success": False,
        "status": "DEVICE_NOT_FOUND",
        "error": f"No device found matching '{clean_q}'.",
    }


class SnowMcpBridge:
    """IPC and in-process execution bridge allowing MCP tool handlers to command SNOW."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8767,
        secret: Optional[str] = None,
        secret_path: Optional[Path | str] = None,
        allowed_roots: Optional[list[Path | str]] = None,
        auto_start_core: bool = True,
        is_owner_channel: bool = False,
    ) -> None:
        self.host = host
        self.port = port
        self.auto_start_core = auto_start_core
        self.is_owner_channel = is_owner_channel
        self._explicit_secret = secret
        self.secret_path = Path(secret_path) if secret_path else get_default_secret_path()

        # In-process CapabilityEngine for local Windows execution
        from snow.security.db import DatabaseManager
        db_mgr = DatabaseManager()
        self.capability_engine = CapabilityEngine(allowed_roots=allowed_roots, db_manager=db_mgr)
        self.local_telemetry = self.capability_engine.telemetry
        self.local_processes = self.capability_engine.processes
        self.local_files = self.capability_engine.files
        self.local_apps = self.capability_engine.apps
        self.local_terminal = self.capability_engine.terminal
        self.local_clipboard = self.capability_engine.clipboard

        # Daemon lifecycle manager for cross-device requests
        self.daemon_manager = CoreDaemonManager(
            host=self.host,
            port=self.port,
            secret=secret,
            secret_path=secret_path,
        )

        # Idempotent clipboard sync state: (device_id, direction) -> last_synced_sha256
        self._clipboard_sync_hashes: dict[tuple[str, str], str] = {}
        self._clipboard_sync_lock = asyncio.Lock()
        self._is_paused: bool = False

    @property
    def is_paused(self) -> bool:
        """Return whether the bridge currently considers the system paused."""
        return self._is_paused

    def _get_secret(self) -> Optional[str]:
        """Resolve the IPC authentication secret."""
        if self._explicit_secret:
            return self._explicit_secret

        env_secret = os.environ.get("SNOW_IPC_SECRET")
        if env_secret and env_secret.strip():
            return env_secret.strip()

        if self.secret_path.is_file():
            try:
                secret_text = self.secret_path.read_text(encoding="utf-8").strip()
                if secret_text:
                    return secret_text
            except Exception as exc:
                logger.warning("Could not read IPC secret from %s: %s", self.secret_path, exc)

        return None

    async def call(
        self, op: str, payload: Optional[dict[str, Any]] = None, timeout: float = 10.0
    ) -> dict[str, Any]:
        """Dispatch a single authenticated request to the SNOW Core IPC server.

        Opens an ephemeral TCP connection, transmits the request, receives the correlated
        response, and cleanly closes the connection. Returns structured errors on failure.
        """
        secret = self._get_secret()
        if not secret:
            return {
                "success": False,
                "status": "CORE_OFFLINE",
                "error": (
                    f"IPC secret not found at {self.secret_path}. "
                    "Ensure SNOW Desktop Core is running."
                ),
            }

        request_id = str(uuid.uuid4())
        request_obj = {
            "version": IPC_PROTOCOL_VERSION,
            "request_id": request_id,
            "op": op,
            "auth_token": secret,
            "payload": payload or {},
        }
        if self.is_owner_channel:
            request_obj["owner_token"] = hmac.new(
                secret.encode("utf-8"), b"SNOW_OWNER_AUTHORIZATION", hashlib.sha256
            ).hexdigest()

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=min(timeout, 5.0),
            )
        except (ConnectionRefusedError, OSError) as conn_err:
            return {
                "success": False,
                "status": "CORE_OFFLINE",
                "error": f"SNOW Desktop Core is offline or unreachable at {self.host}:{self.port} ({conn_err}).",
            }
        except asyncio.TimeoutError:
            return {
                "success": False,
                "status": "CORE_OFFLINE",
                "error": f"Connection to SNOW Desktop Core at {self.host}:{self.port} timed out.",
            }

        try:
            # Transmit serialized frame
            frame = json.dumps(request_obj, separators=(",", ":")).encode("utf-8") + b"\n"
            writer.write(frame)
            await writer.drain()

            # Await response frame
            raw_response = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not raw_response:
                return {
                    "success": False,
                    "status": "CONNECTION_RESET",
                    "error": "SNOW Desktop Core closed IPC connection without replying.",
                }

            if len(raw_response) > MAX_IPC_MESSAGE_SIZE:
                return {
                    "success": False,
                    "status": "MESSAGE_TOO_LARGE",
                    "error": f"IPC response exceeded maximum frame size ({MAX_IPC_MESSAGE_SIZE} bytes).",
                }

            response_obj = json.loads(raw_response.decode("utf-8").strip())
            if not isinstance(response_obj, dict):
                return {
                    "success": False,
                    "status": "INVALID_RESPONSE",
                    "error": "Received malformed non-object IPC response.",
                }

            return response_obj

        except asyncio.TimeoutError:
            return {
                "success": False,
                "status": "REQUEST_TIMEOUT",
                "error": f"IPC operation '{op}' timed out waiting for response after {timeout:.1f}s.",
            }
        except Exception as exc:
            return {
                "success": False,
                "status": "INTERNAL_ERROR",
                "error": f"IPC error communicating with core: {exc}",
            }
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def call_cross_device(
        self, op: str, payload: Optional[dict[str, Any]] = None, timeout: float = 30.0
    ) -> dict[str, Any]:
        """Dispatch a cross-device request, auto-spawning the Core daemon if offline."""
        if self.auto_start_core:
            if not await self.daemon_manager.is_ipc_ready(timeout=0.2):
                logger.info("Core IPC offline; auto-spawning background Core daemon for op '%s'...", op)
                spawn_res = await self.daemon_manager.ensure_core_running()
                if not spawn_res.get("success"):
                    return {
                        "success": False,
                        "status": "CORE_OFFLINE",
                        "error": f"SNOW Desktop Core is offline or unreachable at {self.host}:{self.port} ({spawn_res.get('error')}).",
                    }

        # Dispatch request over IPC
        return await self.call(op, payload=payload, timeout=timeout)

    async def ping(self) -> dict[str, Any]:
        """Test IPC transport reachability."""
        return await self.call("ping", timeout=3.0)

    # =========================================================================
    # General / Cross-Device Tools
    # =========================================================================

    async def get_device_status(self) -> dict[str, Any]:
        """Query live core server and connected device overview."""
        return await self.call_cross_device("get_device_status", timeout=5.0)

    async def list_devices(self) -> dict[str, Any]:
        """Query all known paired devices and their connection states."""
        return await self.call_cross_device("list_devices", timeout=5.0)

    async def list_discovered_peers(self, snow_id: str = "") -> dict[str, Any]:
        """Query active LAN UDP discovery candidates from the Core discovery service."""
        payload = {"snow_id": snow_id} if snow_id else {}
        return await self.call("list_discovered_peers", payload=payload, timeout=2.0)

    async def send_device_request(
        self,
        device_id: str,
        action: str,
        data: Optional[dict[str, Any]] = None,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        """Route a request action to a connected, authenticated Android device."""
        payload = {
            "device_id": device_id,
            "action": action,
            "data": data,
            "timeout": timeout,
        }
        return await self.call_cross_device("device_request", payload=payload, timeout=timeout + 5.0)

    async def send_request(
        self,
        device_id: str = "",
        action: str = "",
        payload: Optional[dict[str, Any]] = None,
        data: Optional[dict[str, Any]] = None,
        timeout: float = 30.0,
        connection_id: str = "",
    ) -> dict[str, Any]:
        """Backward-compatible alias for send_device_request."""
        target_id = device_id or connection_id
        return await self.send_device_request(
            device_id=target_id,
            action=action,
            data=data if data is not None else payload,
            timeout=timeout,
        )

    async def _execute_local_or_ipc(
        self, op: str, payload: Optional[dict[str, Any]] = None, timeout: float = 10.0
    ) -> dict[str, Any]:
        """Dual-path execution for local Windows tools.

        If Core IPC is online and reachable, leverages Core IPC.
        If Core is offline or unavailable, executes in-process directly via CapabilityEngine.
        """
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            ipc_res = await self.call(op, payload=payload, timeout=timeout)
            if ipc_res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return ipc_res

        # In-process execution via shared CapabilityEngine
        if self.is_owner_channel:
            ctx = ExecutionContext(principal=ExecutionPrincipal.OWNER_MANUAL, origin="dashboard_owner")
        else:
            ctx = ExecutionContext(principal=ExecutionPrincipal.AI_MCP, origin="mcp_in_process")
        req = CapabilityRequest(action=op, params=payload or {})
        res = await self.capability_engine.execute(req, ctx=ctx)
        return res.to_dict()

    # =========================================================================
    # Local Windows Tools (Standalone In-Process with IPC Fallback / Dual-Path)
    # =========================================================================

    async def windows_battery(self, device_id: str = "") -> dict[str, Any]:
        """Query host battery telemetry via Core IPC or in-process."""
        params: dict[str, Any] = {}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_battery", params)

    async def windows_active_window(self) -> dict[str, Any]:
        """Query currently focused foreground window title and process on Windows."""
        return await self._execute_local_or_ipc("windows_active_window", {})

    async def windows_notify(self, title: str, message: str, device_id: str = "") -> dict[str, Any]:
        """Display a bounded Windows desktop notification via Core IPC or in-process."""
        params: dict[str, Any] = {"title": title, "message": message}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_notify", params)

    async def windows_lock_screen(self, approval_id: str = "", device_id: str = "") -> dict[str, Any]:
        """Lock the Windows workstation (OWNER_MANUAL direct, AI_MCP approval-gated)."""
        params: dict[str, Any] = {}
        if approval_id:
            params["approval_id"] = approval_id
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_lock_screen", params)

    async def snow_mesh_health_summary(self, ctx: Optional[ExecutionContext] = None) -> dict[str, Any]:
        """Compute compact secret-redacted SNOW mesh health and node reachability summary."""
        topo, dev_res = await asyncio.gather(
            self.snow_mesh_topology(ctx=ctx),
            self.list_devices(),
            return_exceptions=True,
        )
        topo_dict = topo if isinstance(topo, dict) else {}
        devs_raw: list[dict[str, Any]] = []
        if isinstance(dev_res, dict):
            data = dev_res.get("data")
            if isinstance(data, dict) and isinstance(data.get("devices"), list):
                devs_raw = data["devices"]
            elif isinstance(dev_res.get("devices"), list):
                devs_raw = dev_res["devices"]

        core_online = bool(
            isinstance(dev_res, dict) and dev_res.get("success", False)
        )
        online_count = 0
        offline_count = 0
        transport_counts: dict[str, int] = {}
        compact_nodes: list[dict[str, Any]] = []

        for d in devs_raw:
            is_conn = bool(d.get("is_connected"))
            if is_conn:
                online_count += 1
            else:
                offline_count += 1
            tr = str(d.get("transport") or "unknown").lower()
            transport_counts[tr] = transport_counts.get(tr, 0) + 1
            compact_nodes.append({
                "device_id": d.get("device_id"),
                "device_name": d.get("device_name"),
                "platform": d.get("platform", "unknown"),
                "is_connected": is_conn,
                "transport": tr,
                "reachability_state": d.get("reachability_state", "UNKNOWN"),
            })

        remote_online = sum(
            1 for d in devs_raw if bool(d.get("is_connected")) and not bool(d.get("is_local")) and d.get("transport") != "local"
        )
        health_status = "HEALTHY" if (core_online and remote_online > 0) else ("STANDBY" if core_online else "DEGRADED")

        return {
            "success": True,
            "status": health_status,
            "core_running": core_online,
            "total_nodes": len(compact_nodes),
            "online_nodes": online_count,
            "offline_nodes": offline_count,
            "remote_online_nodes": remote_online,
            "transports": transport_counts,
            "mesh_tier": topo_dict.get("network_name", "Local Mesh"),
            "nodes": compact_nodes,
        }

    async def windows_system_info(self, device_id: str = "") -> dict[str, Any]:
        """Query host system and hardware telemetry via Core IPC or in-process."""
        params: dict[str, Any] = {}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_system_info", params)

    async def windows_processes(
        self, limit: int = 25, sort_by: str = "memory", device_id: str = ""
    ) -> dict[str, Any]:
        """Query host active processes via Core IPC or in-process."""
        params: dict[str, Any] = {"limit": limit, "sort_by": sort_by}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_processes", params)

    async def windows_launch_app(self, app_name: str) -> dict[str, Any]:
        """Launch an allowlisted Windows desktop app via Core IPC or in-process."""
        return await self._execute_local_or_ipc(
            "windows_launch_app", {"app_name": app_name}
        )

    async def windows_file_read(
        self, file_path: str, max_bytes: int = 256 * 1024, device_id: str = ""
    ) -> dict[str, Any]:
        """Read a scoped text file via Core IPC or in-process."""
        params: dict[str, Any] = {"file_path": file_path, "max_bytes": max_bytes}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_file_read", params)

    async def windows_file_write(
        self,
        file_path: str,
        content: str,
        overwrite: bool = False,
        max_bytes: int = 256 * 1024,
        device_id: str = "",
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Write a scoped text file atomically via Core IPC or in-process."""
        params: dict[str, Any] = {
            "file_path": file_path,
            "content": content,
            "overwrite": overwrite,
            "max_bytes": max_bytes,
        }
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        if approval_id and str(approval_id).strip():
            params["approval_id"] = str(approval_id).strip()
        return await self._execute_local_or_ipc("windows_file_write", params)

    async def windows_file_list(
        self, directory_path: str = "", limit: int = 50, device_id: str = ""
    ) -> dict[str, Any]:
        """List contents of a scoped directory via Core IPC or in-process."""
        params: dict[str, Any] = {"directory_path": directory_path, "limit": limit}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_file_list", params)

    async def windows_file_search(
        self, query: str, root_path: str = "", limit: int = 50, device_id: str = ""
    ) -> dict[str, Any]:
        """Search files recursively via Core IPC or in-process."""
        params: dict[str, Any] = {"query": query, "root_path": root_path, "limit": limit}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_file_search", params)

    async def windows_terminal_exec(
        self,
        command: str,
        cwd: Optional[str] = None,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        """Execute a shell command via Core IPC or in-process."""
        return await self._execute_local_or_ipc(
            "windows_terminal_exec",
            {"command": command, "cwd": cwd, "timeout": timeout},
        )

    async def windows_clipboard_get(self, device_id: str = "") -> dict[str, Any]:
        """Read text from Windows clipboard via Core IPC or in-process."""
        params: dict[str, Any] = {}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_clipboard_get", params)

    async def windows_clipboard_set(self, text: str, device_id: str = "") -> dict[str, Any]:
        """Write text to Windows clipboard via Core IPC or in-process."""
        params: dict[str, Any] = {"text": text}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_clipboard_set", params)

    # =========================================================================
    # Android Tools (Cross-Device via Core IPC)
    # =========================================================================

    async def resolve_target(
        self, target_query: str = "", platform: Optional[str] = None
    ) -> tuple[Optional[str], Optional[dict[str, Any]]]:
        """Resolve a device query against currently paired and discovered devices."""
        res = await self.list_devices()
        if not res.get("success"):
            return None, res
        devices = res.get("data", {}).get("devices", [])
        return resolve_target_device(devices, target_query, platform=platform)

    async def _resolve_target_device_id(
        self, target_query: str = "", platform: str = "android"
    ) -> Optional[str]:
        """Helper to resolve a target device ID using unified resolution rules."""
        target_id, _ = await self.resolve_target(target_query, platform=platform)
        return target_id

    async def _resolve_android_target(
        self, device_id: str = ""
    ) -> tuple[Optional[str], Optional[dict[str, Any]]]:
        """Resolve an Android target device, checking explicit ID or defaulting to eligible peer."""
        target_id = (device_id or "").strip()
        if target_id and target_id.lower() not in ("default", "local", "desktop-core"):
            dev_res = await self.list_devices()
            if dev_res.get("success"):
                devices = dev_res.get("data", {}).get("devices", [])
                for d in devices:
                    d_id = str(d.get("device_id") or "")
                    d_name = str(d.get("device_name") or "")
                    if d_id == target_id or d_name.lower() == target_id.lower():
                        dev_id_lower = d_id.lower()
                        if (
                            d.get("is_local") is True
                            or str(d.get("transport") or "").lower() == "local"
                            or dev_id_lower in ("local", "desktop-core")
                            or str(d.get("platform") or "").lower() in ("windows", "desktop", "pc")
                        ):
                            return None, {
                                "success": False,
                                "status": "DEVICE_NOT_FOUND",
                                "error": f"Cannot route Android operation to local Windows node '{target_id}'.",
                            }
                        return d_id, None
                t_id, err = resolve_target_device(devices, target_id, platform="android")
                if t_id:
                    return t_id, None
                if err and err.get("status") in ("AMBIGUOUS_DEVICE", "DEVICE_REQUIRED"):
                    return None, err
            return target_id, None

        target_id, err = await self.resolve_target(target_id, platform="android")
        if not target_id:
            # Check if _resolve_target_device_id was overridden/mocked in tests
            override = await self._resolve_target_device_id(device_id, platform="android")
            if override and override != target_id:
                return override, None
            return None, err or {"success": False, "status": "DEVICE_OFFLINE", "error": "No connected Android device found."}
        return target_id, None

    async def android_battery(self, device_id: str = "") -> dict[str, Any]:
        """Query paired Android phone battery telemetry."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        return await self.send_device_request(target_id, "battery_status", {})

    async def android_ring(self, duration_seconds: int = 5, device_id: str = "") -> dict[str, Any]:
        """Trigger audible alert / ringtone on Android phone."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        return await self.send_device_request(
            target_id, "ring_phone", {"duration_seconds": duration_seconds}
        )

    async def android_clipboard_push(self, text: str, device_id: str = "") -> dict[str, Any]:
        """Push text to Android clipboard."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        return await self.send_device_request(target_id, "clipboard_push", {"text": text})

    async def android_launch_app(self, package_name: str, device_id: str = "") -> dict[str, Any]:
        """Launch an application on Android phone."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        return await self.send_device_request(target_id, "launch_app", {"package_name": package_name})

    async def android_list_apps(self, limit: int = 50, device_id: str = "") -> dict[str, Any]:
        """List launchable applications on Android phone."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        return await self.send_device_request(target_id, "list_apps", {"limit": limit})

    async def android_file_send(
        self,
        file_path: str,
        device_id: str = "",
        precomputed_sha256: str = "",
        precomputed_size: Optional[int] = None,
        file_name: str = "",
        staged_handoff: bool = False,
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Send a local file from Desktop to Android phone."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        payload: dict[str, Any] = {"file_path": file_path, "device_id": target_id or ""}
        if precomputed_sha256:
            payload["precomputed_sha256"] = precomputed_sha256
        if precomputed_size is not None:
            payload["precomputed_size"] = int(precomputed_size)
        if file_name:
            payload["file_name"] = file_name
        if staged_handoff:
            payload["staged_handoff"] = True
        if approval_id and str(approval_id).strip():
            payload["approval_id"] = str(approval_id).strip()
        return await self.call_cross_device(
            "android_file_send",
            payload=payload,
            timeout=60.0,
        )

    async def android_file_send_async(
        self,
        file_path: str,
        device_id: str = "",
        precomputed_sha256: str = "",
        precomputed_size: Optional[int] = None,
        file_name: str = "",
        staged_handoff: bool = False,
    ) -> dict[str, Any]:
        """Initiate an async decoupled Desktop -> Android file transfer returning ACCEPTED + transfer_id."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        payload: dict[str, Any] = {"file_path": file_path, "device_id": target_id or "", "async_transfer": True}
        if precomputed_sha256:
            payload["precomputed_sha256"] = precomputed_sha256
        if precomputed_size is not None:
            payload["precomputed_size"] = int(precomputed_size)
        if file_name:
            payload["file_name"] = file_name
        if staged_handoff:
            payload["staged_handoff"] = True
        return await self.call_cross_device(
            "android_file_send",
            payload=payload,
            timeout=30.0,
        )

    async def transfer_status(self, transfer_id: str, device_id: str = "") -> dict[str, Any]:
        """Query Core transfer progress and lifecycle status."""
        return await self.call_cross_device(
            "transfer_status",
            payload={"transfer_id": transfer_id, "device_id": device_id or ""},
            timeout=15.0,
        )

    async def transfer_cancel(self, transfer_id: str, device_id: str = "") -> dict[str, Any]:
        """Cancel an in-flight Core/Android transfer and clean partial staging."""
        return await self.call_cross_device(
            "transfer_cancel",
            payload={"transfer_id": transfer_id, "device_id": device_id or ""},
            timeout=15.0,
        )

    async def android_file_receive(
        self, file_name: str, subpath: str = "", device_id: str = ""
    ) -> dict[str, Any]:
        """Request and download a file from Android phone to Desktop."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        payload = {"file_name": file_name, "device_id": target_id or ""}
        if subpath:
            payload["subpath"] = subpath
        return await self.call_cross_device(
            "android_file_receive",
            payload=payload,
            timeout=60.0,
        )

    async def android_send_message(
        self,
        recipient: str,
        message: str,
        mode: str = "intent",
        device_id: str = "",
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Send an SMS or compose a message on the paired Android phone.

        Safety Policy:
        - intent: Opens the SMS compose app on phone with recipient and message pre-filled.
          Final dispatch remains under deliberate user control.
        - sms: Direct background SMS dispatch is restricted for AI/MCP requests to prevent
          unauthorized communication. Use mode='intent' instead.
        """
        clean_mode = (mode or "").strip().lower()
        if clean_mode == "sms":
            return {
                "success": False,
                "status": "SMS_DISPATCH_RESTRICTED",
                "error": (
                    "Direct background SMS dispatch is restricted for AI/MCP requests to prevent "
                    "unauthorized communication. Use mode='intent' to open the messaging composer "
                    "with pre-filled content, leaving dispatch under the user's explicit control."
                ),
            }

        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        data_payload: dict[str, Any] = {"recipient": recipient, "message": message, "mode": "intent"}
        if approval_id and str(approval_id).strip():
            data_payload["approval_id"] = str(approval_id).strip()
        return await self.send_device_request(
            device_id=target_id,
            action="send_message",
            data=data_payload,
            timeout=30.0,
        )

    async def android_file_list(
        self, subpath: str = "", device_id: str = "", scope: str = "saf", show_hidden: bool = False
    ) -> dict[str, Any]:
        """List files and subdirectories within Android storage (SAF tree for AI/MCP, or Full Storage when authorized)."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        return await self.send_device_request(
            device_id=target_id,
            action="file_list",
            data={
                "subpath": subpath,
                "scope": scope,
                "show_hidden": show_hidden,
            },
            timeout=30.0,
        )

    async def android_notifications_list(self, device_id: str = "") -> dict[str, Any]:
        """List active non-sensitive notifications from the connected Android phone."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        return await self.send_device_request(
            device_id=target_id,
            action="notifications_list",
            data={},
            timeout=15.0,
        )

    async def android_notification_dismiss(self, key: str, device_id: str = "") -> dict[str, Any]:
        """Dismiss a notification on the connected Android phone by key."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        return await self.send_device_request(
            device_id=target_id,
            action="notification_dismiss",
            data={"key": key},
            timeout=15.0,
        )

    async def media_control(
        self, action: str, target: str = "windows", device_id: str = "", value: Optional[int] = None
    ) -> dict[str, Any]:
        """Send media playback and volume control commands."""
        clean_target = (target or "windows").strip().lower()
        payload: dict[str, Any] = {"action": action}
        if value is not None:
            payload["value"] = value
        if clean_target in ("windows", "desktop", "local"):
            return await self._execute_local_or_ipc("media_control", payload)
        else:
            target_id, err = await self._resolve_android_target(device_id)
            if not target_id:
                return err
            return await self.send_device_request(
                device_id=target_id,
                action="media_control",
                data=payload,
                timeout=15.0,
            )

    async def share_link(
        self, url: str = "", text: str = "", target: str = "windows", device_id: str = ""
    ) -> dict[str, Any]:
        """Safely share an HTTP/HTTPS link or text note with target device."""
        clean_target = (target or "windows").strip().lower()
        if clean_target in ("windows", "desktop", "local"):
            return await self._execute_local_or_ipc("share_link", {"url": url, "text": text})
        else:
            target_id, err = await self._resolve_android_target(device_id)
            if not target_id:
                return err
            return await self.send_device_request(
                device_id=target_id,
                action="share_link",
                data={"url": url, "text": text},
                timeout=15.0,
            )

    async def activity_history(
        self, limit: int = 50, offset: int = 0, event_type: str = "", principal: str = ""
    ) -> dict[str, Any]:
        """Query secret-redacted audit activity history."""
        payload = {
            "limit": limit,
            "offset": offset,
            "event_type": event_type,
            "principal": principal,
        }
        return await self._execute_local_or_ipc("activity_history", payload)

    async def windows_screenshot(self, approval_id: str = "") -> dict[str, Any]:
        """Capture the primary Windows screen via Win32 GDI/GDI+."""
        payload = {"approval_id": approval_id} if approval_id else {}
        return await self._execute_local_or_ipc("windows_screenshot", payload)

    async def android_screenshot(self, device_id: str = "", approval_id: str = "") -> dict[str, Any]:
        """Capture the connected Android phone screen via MediaProjection consent."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        data = {"approval_id": approval_id} if approval_id else {}
        return await self.send_device_request(device_id=target_id, action="android_screenshot", data=data)

    async def android_camera_capture(self, device_id: str = "", approval_id: str = "") -> dict[str, Any]:
        """Capture a photograph using the connected Android camera."""
        target_id, err = await self._resolve_android_target(device_id)
        if not target_id:
            return err
        data = {"approval_id": approval_id} if approval_id else {}
        return await self.send_device_request(device_id=target_id, action="android_camera_capture", data=data)

    async def workflow_run(
        self, workflow_id: str, arguments: Optional[dict[str, Any]] = None, approval_id: str = ""
    ) -> dict[str, Any]:
        """Execute an authorized declarative multi-step workflow."""
        payload: dict[str, Any] = {
            "workflow_id": workflow_id,
            "params": arguments or {},
        }
        if approval_id:
            payload["approval_id"] = approval_id
        return await self._execute_local_or_ipc("workflow_run", payload)

    async def sync_clipboard(
        self,
        direction: str = "laptop_to_phone",
        device_id: str = "",
        source_device: str = "",
        target_device: str = "",
    ) -> dict[str, Any]:
        """Synchronize clipboard across participating mesh devices (Windows, Android, peer nodes).

        Supports explicit source_device and target_device selection (Laptop A -> Laptop B,
        Phone A -> Phone B, Laptop -> Phone, Phone -> Laptop), falling back to direction
        and device_id when omitted.
        """
        # If source_device or target_device is specified, use multi-device selection
        if source_device or target_device:
            local_names = {"local", "localhost", "me", "this", "local_desktop"}

            # Determine source
            src_clean = (source_device or "").strip()
            src_is_local = (not src_clean) or (src_clean.lower() in local_names)
            src_id = "local_desktop" if src_is_local else None
            if not src_is_local:
                src_id, src_err = await self.resolve_target(src_clean)
                if not src_id:
                    return src_err or {
                        "success": False,
                        "status": "DEVICE_NOT_FOUND",
                        "error": f"Source device '{src_clean}' not found or unreachable.",
                    }

            # Determine target
            tgt_clean = (target_device or "").strip()
            tgt_is_local = (not tgt_clean) or (tgt_clean.lower() in local_names)
            tgt_id = "local_desktop" if tgt_is_local else None
            if not tgt_is_local:
                tgt_id, tgt_err = await self.resolve_target(tgt_clean)
                if not tgt_id:
                    return tgt_err or {
                        "success": False,
                        "status": "DEVICE_NOT_FOUND",
                        "error": f"Target device '{tgt_clean}' not found or unreachable.",
                    }

            if src_id == tgt_id:
                return {
                    "success": False,
                    "status": "INVALID_ARGUMENT",
                    "error": "Source and target devices cannot be the same device.",
                }

            # 1. Read clipboard from source
            clip_text = ""
            if src_is_local:
                clip_res = await self.windows_clipboard_get()
                if not clip_res.get("success"):
                    return {
                        "success": False,
                        "status": "CLIPBOARD_READ_FAILED",
                        "source_device": src_id,
                        "target_device": tgt_id,
                        "error": f"Failed reading local Windows clipboard: {clip_res.get('error')}",
                    }
                clip_text = clip_res.get("data", {}).get("text", "")
            else:
                pull_res = await self.send_device_request(src_id, "desktop_clipboard_get", {})
                if not pull_res.get("success"):
                    pull_res = await self.send_device_request(src_id, "clipboard_pull", {})
                if not pull_res.get("success"):
                    return {
                        "success": False,
                        "status": pull_res.get("status", "CLIPBOARD_PULL_FAILED"),
                        "source_device": src_id,
                        "target_device": tgt_id,
                        "error": f"Failed retrieving clipboard from source device [{src_id}]: {pull_res.get('error')}",
                    }
                data = pull_res.get("data") or {}
                clip_text = data.get("text", "")

            if not clip_text:
                return {
                    "success": True,
                    "status": "EMPTY_CLIPBOARD",
                    "source_device": src_id,
                    "target_device": tgt_id,
                    "message": "Source clipboard is empty; nothing to synchronize.",
                    "characters_synced": 0,
                    "skipped_duplicate": False,
                }

            # Check SHA-256 idempotency cache scoped by (src_id, tgt_id)
            payload_sha256 = hashlib.sha256(clip_text.encode("utf-8")).hexdigest()
            cache_key = (src_id, tgt_id)

            async with self._clipboard_sync_lock:
                if self._clipboard_sync_hashes.get(cache_key) == payload_sha256:
                    return {
                        "success": True,
                        "status": "ALREADY_IN_SYNC",
                        "source_device": src_id,
                        "target_device": tgt_id,
                        "skipped_duplicate": True,
                        "sha256": payload_sha256,
                        "characters_synced": 0,
                        "message": "Clipboard content is already identical; synchronization skipped.",
                    }

            # 2. Write clipboard to target
            if tgt_is_local:
                set_res = await self.windows_clipboard_set(text=clip_text)
                if not set_res.get("success"):
                    return {
                        "success": False,
                        "status": "WINDOWS_CLIPBOARD_WRITE_FAILED",
                        "source_device": src_id,
                        "target_device": tgt_id,
                        "error": f"Failed writing to local Windows clipboard: {set_res.get('error')}",
                    }
            else:
                push_res = await self.send_device_request(tgt_id, "desktop_clipboard_set", {"text": clip_text})
                if not push_res.get("success"):
                    push_res = await self.send_device_request(tgt_id, "clipboard_push", {"text": clip_text})
                if not push_res.get("success"):
                    return {
                        "success": False,
                        "status": push_res.get("status", "SYNC_FAILED"),
                        "source_device": src_id,
                        "target_device": tgt_id,
                        "error": f"Failed pushing clipboard to target device [{tgt_id}]: {push_res.get('error')}",
                    }

            async with self._clipboard_sync_lock:
                self._clipboard_sync_hashes[cache_key] = payload_sha256

            return {
                "success": True,
                "status": "SUCCESS",
                "source_device": src_id,
                "target_device": tgt_id,
                "skipped_duplicate": False,
                "sha256": payload_sha256,
                "characters_synced": len(clip_text),
                "message": f"Successfully synchronized {len(clip_text)} characters from '{src_id}' to '{tgt_id}'.",
            }

        # Fallback to classic 2-node direction mode
        clean_dir = (direction or "").strip().lower()

        if clean_dir == "laptop_to_phone":
            target_id = device_id or await self._resolve_target_device_id() or "local_or_default"

            # 1. Read Windows clipboard
            clip_res = await self.windows_clipboard_get()
            if not clip_res.get("success"):
                return {
                    "success": False,
                    "status": "CLIPBOARD_READ_FAILED",
                    "direction": "laptop_to_phone",
                    "error": f"Failed reading Windows clipboard: {clip_res.get('error')}",
                }

            clip_text = clip_res.get("data", {}).get("text", "")
            if not clip_text:
                return {
                    "success": True,
                    "status": "EMPTY_CLIPBOARD",
                    "direction": "laptop_to_phone",
                    "message": "Windows clipboard is empty; nothing to synchronize.",
                    "characters_synced": 0,
                    "skipped_duplicate": False,
                }

            payload_sha256 = hashlib.sha256(clip_text.encode("utf-8")).hexdigest()
            cache_key = (target_id, clean_dir)

            async with self._clipboard_sync_lock:
                if self._clipboard_sync_hashes.get(cache_key) == payload_sha256:
                    return {
                        "success": True,
                        "status": "ALREADY_IN_SYNC",
                        "direction": "laptop_to_phone",
                        "skipped_duplicate": True,
                        "sha256": payload_sha256,
                        "characters_synced": 0,
                        "message": "Clipboard content is already identical; synchronization skipped.",
                    }

            # 2. Push to Android clipboard via Core
            push_res = await self.android_clipboard_push(text=clip_text, device_id=device_id)
            if not push_res.get("success"):
                return {
                    "success": False,
                    "status": push_res.get("status", "SYNC_FAILED"),
                    "direction": "laptop_to_phone",
                    "error": f"Failed syncing to Android: {push_res.get('error')}",
                }

            async with self._clipboard_sync_lock:
                self._clipboard_sync_hashes[cache_key] = payload_sha256

            return {
                "success": True,
                "status": "SUCCESS",
                "direction": "laptop_to_phone",
                "skipped_duplicate": False,
                "sha256": payload_sha256,
                "characters_synced": len(clip_text),
                "message": f"Successfully synchronized {len(clip_text)} characters from Windows to Android.",
            }

        elif clean_dir == "phone_to_laptop":
            target_id = device_id or await self._resolve_target_device_id()
            if not target_id:
                return {
                    "success": False,
                    "status": "DEVICE_OFFLINE",
                    "direction": "phone_to_laptop",
                    "error": "No connected Android device found.",
                }

            # 1. Request clipboard pull from Android device
            pull_res = await self.send_device_request(target_id, "clipboard_pull", {})
            if not pull_res.get("success"):
                err_status = pull_res.get("status", "CLIPBOARD_PULL_FAILED")
                err_msg = pull_res.get("error") or "Failed retrieving clipboard from Android."
                remediation_hint = (pull_res.get("data") or {}).get("remediation_hint") or pull_res.get("remediation_hint")
                ret = {
                    "success": False,
                    "status": err_status,
                    "direction": "phone_to_laptop",
                    "error": f"Failed pulling clipboard from Android: {err_msg}",
                }
                if remediation_hint:
                    ret["remediation_hint"] = remediation_hint
                return ret

            data = pull_res.get("data") or {}
            clip_text = data.get("text", "")
            if not clip_text:
                return {
                    "success": False,
                    "status": "EMPTY_CLIPBOARD",
                    "direction": "phone_to_laptop",
                    "error": "Android clipboard returned no text content.",
                }

            payload_sha256 = hashlib.sha256(clip_text.encode("utf-8")).hexdigest()
            cache_key = (target_id, clean_dir)

            async with self._clipboard_sync_lock:
                if self._clipboard_sync_hashes.get(cache_key) == payload_sha256:
                    return {
                        "success": True,
                        "status": "ALREADY_IN_SYNC",
                        "direction": "phone_to_laptop",
                        "skipped_duplicate": True,
                        "sha256": payload_sha256,
                        "characters_synced": 0,
                        "message": "Clipboard content is already identical; synchronization skipped.",
                    }

            # 2. Write to Windows clipboard
            set_res = await self.windows_clipboard_set(text=clip_text)
            if not set_res.get("success"):
                return {
                    "success": False,
                    "status": "WINDOWS_CLIPBOARD_WRITE_FAILED",
                    "direction": "phone_to_laptop",
                    "error": f"Failed writing Android clipboard content to Windows: {set_res.get('error')}",
                }

            async with self._clipboard_sync_lock:
                self._clipboard_sync_hashes[cache_key] = payload_sha256

            return {
                "success": True,
                "status": "SUCCESS",
                "direction": "phone_to_laptop",
                "skipped_duplicate": False,
                "sha256": payload_sha256,
                "characters_synced": len(clip_text),
                "message": f"Successfully synchronized {len(clip_text)} characters from Android to Windows.",
            }
        elif clean_dir == "both":
            # Universal fan-out: sync Windows clipboard to ALL authorized connected peers (and pull from phone fallback if empty)
            clip_res = await self.windows_clipboard_get()
            clip_text = (clip_res.get("data") or {}).get("text", "") if clip_res.get("success") else ""

            dev_list_res = await self.list_devices()
            all_devs = (
                dev_list_res.get("devices")
                or (dev_list_res.get("data") or {}).get("devices")
                or []
            )
            connected_peers = [
                d for d in all_devs
                if isinstance(d, dict)
                and d.get("is_connected")
                and not d.get("is_local")
                and str(d.get("device_id") or "") not in ("local", "desktop-core")
                and str(d.get("permission_profile") or "full_control").lower() not in ("not_allowed", "files_only")
            ]

            if clip_text:
                if device_id and not connected_peers:
                    push_res = await self.android_clipboard_push(text=clip_text, device_id=device_id)
                    if push_res.get("success"):
                        return {
                            "success": True,
                            "status": "SUCCESS",
                            "direction": "both",
                            "peers_synced": [device_id],
                            "characters_synced": len(clip_text),
                            "message": f"Synchronized {len(clip_text)} characters universally.",
                        }
                    return {
                        "success": False,
                        "status": push_res.get("status", "SYNC_FAILED"),
                        "direction": "both",
                        "error": push_res.get("error") or "Failed syncing clipboard.",
                    }

                target_ids = (
                    [d["device_id"] for d in connected_peers if d.get("device_id")]
                    or ([device_id] if device_id else [])
                )
                if not target_ids:
                    return {
                        "success": False,
                        "status": "DEVICE_OFFLINE",
                        "direction": "both",
                        "error": "No connected authorized peer devices found for clipboard sync.",
                    }
                results = await asyncio.gather(
                    *(self.android_clipboard_push(text=clip_text, device_id=tid) for tid in target_ids),
                    return_exceptions=True,
                )
                synced_ids = [
                    tid for tid, r in zip(target_ids, results)
                    if isinstance(r, dict) and r.get("success")
                ]
                if synced_ids:
                    return {
                        "success": True,
                        "status": "SUCCESS",
                        "direction": "both",
                        "peers_synced": synced_ids,
                        "characters_synced": len(clip_text),
                        "message": f"Synchronized {len(clip_text)} characters to {len(synced_ids)} peer(s).",
                    }
                first_err = next(
                    (
                        r.get("error") for r in results
                        if isinstance(r, dict) and r.get("error")
                    ),
                    "Failed syncing clipboard to connected peers.",
                )
                return {
                    "success": False,
                    "status": "SYNC_FAILED",
                    "direction": "both",
                    "error": first_err,
                }

            # Windows clipboard empty: fallback to pulling from connected peer if available
            pull_target = device_id or (connected_peers[0]["device_id"] if connected_peers else None)
            if not pull_target:
                return {
                    "success": True,
                    "status": "EMPTY_CLIPBOARD",
                    "direction": "both",
                    "characters_synced": 0,
                    "message": "Windows clipboard is empty and no peer device is connected.",
                }
            pull_res = await self.send_device_request(pull_target, "clipboard_pull", {})
            if not pull_res.get("success"):
                return {
                    "success": False,
                    "status": pull_res.get("status", "CLIPBOARD_PULL_FAILED"),
                    "direction": "both",
                    "error": pull_res.get("error") or "Failed pulling clipboard from peer.",
                }
            pulled_text = (pull_res.get("data") or {}).get("text", "")
            if not pulled_text:
                return {
                    "success": True,
                    "status": "EMPTY_CLIPBOARD",
                    "direction": "both",
                    "characters_synced": 0,
                    "message": "Both clipboards are empty.",
                }
            set_res = await self.windows_clipboard_set(text=pulled_text)
            if not set_res.get("success"):
                return {
                    "success": False,
                    "status": "WINDOWS_CLIPBOARD_WRITE_FAILED",
                    "direction": "both",
                    "error": set_res.get("error") or "Failed updating Windows clipboard.",
                }
            return {
                "success": True,
                "status": "SUCCESS",
                "direction": "both",
                "peers_synced": [pull_target],
                "characters_synced": len(pulled_text),
                "message": f"Synchronized {len(pulled_text)} characters from peer to Windows.",
            }
        else:
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "direction": direction,
                "error": f"Invalid direction '{direction}'. Must be 'laptop_to_phone', 'phone_to_laptop', or 'both'.",
            }

    async def transfer_file(
        self,
        source_path: str,
        destination_path: str = "",
        direction: str = "to_device",
        target_device: str = "",
        source_device: str = "",
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Unified cross-device file transfer between Windows, Android, and mesh peer devices."""
        local_names = {"local", "localhost", "me", "this", "local_desktop"}
        if source_device:
            src_clean = source_device.strip()
            src_is_local = src_clean.lower() in local_names
            tgt_clean = (target_device or "").strip()
            tgt_is_local = (not tgt_clean) or (tgt_clean.lower() in local_names)

            if src_is_local and not tgt_is_local:
                return await self.transfer_file(
                    source_path=source_path,
                    destination_path=destination_path,
                    direction="to_device",
                    target_device=tgt_clean,
                    approval_id=approval_id,
                )
            elif not src_is_local and tgt_is_local:
                return await self.transfer_file(
                    source_path=source_path,
                    destination_path=destination_path,
                    direction="from_device",
                    target_device=src_clean,
                    approval_id=approval_id,
                )
            elif not src_is_local and not tgt_is_local:
                src_id, s_err = await self.resolve_target(src_clean)
                if not src_id:
                    return s_err or {"success": False, "status": "DEVICE_NOT_FOUND", "error": f"Source '{src_clean}' not found."}
                tgt_id, t_err = await self.resolve_target(tgt_clean)
                if not tgt_id:
                    return t_err or {"success": False, "status": "DEVICE_NOT_FOUND", "error": f"Target '{tgt_clean}' not found."}

                recv_res = await self.android_file_receive(file_name=source_path, device_id=src_id)
                if not recv_res.get("success"):
                    return {
                        "success": False,
                        "status": recv_res.get("status", "TRANSFER_FAILED"),
                        "error": f"Failed receiving file from source [{src_id}]: {recv_res.get('error')}",
                    }
                downloaded_file = (recv_res.get("data") or {}).get("destination_path") or source_path
                send_kwargs: dict[str, Any] = {"file_path": downloaded_file, "device_id": tgt_id}
                if approval_id and str(approval_id).strip():
                    send_kwargs["approval_id"] = str(approval_id).strip()
                send_res = await self.android_file_send(**send_kwargs)
                return {
                    "success": send_res.get("success", False),
                    "status": send_res.get("status", "TRANSFER_FAILED"),
                    "source_device": src_id,
                    "target_device": tgt_id,
                    "data": send_res.get("data"),
                    "error": send_res.get("error"),
                }
            else:
                return {
                    "success": False,
                    "status": "INVALID_ARGUMENT",
                    "error": "Source and target devices cannot both be local Windows desktop.",
                }

        # Classic 2-device mode
        clean_dir = (direction or "").strip().lower()
        if clean_dir not in ("to_device", "from_device"):
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": f"Invalid direction '{direction}'. Must be 'to_device' or 'from_device'.",
            }

        target_id, err = await self.resolve_target(target_device)
        if not target_id:
            return err or {
                "success": False,
                "status": "DEVICE_OFFLINE",
                "error": "No target device resolved for transfer.",
            }

        if clean_dir == "to_device":
            send_kwargs_2: dict[str, Any] = {"file_path": source_path, "device_id": target_id}
            if approval_id and str(approval_id).strip():
                send_kwargs_2["approval_id"] = str(approval_id).strip()
            return await self.android_file_send(**send_kwargs_2)
        else:
            return await self.android_file_receive(file_name=source_path, device_id=target_id)

    async def mesh_list_peers(self, device_id: str = "") -> dict[str, Any]:
        """Discover connected and paired peers across the SNOW mesh."""
        if not device_id:
            res = await self.list_devices()
            if not res.get("success"):
                return res
            devices = (res.get("data") or {}).get("devices", [])
            peers = [
                {
                    "device_id": d.get("device_id"),
                    "device_name": d.get("device_name"),
                    "device_type": d.get("platform") or d.get("device_type", "unknown"),
                    "reachability_state": d.get("reachability_state", "CONNECTED_SESSION" if d.get("is_connected") else "LAN_DISCOVERABLE"),
                    "reachability_profile": d.get("reachability_profile", "ACTIVE_SESSION_PEER"),
                    "supported_capabilities": d.get("capabilities", []),
                }
                for d in devices
            ]
            return {
                "success": True,
                "status": "SUCCESS",
                "data": {"peers": peers, "count": len(peers)},
            }
        else:
            target_id, err = await self.resolve_target(device_id)
            if not target_id:
                return err or {"success": False, "status": "DEVICE_OFFLINE", "error": f"Device '{device_id}' not found."}
            return await self.send_device_request(target_id, "mesh_list_peers", {})

    async def peer_relay_request(
        self,
        target_device: str,
        action: str,
        data: Optional[dict[str, Any]] = None,
        hop_limit: int = 3,
        intermediary_device: str = "",
    ) -> dict[str, Any]:
        """Relay an authorized capability request across the mesh via an intermediate peer."""
        target_id, err = await self.resolve_target(target_device)
        if not target_id:
            return err or {"success": False, "status": "DEVICE_NOT_FOUND", "error": f"Target '{target_device}' not found."}

        relay_payload = {
            "target_device_id": target_id,
            "action": action,
            "data": data or {},
            "hop_limit": hop_limit,
            "visited_nodes": [],
        }
        if intermediary_device:
            inter_id, ierr = await self.resolve_target(intermediary_device)
            if not inter_id:
                return ierr or {"success": False, "status": "DEVICE_NOT_FOUND", "error": f"Intermediary '{intermediary_device}' not found."}
            return await self.send_device_request(inter_id, "peer_relay_request", relay_payload)
        else:
            return await self.send_device_request(target_id, action, data or {})

    async def mesh_connect_peer(
        self,
        host: str,
        port: int = 8765,
        pin: str = "",
        expected_fingerprint: str = "",
        handshake_token: str = "",
        network_id: Optional[str] = None,
        client_network_id: Optional[str] = None,
        network_decision: Optional[str] = None,
        merge_tx_id: Optional[str] = None,
        client_merge_approved: bool = False,
        surviving_network_id: Optional[str] = None,
        pairing_mode: Optional[str] = None,
    ) -> dict[str, Any]:
        """Pair or connect with another SNOW peer on the LAN (defaults to direct_peer)."""
        effective_mode = str(pairing_mode or "pair_only").strip().lower() or "pair_only"
        eff_net_id = None if effective_mode == "pair_only" else network_id
        eff_cli_net = None if effective_mode == "pair_only" else client_network_id
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call(
                "mesh_connect_peer",
                payload={
                    "host": host,
                    "port": port,
                    "pin": pin,
                    "expected_fingerprint": expected_fingerprint,
                    "handshake_token": handshake_token,
                    "network_id": eff_net_id,
                    "client_network_id": eff_cli_net,
                    "network_decision": network_decision,
                    "merge_tx_id": merge_tx_id,
                    "client_merge_approved": client_merge_approved,
                    "surviving_network_id": surviving_network_id,
                    "pairing_mode": effective_mode,
                },
                timeout=15.0,
            )
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res

        from snow.network.peer_client import SnowPeerClient

        client = SnowPeerClient(
            host=host,
            port=port,
            expected_fingerprint=expected_fingerprint or None,
            use_tls=True,
        )
        res = await client.connect(
            pin=pin,
            timeout=10.0,
            handshake_token=handshake_token,
            network_id=eff_net_id,
            client_network_id=eff_cli_net,
            network_decision=network_decision,
            merge_tx_id=merge_tx_id,
            client_merge_approved=client_merge_approved,
            surviving_network_id=surviving_network_id,
            pairing_mode=effective_mode,
        )
        if res.success and res.remote_device_id:
            remote_id = res.remote_device_id
            remote_name = res.remote_device_name or "Connected Peer"
            token_hash = hashlib.sha256((res.auth_token or "").encode("utf-8")).hexdigest() if res.auth_token else ""
            db_mgr = getattr(self.capability_engine, "db_manager", None)
            if db_mgr:
                try:
                    existing = db_mgr.get_paired_device(remote_id)
                    if not existing:
                        db_mgr.insert_paired_device(
                            device_id=remote_id,
                            device_name=remote_name,
                            auth_token_hash=token_hash,
                            trust_tier="peer",
                            platform="windows",
                            reachability_profile="ACTIVE_SESSION_PEER",
                            last_known_host=host,
                            last_known_port=port,
                            capabilities_json=json.dumps(res.manifest or {}),
                            network_id=getattr(res, "network_id", None),
                            relationship=getattr(res, "relationship", "member") or "member",
                        )
                    else:
                        db_mgr.update_device_endpoint(remote_id, host, port)
                        db_mgr.update_last_seen(remote_id)
                except Exception as db_err:
                    logger.debug("Failed saving peer to DB in bridge: %s", db_err)
            node_reg = getattr(self.capability_engine, "node_registry", None)
            if node_reg:
                node_reg.on_session_authenticated(
                    device_id=remote_id,
                    connection_id=res.session_id or f"peer_{remote_id}",
                    host=host,
                    port=port,
                    manifest_data=res.manifest,
                    transport="peer_link",
                )
            if not hasattr(self, "_peer_clients"):
                self._peer_clients = {}
            self._peer_clients[remote_id] = client
            return {
                "success": True,
                "status": res.status,
                "data": {
                    "remote_device_id": res.remote_device_id,
                    "remote_device_name": res.remote_device_name,
                    "session_id": res.session_id,
                    "cert_fingerprint": res.cert_fingerprint,
                    "remote_snow_id": getattr(res, "remote_snow_id", None),
                    "network_id": getattr(res, "network_id", None),
                    "network_action": getattr(res, "network_action", None),
                    "network_conflict": bool(getattr(res, "network_conflict", False)),
                    "relationship": getattr(res, "relationship", "member"),
                    "merge_tx_id": getattr(res, "merge_tx_id", None),
                    "host_network_id": getattr(res, "host_network_id", None),
                    "client_network_id": getattr(res, "client_network_id", None),
                },
            }
        else:
            await client.close()
            return {
                "success": False,
                "status": res.status,
                "error": res.error,
            }

    async def mesh_disconnect_peer(self, device_id: str) -> dict[str, Any]:
        """Disconnect an active peer session."""
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call(
                "mesh_disconnect_peer",
                payload={"device_id": device_id},
                timeout=5.0,
            )
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res

        if hasattr(self, "_peer_clients") and device_id in self._peer_clients:
            client = self._peer_clients.pop(device_id)
            try:
                await client.close()
            except Exception:
                pass
            node_reg = getattr(self.capability_engine, "node_registry", None)
            if node_reg:
                node_reg.on_session_disconnected(device_id)
            return {"success": True, "status": "DISCONNECTED", "device_id": device_id}
        return {"success": False, "status": "NOT_CONNECTED", "error": f"Peer '{device_id}' is not connected."}

    async def disconnect_all_devices(self, reason: str = "Disconnected by desktop owner") -> dict[str, Any]:
        """Disconnect all currently active device sessions while preserving pairings and Core daemon."""
        if await self.daemon_manager.is_ipc_ready(timeout=0.15):
            res = await self.call(
                "devices_disconnect_all",
                payload={"reason": reason},
                timeout=5.0,
            )
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res
        return {
            "success": True,
            "status": "DISCONNECTED_ALL",
            "disconnected_count": 0,
            "disconnected_device_ids": [],
            "data": {"disconnected_count": 0, "disconnected_device_ids": []},
        }

    # =========================================================================
    # Phase 26B: Shared Clipboard Buffer Methods
    # =========================================================================

    async def clipboard_buffer_list(self, limit: int = 15) -> dict[str, Any]:
        """List metadata for the latest items in the shared clipboard buffer."""
        return await self._execute_local_or_ipc(
            "clipboard_buffer_list",
            {"limit": limit},
        )

    async def clipboard_buffer_add(
        self,
        text: str,
        is_pinned: bool = False,
        approval_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Add text content to the shared clipboard buffer."""
        params: dict[str, Any] = {"text": text, "is_pinned": is_pinned}
        if approval_id:
            params["approval_id"] = approval_id
        return await self._execute_local_or_ipc("clipboard_buffer_add", params)

    async def clipboard_buffer_apply(
        self,
        item_id: str = "",
        target: str = "pc",
        approval_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Apply a buffer item to the local Windows clipboard or remote Android device."""
        params: dict[str, Any] = {"item_id": item_id, "target": target}
        if approval_id:
            params["approval_id"] = approval_id
        return await self._execute_local_or_ipc("clipboard_buffer_apply", params)

    async def clipboard_buffer_get(self, item_id: str) -> dict[str, Any]:
        """Retrieve metadata for a specific item in the shared clipboard buffer."""
        return await self._execute_local_or_ipc("clipboard_buffer_get", {"item_id": item_id})

    async def snow_mesh_topology(self, ctx: Optional[ExecutionContext] = None) -> dict[str, Any]:
        """Inspect reachable SNOW network nodes, transport status, and effective principal permissions."""
        principal = ctx.principal if ctx else (ExecutionPrincipal.OWNER_MANUAL if self.is_owner_channel else ExecutionPrincipal.AI_MCP)
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call("mesh_topology", payload={}, timeout=5.0)
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION") and res.get("data"):
                return res.get("data", {})

        # In-process fallback via SnowNetworkManager
        from snow.network.network_model import SnowNetworkManager
        network_mgr = SnowNetworkManager(db_manager=self.capability_engine.db_manager)
        return network_mgr.build_topology(principal=principal)

    # =========================================================================
    # V5.2.0 Stage 6A Capabilities (WS12 / WS13 -> 48 Total Tools)
    # =========================================================================

    @staticmethod
    def _normalize_target_platform(target: str) -> Optional[str]:
        clean = (target or "windows").strip().lower()
        if clean in ("windows", "desktop", "local"):
            return "windows"
        if clean in ("android", "phone", "mobile"):
            return "android"
        return None

    async def windows_list_windows(
        self, include_empty_titles: bool = False, limit: int = 50
    ) -> dict[str, Any]:
        """List visible top-level windows on the Windows host."""
        return await self._execute_local_or_ipc(
            "windows_list_windows",
            {"include_empty_titles": bool(include_empty_titles), "limit": int(limit)},
        )

    async def windows_focus_window(
        self,
        hwnd: Optional[int] = None,
        title_contains: str = "",
        process_name: str = "",
    ) -> dict[str, Any]:
        """Focus an existing visible Windows desktop window cleanly."""
        if hwnd is not None and (isinstance(hwnd, bool) or not isinstance(hwnd, int) or hwnd <= 0):
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'hwnd' must be a positive integer window handle.",
            }
        if not hwnd and not str(title_contains or "").strip() and not str(process_name or "").strip():
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "Provide at least one selector: 'hwnd', 'title_contains', or 'process_name'.",
            }
        return await self._execute_local_or_ipc(
            "windows_focus_window",
            {
                "hwnd": hwnd,
                "title_contains": str(title_contains or ""),
                "process_name": str(process_name or ""),
            },
        )

    async def web_open(
        self, url: str, target: str = "windows", device_id: str = ""
    ) -> dict[str, Any]:
        """Validate and open an HTTP/HTTPS URL on Windows or Android."""
        platform = self._normalize_target_platform(target)
        if not platform:
            return {
                "success": False,
                "status": "INVALID_TARGET",
                "error": f"Unsupported target '{target}'. Use 'windows' or 'android'.",
            }
        if not isinstance(url, str) or not url.strip():
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'url' must be a non-empty http:// or https:// URL.",
            }
        clean_url = url.strip()
        if any(c in clean_url for c in ("\r", "\n", "\0")) or any(c.isspace() for c in clean_url):
            return {
                "success": False,
                "status": "INVALID_URL_SCHEME",
                "error": "URL contains invalid control or whitespace characters.",
            }
        parsed = urllib.parse.urlparse(clean_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
            return {
                "success": False,
                "status": "INVALID_URL_SCHEME",
                "error": "Only http:// and https:// URLs with a valid host are permitted.",
            }
        return await self.share_link(url=clean_url, target=platform, device_id=device_id)

    async def youtube_play(
        self, query: str = "", url: str = "", target: str = "windows", device_id: str = ""
    ) -> dict[str, Any]:
        """Open a validated YouTube URL or search query on Windows or Android."""
        platform = self._normalize_target_platform(target)
        if not platform:
            return {
                "success": False,
                "status": "INVALID_TARGET",
                "error": f"Unsupported target '{target}'. Use 'windows' or 'android'.",
            }
        allowed_hosts = {
            "youtube.com",
            "www.youtube.com",
            "m.youtube.com",
            "music.youtube.com",
            "youtu.be",
        }
        clean_url = str(url or "").strip()
        clean_query = str(query or "").strip()

        if clean_url:
            if any(c in clean_url for c in ("\r", "\n", "\0")) or any(c.isspace() for c in clean_url):
                return {
                    "success": False,
                    "status": "INVALID_YOUTUBE_URL",
                    "error": "YouTube URL contains illegal control or whitespace characters.",
                }
            parsed = urllib.parse.urlparse(clean_url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme.lower() not in ("http", "https") or host not in allowed_hosts:
                return {
                    "success": False,
                    "status": "INVALID_YOUTUBE_URL",
                    "error": "Only http:// or https:// URLs on youtube.com or youtu.be are permitted.",
                }
            resolved_url = clean_url
        elif clean_query:
            if any(c in clean_query for c in ("\r", "\n", "\0")):
                return {
                    "success": False,
                    "status": "INVALID_ARGUMENT",
                    "error": "Search query contains illegal control characters.",
                }
            bounded_q = clean_query[:200]
            resolved_url = f"https://www.youtube.com/results?search_query={urllib.parse.quote_plus(bounded_q)}"
            clean_query = bounded_q
        else:
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "Either 'query' or 'url' must be provided.",
            }

        res = await self.share_link(url=resolved_url, target=platform, device_id=device_id)
        if isinstance(res, dict) and res.get("success"):
            data = dict(res.get("data") or {})
            data.setdefault("url", resolved_url)
            if clean_query:
                data["query"] = clean_query
            res = dict(res)
            res["data"] = data
        return res

    async def system_volume_set(
        self, level: int, target: str = "windows", device_id: str = ""
    ) -> dict[str, Any]:
        """Set master system volume percentage (0-100) on Windows or Android."""
        platform = self._normalize_target_platform(target)
        if not platform:
            return {
                "success": False,
                "status": "INVALID_TARGET",
                "error": f"Unsupported target '{target}'. Use 'windows' or 'android'.",
            }
        if isinstance(level, bool) or not isinstance(level, (int, float)):
            return {
                "success": False,
                "status": "INVALID_VOLUME_LEVEL",
                "error": "Volume 'level' must be an integer between 0 and 100.",
            }
        numeric = float(level)
        if numeric != numeric or numeric < 0.0 or numeric > 100.0 or numeric in (float("inf"), float("-inf")):
            return {
                "success": False,
                "status": "INVALID_VOLUME_LEVEL",
                "error": "Volume 'level' must be between 0 and 100.",
            }
        bounded_level = int(round(numeric))
        return await self.media_control(
            action="volume_set",
            target=platform,
            device_id=device_id,
            value=bounded_level,
        )

    async def federation_peers(
        self, include_revoked: bool = False, ctx: Optional[ExecutionContext] = None
    ) -> dict[str, Any]:
        """Inspect secret-redacted federation grants and peer reachability."""
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call(
                "federation_peers",
                payload={"include_revoked": bool(include_revoked)},
                timeout=5.0,
            )
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res

        from snow.network.network_model import SnowNetworkManager
        from snow.network.federation import FederationManager

        principal = ctx.principal if ctx else (
            ExecutionPrincipal.OWNER_MANUAL if self.is_owner_channel else ExecutionPrincipal.AI_MCP
        )
        db_mgr = getattr(self.capability_engine, "db_manager", None)
        node_reg = getattr(self.capability_engine, "node_registry", None)
        network_mgr = SnowNetworkManager(db_manager=db_mgr, node_registry=node_reg)
        topo = network_mgr.build_topology(principal=principal)
        mesh_peers = [
            n for n in (topo.get("nodes") or [])
            if isinstance(n, dict) and n.get("federated")
        ]

        grants: list[dict[str, Any]] = []
        local_network_id: Optional[str] = None
        local_network_name: Optional[str] = None
        if db_mgr and hasattr(db_mgr, "list_federation_grants"):
            fed_mgr = FederationManager(db_manager=db_mgr, local_node_id="desktop-core")
            local_network_id = getattr(fed_mgr, "local_network_id", None)
            local_network_name = getattr(fed_mgr, "local_network_name", None)
            forbidden = {"auth_token", "auth_token_hash", "token", "secret", "pairing_token", "ticket", "ipc_secret"}
            for g in fed_mgr.list_grants(active_only=not include_revoked):
                clean_g = {k: v for k, v in g.items() if k not in forbidden}
                peer_id = clean_g.get("peer_node_id")
                reg_node = node_reg.get_node(peer_id) if (node_reg and peer_id) else None
                clean_g["is_connected"] = bool(getattr(reg_node, "is_connected", False)) if reg_node else False
                clean_g["reachability_state"] = "active" if clean_g["is_connected"] else "offline"
                grants.append(clean_g)

        return {
            "success": True,
            "status": "SUCCESS",
            "data": {
                "local_node_id": topo.get("local_node_id", "desktop-core"),
                "local_network_id": local_network_id,
                "local_network_name": local_network_name,
                "grants": grants,
                "mesh_peers": mesh_peers,
                "active_count": sum(1 for g in grants if g.get("status") == "ACTIVE"),
                "total_count": len(grants),
            },
        }

    # =========================================================================
    # Phase 28A: Connection Mode & Relay Management Methods
    # =========================================================================

    async def set_device_connection_mode(
        self,
        device_id: str,
        connection_mode: str,
        allow_probe: bool = True,
    ) -> dict[str, Any]:
        """Update transport mode ('auto', 'usb', 'hotspot', 'wifi_lan', 'remote_relay', 'local_only', 'remote_only')."""
        from snow.network.transport import VALID_TRANSPORT_MODES, normalize_transport_mode
        from snow.security.db import VALID_CONNECTION_MODES

        norm_mode = normalize_transport_mode(connection_mode)
        if not norm_mode:
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": f"Invalid transport mode '{connection_mode}'. Must be one of: {', '.join(VALID_TRANSPORT_MODES)}.",
            }

        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call(
                "device_set_connection_mode",
                payload={
                    "device_id": device_id,
                    "connection_mode": norm_mode,
                    "mode": norm_mode,
                    "allow_probe": allow_probe,
                },
                timeout=6.0,
            )
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res

        # Offline fallback: reject unverified manual single-route switch fail-closed
        if norm_mode not in VALID_CONNECTION_MODES:
            return {
                "success": False,
                "status": "CORE_OFFLINE_CANNOT_VERIFY_ROUTE",
                "error": f"Core daemon must be online to verify '{norm_mode}' before switching.",
            }

        # In-process fallback for policy modes
        db = self.capability_engine.db_manager
        if db:
            ok = db.update_device_connection_mode(device_id, norm_mode)
            if ok:
                if hasattr(db, "set_setting"):
                    db.set_setting(f"device_transport_override:{device_id}", "")
                node_reg = getattr(self.capability_engine, "node_registry", None)
                if node_reg:
                    node = node_reg.get_node(device_id)
                    if node:
                        node.connection_mode = norm_mode
                return {
                    "success": True,
                    "status": "SUCCESS",
                    "data": {"device_id": device_id, "connection_mode": norm_mode, "mode": norm_mode},
                }
            return {"success": False, "status": "DEVICE_NOT_FOUND", "error": f"Device '{device_id}' not found."}
        return {"success": False, "status": "DATABASE_UNAVAILABLE", "error": "Database unavailable."}

    async def get_relay_config(self) -> dict[str, Any]:
        """Query live relay client configuration and status."""
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call("relay_status", payload={}, timeout=5.0)
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res

        return {
            "success": True,
            "status": "SUCCESS",
            "data": {
                "enabled": False,
                "connected": False,
                "relay_url": "",
                "group_id": "",
                "active_tunnels": [],
            },
        }

    async def set_relay_config(
        self, enabled: bool, relay_url: str = "", group_id: str = "", ticket: str = ""
    ) -> dict[str, Any]:
        """Configure or toggle outbound relay tunnel connectivity."""
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call(
                "relay_config",
                payload={"enabled": enabled, "relay_url": relay_url, "group_id": group_id, "ticket": ticket},
                timeout=10.0,
            )
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res

        return {"success": False, "status": "CORE_OFFLINE", "error": "Desktop Core daemon is offline."}

    # =========================================================================
    # Phase 30: Cross-Network Federation Operations
    # =========================================================================

    async def system_pause(self, reason: str = "Paused by owner via bridge") -> dict[str, Any]:
        """Put the desktop core into pause mode via Core IPC."""
        self._is_paused = True
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call("system_pause", payload={"reason": reason}, timeout=5.0)
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res
        return {"success": True, "status": "PAUSED", "state": "PAUSED", "reason": reason}

    async def system_resume(self) -> dict[str, Any]:
        """Restore desktop core from pause mode via Core IPC."""
        self._is_paused = False
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call("system_resume", payload={}, timeout=5.0)
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res
        return {"success": True, "status": "RESUMED", "state": "ACTIVE"}

    async def system_shutdown(self, reason: str = "Shutdown initiated by owner via bridge") -> dict[str, Any]:
        """Trigger coordinated desktop core shutdown via Core IPC."""
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call("system_shutdown", payload={"reason": reason}, timeout=5.0)
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res
        return {"success": True, "status": "SHUTTING_DOWN", "state": "STOPPING"}

    async def federation_revoke(self, grant_id: str, reason: str = "Revoked by network owner") -> dict[str, Any]:
        """Revoke a cross-network federation grant and terminate active sessions via Core IPC."""
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call(
                "federation_revoke",
                payload={"grant_id": grant_id, "reason": reason},
                timeout=5.0,
            )
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res

        # Fallback to local DB and peer clients if Core daemon IPC is offline
        cap_engine = getattr(self, "capability_engine", None)
        db_mgr = getattr(cap_engine, "db_manager", None)
        if db_mgr:
            from snow.network.federation import FederationManager
            fed_mgr = FederationManager(db_manager=db_mgr)
            return fed_mgr.revoke_grant(grant_id, reason=reason, principal="OWNER_MANUAL")
        return {"success": False, "status": "CORE_OFFLINE", "error": "Core daemon IPC offline and database unavailable."}

    async def federation_kill_switch(self, reason: str = "Emergency Global Kill Switch Activated") -> dict[str, Any]:
        """Immediately terminate all active federation grants, pending invitations, and federated sessions via Core IPC."""
        if await self.daemon_manager.is_ipc_ready(timeout=0.1):
            res = await self.call(
                "federation_kill_switch",
                payload={"reason": reason},
                timeout=5.0,
            )
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res

        # Fallback to local DB if Core daemon IPC is offline
        cap_engine = getattr(self, "capability_engine", None)
        db_mgr = getattr(cap_engine, "db_manager", None)
        if db_mgr:
            from snow.network.federation import FederationManager
            fed_mgr = FederationManager(db_manager=db_mgr)
            return fed_mgr.global_kill_switch(reason=reason, principal="OWNER_MANUAL")
        return {"success": False, "status": "CORE_OFFLINE", "error": "Core daemon IPC offline and database unavailable."}

    # =========================================================================
    # V5.2.0 Stage 6B Capabilities (6 new tools -> 54 Total Tools)
    # =========================================================================

    async def android_whatsapp_send(
        self,
        recipient: str,
        message: str,
        user_confirmed: bool = False,
        target_device: str = "",
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Prepare an explicit-consent WhatsApp draft on a connected Android phone."""
        if not isinstance(recipient, str) or not recipient.strip():
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'recipient' must be a non-empty contact name or phone number.",
            }
        clean_recipient = recipient.strip()
        if len(clean_recipient) > 64 or any(ord(ch) < 32 or ord(ch) == 127 for ch in clean_recipient):
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'recipient' contains illegal control characters or exceeds 64 characters.",
            }
        if not isinstance(message, str) or not message.strip():
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'message' must be a non-empty string.",
            }
        clean_msg = message.strip()
        if len(clean_msg) > 2000 or "\x00" in clean_msg:
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'message' must not contain null bytes or exceed 2000 characters.",
            }
        params: dict[str, Any] = {
            "recipient": clean_recipient,
            "message": clean_msg,
            "user_confirmed": bool(user_confirmed),
        }
        if target_device and str(target_device).strip():
            params["target"] = str(target_device).strip()
            params["device_id"] = str(target_device).strip()
        if approval_id and str(approval_id).strip():
            params["approval_id"] = str(approval_id).strip()
        return await self._execute_local_or_ipc("android_whatsapp_send", params)

    async def android_notification_reply(
        self,
        notification_key: str = "",
        reply_text: str = "",
        target_device: str = "",
        approval_id: str = "",
        *,
        key: str = "",
        text: str = "",
        device_id: str = "",
    ) -> dict[str, Any]:
        """Reply directly to an active Android notification supporting RemoteInput."""
        raw_key = notification_key or key
        raw_reply = reply_text or text
        raw_target = target_device or device_id
        if not isinstance(raw_key, str) or not raw_key.strip():
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'notification_key' must be a non-empty notification key string.",
            }
        clean_key = raw_key.strip()
        if len(clean_key) > 512 or any(ord(ch) < 32 for ch in clean_key):
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'notification_key' contains illegal control characters or exceeds 512 characters.",
            }
        if not isinstance(raw_reply, str) or not raw_reply.strip():
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'reply_text' must be a non-empty string.",
            }
        clean_reply = raw_reply.strip()
        if len(clean_reply) > 2000 or "\x00" in clean_reply:
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'reply_text' contains null bytes or exceeds 2000 characters.",
            }
        params: dict[str, Any] = {
            "key": clean_key,
            "notification_key": clean_key,
            "text": clean_reply,
            "reply_text": clean_reply,
        }
        if raw_target and str(raw_target).strip():
            params["target"] = str(raw_target).strip()
            params["device_id"] = str(raw_target).strip()
        if approval_id and str(approval_id).strip():
            params["approval_id"] = str(approval_id).strip()
        return await self._execute_local_or_ipc("android_notification_reply", params)

    async def windows_hotkey(self, shortcut: str, approval_id: str = "") -> dict[str, Any]:
        """Trigger an allowlisted Windows keyboard shortcut safely via SendInput."""
        from snow.capabilities.windows.system import ALLOWED_HOTKEYS, normalize_hotkey_shortcut

        if not isinstance(shortcut, str) or not shortcut.strip():
            return {
                "success": False,
                "status": "INVALID_HOTKEY",
                "error": "'shortcut' must be a non-empty allowlisted hotkey string.",
            }
        norm = normalize_hotkey_shortcut(shortcut)
        if norm not in ALLOWED_HOTKEYS:
            return {
                "success": False,
                "status": "INVALID_HOTKEY",
                "error": f"Hotkey '{shortcut}' is not in the explicit allowlist: {', '.join(sorted(ALLOWED_HOTKEYS.keys()))}.",
            }
        params: dict[str, Any] = {"shortcut": norm}
        if approval_id and str(approval_id).strip():
            params["approval_id"] = str(approval_id).strip()
        return await self._execute_local_or_ipc("windows_hotkey", params)

    async def windows_brightness_set(self, level: int) -> dict[str, Any]:
        """Set Windows primary display brightness cleanly between 0 and 100."""
        if isinstance(level, bool) or not isinstance(level, int) or level < 0 or level > 100:
            return {
                "success": False,
                "status": "INVALID_BRIGHTNESS_LEVEL",
                "error": "'level' must be an integer between 0 and 100.",
            }
        return await self._execute_local_or_ipc("windows_brightness_set", {"level": int(level)})

    async def android_dnd_toggle(self, enabled: bool, target_device: str = "") -> dict[str, Any]:
        """Toggle Do Not Disturb mode on a connected Android phone."""
        if not isinstance(enabled, bool):
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'enabled' must be a strict boolean (true or false).",
            }
        params: dict[str, Any] = {"enabled": enabled}
        if target_device and str(target_device).strip():
            params["target"] = str(target_device).strip()
            params["device_id"] = str(target_device).strip()
        return await self._execute_local_or_ipc("android_dnd_toggle", params)

    async def cross_network_execute(
        self,
        target_network_id: str,
        target_device_id: str,
        capability: str,
        params: Optional[dict[str, Any]] = None,
        grant_token: str = "",
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Execute a permitted capability across a federated SNOW network boundary."""
        if not isinstance(target_network_id, str) or not target_network_id.strip():
            return {"success": False, "status": "INVALID_ARGUMENT", "error": "'target_network_id' is required."}
        if not isinstance(target_device_id, str) or not target_device_id.strip() or target_device_id.strip() == "*":
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'target_device_id' must be an explicit non-wildcard device identifier.",
            }
        if not isinstance(capability, str) or not capability.strip():
            return {"success": False, "status": "INVALID_ARGUMENT", "error": "'capability' is required."}
        if params is not None and not isinstance(params, dict):
            return {"success": False, "status": "INVALID_ARGUMENT", "error": "'params' must be a JSON object if provided."}

        exec_payload: dict[str, Any] = {
            "target_network_id": target_network_id.strip(),
            "target_device_id": target_device_id.strip(),
            "capability": capability.strip(),
            "params": dict(params) if params else {},
            "grant_token": str(grant_token or "").strip(),
        }
        if approval_id and str(approval_id).strip():
            exec_payload["approval_id"] = str(approval_id).strip()
        return await self._execute_local_or_ipc("cross_network_execute", exec_payload)

    @staticmethod
    def _validate_android_saf_relative_path(raw_path: Any, *, allow_empty: bool = False) -> Optional[str]:
        if raw_path is None:
            return "" if allow_empty else "Relative 'path' must be a non-empty string."
        if not isinstance(raw_path, str):
            return "'path' must be a string."
        trimmed = raw_path.strip()
        if not trimmed:
            return "" if allow_empty else "Relative 'path' must be non-empty."
        if trimmed.startswith("/") or "\\" in trimmed or "\x00" in trimmed or any(ord(c) < 32 for c in trimmed):
            return "PATH_TRAVERSAL_DETECTED: Absolute paths, backslashes, and control characters are forbidden."
        lower = trimmed.lower()
        if any(seq in lower for seq in ("%2e", "%2f", "%5c", "%25", "%00")):
            return "PATH_TRAVERSAL_DETECTED: Encoded traversal or separator sequences are forbidden."
        parts = trimmed.split("/")
        if any(p in ("", ".", "..") for p in parts):
            return "PATH_TRAVERSAL_DETECTED: Traversal segments (., .., empty) are forbidden."
        return None

    async def android_file_read(self, path: str, device_id: str = "") -> dict[str, Any]:
        """Read UTF-8 text from Android's persisted SAF folder with strict relative path validation."""
        err = self._validate_android_saf_relative_path(path, allow_empty=False)
        if err:
            status = "PATH_TRAVERSAL_DETECTED" if "PATH_TRAVERSAL_DETECTED" in err else "INVALID_ARGUMENT"
            return {"success": False, "status": status, "error": err}
        params: dict[str, Any] = {"path": path.strip()}
        if device_id and str(device_id).strip():
            params["target"] = str(device_id).strip()
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("android_file_read", params)

    async def android_file_write(
        self,
        path: str,
        content: str,
        overwrite: bool = False,
        approval_id: str = "",
        device_id: str = "",
    ) -> dict[str, Any]:
        """Write UTF-8 text to Android's persisted SAF folder (approval-gated for AI callers)."""
        err = self._validate_android_saf_relative_path(path, allow_empty=False)
        if err:
            status = "PATH_TRAVERSAL_DETECTED" if "PATH_TRAVERSAL_DETECTED" in err else "INVALID_ARGUMENT"
            return {"success": False, "status": status, "error": err}
        if not isinstance(content, str):
            return {"success": False, "status": "INVALID_ARGUMENT", "error": "'content' must be a string."}
        if not isinstance(overwrite, bool):
            return {"success": False, "status": "INVALID_ARGUMENT", "error": "'overwrite' must be a boolean."}
        encoded = content.encode("utf-8")
        if len(encoded) > 256 * 1024:
            return {
                "success": False,
                "status": "FILE_TOO_LARGE",
                "error": f"Content exceeds 256 KiB UTF-8 byte limit ({len(encoded)} bytes).",
            }
        params: dict[str, Any] = {
            "path": path.strip(),
            "content": content,
            "overwrite": overwrite,
        }
        if approval_id and str(approval_id).strip():
            params["approval_id"] = str(approval_id).strip()
        if device_id and str(device_id).strip():
            params["target"] = str(device_id).strip()
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("android_file_write", params)

    async def android_file_search(
        self,
        query: str,
        subpath: str = "",
        max_results: int = 25,
        max_depth: int = 3,
        device_id: str = "",
    ) -> dict[str, Any]:
        """Search filenames inside Android's persisted SAF folder."""
        if not isinstance(query, str) or not query.strip() or len(query.strip()) > 128:
            return {"success": False, "status": "INVALID_ARGUMENT", "error": "'query' must be a non-empty string (<= 128 chars)."}
        if subpath:
            err = self._validate_android_saf_relative_path(subpath, allow_empty=True)
            if err:
                return {"success": False, "status": "PATH_TRAVERSAL_DETECTED", "error": err}
        try:
            bounded_results = max(1, min(50, int(max_results)))
            bounded_depth = max(1, min(5, int(max_depth)))
        except (TypeError, ValueError):
            return {"success": False, "status": "INVALID_ARGUMENT", "error": "'max_results' and 'max_depth' must be integers."}
        params: dict[str, Any] = {
            "query": query.strip(),
            "subpath": subpath.strip() if isinstance(subpath, str) else "",
            "max_results": bounded_results,
            "max_depth": bounded_depth,
        }
        if device_id and str(device_id).strip():
            params["target"] = str(device_id).strip()
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("android_file_search", params)

    async def android_device_info(self, device_id: str = "") -> dict[str, Any]:
        """Query read-only Android device info and active M4.3 transport state."""
        params: dict[str, Any] = {}
        if device_id and str(device_id).strip():
            params["target"] = str(device_id).strip()
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("android_device_info", params)

    async def android_audio_status(self, device_id: str = "") -> dict[str, Any]:
        """Query read-only Android stream volumes, ringer mode, and DND status."""
        params: dict[str, Any] = {}
        if device_id and str(device_id).strip():
            params["target"] = str(device_id).strip()
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("android_audio_status", params)

    async def android_clipboard_get(self, device_id: str = "") -> dict[str, Any]:
        """Read Android clipboard text strictly when SNOW is in the visible foreground."""
        params: dict[str, Any] = {}
        if device_id and str(device_id).strip():
            params["target"] = str(device_id).strip()
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("android_clipboard_get", params)

    async def device_storage_summary(self, device_id: str = "") -> dict[str, Any]:
        """Summarize Windows drive capacity and optionally connected Android device storage."""
        params: dict[str, Any] = {}
        if device_id and str(device_id).strip():
            params["target"] = str(device_id).strip()
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("device_storage_summary", params)

    async def windows_network_info(self, device_id: str = "") -> dict[str, Any]:
        """Read secret-redacted Windows LAN IPv4 addresses, link state, and Render Hub reachability."""
        params: dict[str, Any] = {}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_network_info", params)

    async def android_open_url(self, url: str, device_id: str = "") -> dict[str, Any]:
        """Validate HTTP/HTTPS URL and open directly on the connected Android phone."""
        import urllib.parse as _urlparse

        clean_url = str(url or "").strip() if isinstance(url, str) else ""
        parsed = _urlparse.urlparse(clean_url) if clean_url else None
        if (
            not clean_url
            or parsed is None
            or parsed.scheme.lower() not in ("http", "https")
            or not parsed.netloc
            or any(c in clean_url for c in ("\r", "\n", "\0"))
            or any(c.isspace() for c in clean_url)
        ):
            return {
                "success": False,
                "status": "INVALID_URL_SCHEME",
                "error": "Only http:// and https:// URLs with a valid host are permitted (blocked file://, intent://, javascript:).",
            }
        params: dict[str, Any] = {"url": clean_url}
        if device_id and str(device_id).strip():
            params["target"] = str(device_id).strip()
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("android_open_url", params)

    async def windows_power_action(
        self,
        action: str,
        delay_seconds: int = 5,
        approval_id: str = "",
        device_id: str = "",
    ) -> dict[str, Any]:
        """Execute an owner-approved Windows power control action (sleep|hibernate|restart|shutdown)."""
        clean_act = str(action or "").strip().lower()
        if clean_act not in ("sleep", "hibernate", "restart", "shutdown"):
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "Power action must be one of: sleep, hibernate, restart, shutdown.",
            }
        if isinstance(delay_seconds, bool):
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'delay_seconds' must be an integer between 0 and 300.",
            }
        try:
            bounded_delay = max(0, min(300, int(delay_seconds)))
        except (TypeError, ValueError):
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "'delay_seconds' must be an integer between 0 and 300.",
            }
        params: dict[str, Any] = {"action": clean_act, "delay_seconds": bounded_delay}
        if approval_id and str(approval_id).strip():
            params["approval_id"] = str(approval_id).strip()
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("windows_power_action", params)

    # =========================================================================
    # V7.1.0 Closure Pass Composite Productivity Tools (65..68 -> 68 Tools)
    # =========================================================================

    async def connection_diagnostics(self, device_id: str = "") -> dict[str, Any]:
        """Collect secret-redacted local, USB ADB, LAN, Relay, and peer diagnostics."""
        params: dict[str, Any] = {}
        if device_id and str(device_id).strip():
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("connection_diagnostics", params)

    async def workflow_manage(
        self,
        action: str = "list",
        workflow_id: str = "",
        name: str = "",
        description: str = "",
        steps: Optional[list[dict[str, Any]]] = None,
        dry_run: bool = False,
        run_id: str = "",
        approval_id: str = "",
        target_device: str = "",
        params: Optional[dict[str, Any]] = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Create, list, update, delete, dry-run, execute, inspect, or cancel workflows."""
        payload: dict[str, Any] = {
            "action": str(action or "list").strip().lower(),
            "dry_run": bool(dry_run),
            "limit": max(1, min(int(limit or 20), 100)),
        }
        if workflow_id and str(workflow_id).strip():
            payload["workflow_id"] = str(workflow_id).strip()
        if name and str(name).strip():
            payload["name"] = str(name).strip()
        if description:
            payload["description"] = str(description)
        if steps is not None:
            payload["steps"] = steps
        if run_id and str(run_id).strip():
            payload["run_id"] = str(run_id).strip()
        if approval_id and str(approval_id).strip():
            payload["approval_id"] = str(approval_id).strip()
        if target_device and str(target_device).strip():
            payload["target_device"] = str(target_device).strip()
        if isinstance(params, dict) and params:
            payload["params"] = params
        return await self._execute_local_or_ipc("workflow_manage", payload, timeout=35.0)

    async def smart_files(
        self,
        action: str,
        query: str = "",
        root_path: str = "",
        path: str = "",
        strategy: str = "by_type",
        source_paths: Optional[list[str]] = None,
        archive_path: str = "",
        dest_dir: str = "",
        device_id: str = "",
        include_peers: bool = True,
        limit: int = 25,
        min_size_bytes: int = 1,
        max_files: int = 2000,
        max_depth: int = 5,
        approval_id: str = "",
    ) -> dict[str, Any]:
        """Execute safe composite file operations within permitted roots."""
        payload: dict[str, Any] = {
            "action": str(action or "").strip().lower(),
            "strategy": str(strategy or "by_type").strip().lower(),
            "include_peers": bool(include_peers),
            "limit": max(1, min(int(limit or 25), 100)),
            "min_size_bytes": max(0, int(min_size_bytes or 0)),
            "max_files": max(1, min(int(max_files or 2000), 2000)),
            "max_depth": max(1, min(int(max_depth or 5), 5)),
        }
        if query and str(query).strip():
            payload["query"] = str(query).strip()
        if root_path and str(root_path).strip():
            payload["root_path"] = str(root_path).strip()
        if path and str(path).strip():
            payload["path"] = str(path).strip()
        if source_paths is not None:
            payload["source_paths"] = list(source_paths)
        if archive_path and str(archive_path).strip():
            payload["archive_path"] = str(archive_path).strip()
        if dest_dir and str(dest_dir).strip():
            payload["dest_dir"] = str(dest_dir).strip()
        if device_id and str(device_id).strip():
            payload["device_id"] = str(device_id).strip()
        if approval_id and str(approval_id).strip():
            payload["approval_id"] = str(approval_id).strip()
        return await self._execute_local_or_ipc("smart_files", payload, timeout=30.0)

    async def clipboard_search(
        self,
        action: str = "search",
        query: str = "",
        item_id: str = "",
        text: str = "",
        pinned_only: bool = False,
        content_type: str = "",
        is_pinned: bool = False,
        limit: int = 15,
        approval_id: str = "",
        device_id: str = "",
    ) -> dict[str, Any]:
        """Search, pin/unpin, or owner-approved broadcast shared clipboard ring buffer items."""
        payload: dict[str, Any] = {
            "action": str(action or "search").strip().lower(),
            "pinned_only": bool(pinned_only),
            "is_pinned": bool(is_pinned),
            "limit": max(1, min(int(limit or 15), 30)),
        }
        if query and str(query).strip():
            payload["query"] = str(query).strip()
        if item_id and str(item_id).strip():
            payload["item_id"] = str(item_id).strip()
        if text:
            payload["text"] = str(text)
        if content_type and str(content_type).strip():
            payload["content_type"] = str(content_type).strip().lower()
        if approval_id and str(approval_id).strip():
            payload["approval_id"] = str(approval_id).strip()
        if device_id and str(device_id).strip():
            payload["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("clipboard_search", payload)

    async def android_notify(
        self,
        title: str,
        message: str,
        url: str = "",
        device_id: str = "",
    ) -> dict[str, Any]:
        """Post a clean notification banner on the target Android device."""
        clean_title = str(title or "").strip() if isinstance(title, str) else ""
        clean_msg = str(message or "").strip() if isinstance(message, str) else ""
        if not clean_title or not clean_msg or "\x00" in clean_title or "\x00" in clean_msg:
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "Non-empty 'title' and 'message' without NUL bytes are required.",
            }
        params: dict[str, Any] = {"title": clean_title, "message": clean_msg}
        clean_url = str(url or "").strip() if isinstance(url, str) else ""
        if clean_url:
            import urllib.parse as _urlparse
            p = _urlparse.urlparse(clean_url)
            if p.scheme.lower() not in ("http", "https") or not p.netloc or any(c in clean_url for c in ("\r", "\n", "\0")) or any(c.isspace() for c in clean_url):
                return {
                    "success": False,
                    "status": "INVALID_URL_SCHEME",
                    "error": "Only http:// and https:// URLs with a valid host are permitted.",
                }
            params["url"] = clean_url
        if device_id and str(device_id).strip():
            params["target"] = str(device_id).strip()
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("android_notify", params)

    async def android_device_controls(
        self,
        action: str = "status",
        stream: str = "media",
        level: Optional[int] = None,
        ringer_mode: str = "",
        enabled: Optional[bool] = None,
        duration_seconds: int = 5,
        approval_id: str = "",
        device_id: str = "",
    ) -> dict[str, Any]:
        """Inspect or control Android volume streams, ringer mode, DND, or wake alert."""
        act = str(action or "status").strip().lower()
        if act not in ("status", "set_volume", "set_ringer_mode", "set_dnd", "wake_alert"):
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "error": "action must be status, set_volume, set_ringer_mode, set_dnd, or wake_alert.",
            }
        params: dict[str, Any] = {"action": act}
        if act == "set_volume":
            if level is None or isinstance(level, bool) or not isinstance(level, int) or level < 0 or level > 100:
                return {"success": False, "status": "INVALID_ARGUMENT", "error": "'level' must be integer 0..100."}
            clean_stream = str(stream or "media").strip().lower()
            if clean_stream not in ("media", "ring", "alarm"):
                return {"success": False, "status": "INVALID_ARGUMENT", "error": "'stream' must be media, ring, or alarm."}
            params["stream"] = clean_stream
            params["level"] = int(level)
        elif act == "set_ringer_mode":
            clean_mode = str(ringer_mode or "").strip().lower()
            if clean_mode not in ("normal", "vibrate", "silent"):
                return {"success": False, "status": "INVALID_ARGUMENT", "error": "'ringer_mode' must be normal, vibrate, or silent."}
            params["ringer_mode"] = clean_mode
        elif act == "set_dnd":
            if not isinstance(enabled, bool):
                return {"success": False, "status": "INVALID_ARGUMENT", "error": "'enabled' must be a strict bool."}
            params["enabled"] = enabled
        elif act == "wake_alert":
            dur = 5 if isinstance(duration_seconds, bool) else int(duration_seconds or 5)
            params["duration_seconds"] = max(1, min(15, dur))
        if approval_id and str(approval_id).strip():
            params["approval_id"] = str(approval_id).strip()
        if device_id and str(device_id).strip():
            params["target"] = str(device_id).strip()
            params["device_id"] = str(device_id).strip()
        return await self._execute_local_or_ipc("android_device_controls", params)

    # =========================================================================
    # Pass 2 (FIX 3 / FIX 4 / FIX 5): Owner-Only Network & Federation Controls
    # =========================================================================

    def _require_owner_channel_err(self, action_label: str) -> Optional[dict[str, Any]]:
        if not getattr(self, "is_owner_channel", False):
            return {
                "success": False,
                "status": "POLICY_DENIED",
                "error": f"AI_MCP principal is strictly forbidden from '{action_label}'. OWNER_MANUAL authority required.",
            }
        return None

    async def _call_owner_network_ipc(self, op: str, payload: dict[str, Any]) -> dict[str, Any]:
        denied = self._require_owner_channel_err(op)
        if denied is not None:
            return denied
        if await self.daemon_manager.is_ipc_ready(timeout=0.15):
            res = await self.call(op, payload=payload, timeout=15.0)
            if res.get("status") not in ("CORE_OFFLINE", "UNKNOWN_OPERATION"):
                return res
        return {"success": False, "status": "CORE_OFFLINE", "error": "Core daemon IPC is offline."}

    async def network_create(self, network_name: str = "My SNOW Network") -> dict[str, Any]:
        return await self._call_owner_network_ipc("network_create", {"network_name": network_name})

    async def network_transfer_head(self, network_id: str, new_head_device_id: str) -> dict[str, Any]:
        return await self._call_owner_network_ipc(
            "network_transfer_head",
            {"network_id": network_id, "new_head_device_id": new_head_device_id},
        )

    async def network_leave(self, network_id: str) -> dict[str, Any]:
        return await self._call_owner_network_ipc("network_leave", {"network_id": network_id})

    async def network_remove_member(self, network_id: str, target_device_id: str) -> dict[str, Any]:
        return await self._call_owner_network_ipc(
            "network_remove_member",
            {"network_id": network_id, "target_device_id": target_device_id},
        )

    async def network_join_code(self, network_id: str) -> dict[str, Any]:
        return await self._call_owner_network_ipc("network_join_code", {"network_id": network_id})

    async def network_join(self, **kwargs: Any) -> dict[str, Any]:
        return await self._call_owner_network_ipc("network_join", dict(kwargs))

    async def network_join_decide(self, request_id: str, approve: bool) -> dict[str, Any]:
        return await self._call_owner_network_ipc(
            "network_join_decide",
            {"request_id": request_id, "approve": bool(approve)},
        )

    async def federation_bridge_create(self, **kwargs: Any) -> dict[str, Any]:
        return await self._call_owner_network_ipc("federation_bridge_create", dict(kwargs))

    async def federation_bridge_refresh(self, **kwargs: Any) -> dict[str, Any]:
        return await self._call_owner_network_ipc("federation_bridge_refresh", dict(kwargs))

    async def federation_bridge_connect(self, **kwargs: Any) -> dict[str, Any]:
        return await self._call_owner_network_ipc("federation_bridge_connect", dict(kwargs))
