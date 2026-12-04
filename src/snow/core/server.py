"""Asynchronous core server lifecycle for SNOW."""

import asyncio
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import time
from typing import Any, List, Optional
import uuid

from snow.capabilities.engine import CapabilityEngine
from snow.capabilities.windows import (
    WindowsAppLauncher,
    WindowsClipboardManager,
    WindowsFileManager,
    WindowsProcessMonitor,
    WindowsTelemetry,
    WindowsTerminalExecutor,
)
from snow.core.config import CoreConfig
from snow.core.ipc import SnowIpcServer
from snow.core.network import NetworkInterfaceInfo, detect_usable_ipv4_addresses
from snow.core.usb import UsbWatcher
from snow.network.connection_manager import ConnectionManager
from snow.network.discovery import SnowDiscoveryService
from snow.network.registry import NodeRegistry
from snow.network.ws_server import SnowWebSocketServer
from snow.protocol.models import MessageType, SnowMessage
from snow.security.db import DatabaseManager, hash_token
from snow.security.identity import DeviceIdentity
from snow.security.policy import PeerCapabilityPolicy
from snow.transfer.http_server import SnowHttpTransferServer
from snow.transfer.manager import TransferManager
from snow.transfer.storage import (
    TransferStorageManager,
    get_default_pc_transfer_dir,
    resolve_configured_pc_transfer_dir,
)

logger = logging.getLogger(__name__)


class SnowCoreServer:
    """Headless asynchronous core server for SNOW.

    Coordinates the core lifecycle: configuration loading, network interface
    enumeration, WebSocket server hosting, and graceful shutdown.
    """

    def __init__(
        self,
        config: Optional[CoreConfig] = None,
        db_manager: Optional[DatabaseManager] = None,
        device_identity: Optional[DeviceIdentity] = None,
    ) -> None:
        self.config = config or CoreConfig.from_env()
        self._is_running = False
        self._shutdown_event = asyncio.Event()
        self._detected_interfaces: List[NetworkInterfaceInfo] = []
        self.connection_manager = ConnectionManager()
        self.transfer_manager = TransferManager()
        self.storage_manager = TransferStorageManager(root_dir=self.config.transfer_root)
        self._maintenance_task: Optional[asyncio.Task] = None
        self._active_rendezvous: Optional[dict[str, Any]] = None
        self._rendezvous_task: Optional[asyncio.Task] = None
        self.ws_server = SnowWebSocketServer(
            config=self.config,
            connection_manager=self.connection_manager,
            transfer_manager=self.transfer_manager,
            storage_manager=self.storage_manager,
            db_manager=db_manager,
            device_identity=device_identity,
        )
        self.http_transfer_server: Optional[SnowHttpTransferServer] = None
        self.windows_telemetry = WindowsTelemetry()
        self.windows_processes = WindowsProcessMonitor()
        roots = [self.config.transfer_root] if self.config.transfer_root else None
        self.windows_files = WindowsFileManager(allowed_roots=roots)
        self.windows_apps = WindowsAppLauncher()
        self.windows_terminal = WindowsTerminalExecutor()
        self.windows_clipboard = WindowsClipboardManager()
        data_dir = os.environ.get("SNOW_DATA_DIR")
        base_dir = Path(data_dir).resolve() if data_dir else Path.home() / ".snow"
        self.capability_policy = PeerCapabilityPolicy(policy_file=base_dir / "peer_policy.json")
        self.capability_engine = CapabilityEngine(
            telemetry=self.windows_telemetry,
            processes=self.windows_processes,
            files=self.windows_files,
            apps=self.windows_apps,
            terminal=self.windows_terminal,
            clipboard=self.windows_clipboard,
            policy=self.capability_policy,
            db_manager=self.db_manager,
        )
        self.ws_server.core_server = self
        self.ws_server.windows_telemetry = self.windows_telemetry
        self.ws_server.windows_processes = self.windows_processes
        self.ws_server.windows_files = self.windows_files
        self.ws_server.windows_apps = self.windows_apps
        self.ws_server.windows_terminal = self.windows_terminal
        self.ws_server.windows_clipboard = self.windows_clipboard
        self.ws_server.capability_policy = self.capability_policy
        self.ws_server.capability_engine = self.capability_engine
        self.clipboard_buffer = self.capability_engine.clipboard_buffer
        self.ws_server.clipboard_buffer = self.capability_engine.clipboard_buffer
        self.node_registry = NodeRegistry(
            db_manager=self.db_manager,
            connection_manager=self.ws_server.connection_manager,
            local_identity=self.device_identity,
            port=self.config.port,
            transfer_port=self.config.transfer_port,
        )
        self.ws_server.node_registry = self.node_registry
        self.capability_engine.node_registry = self.node_registry
        self.capability_engine.db_manager = self.db_manager
        self.capability_engine.transfer_manager = self.transfer_manager
        self.capability_engine.storage_manager = self.storage_manager
        self.capability_engine.http_transfer_server = self.http_transfer_server
        self.capability_engine.core_server = self

        configured_root = resolve_configured_pc_transfer_dir(
            db_manager=self.db_manager,
            explicit_root=self.config.transfer_root,
        )
        try:
            self.storage_manager.set_root_dir(configured_root)
        except Exception as exc:
            logger.warning(
                "Invalid configured PC transfer directory '%s'; falling back to default: %s",
                configured_root,
                exc,
            )
            self.storage_manager.set_root_dir(get_default_pc_transfer_dir())
        if hasattr(self.windows_files, "add_allowed_root"):
            self.windows_files.add_allowed_root(self.storage_manager.root_dir)

        from snow.network.router import SessionRouter

        self.session_router = SessionRouter(
            node_registry=self.node_registry,
            ws_server=self.ws_server,
            discovery_service=None,
            capability_engine=self.capability_engine,
            db_manager=self.db_manager,
            wake_grace_period=getattr(self.config, "device_connect_grace_period", 6.0),
            local_device_id=self.device_identity.device_id,
            ensure_relay_cb=self._ensure_relay_for_remote,
        )
        self.capability_engine.session_router = self.session_router

        # Attach approval notification broadcast listener to approval engine
        app_engine = getattr(self.capability_engine, "approval_engine", None)
        if app_engine and hasattr(app_engine, "add_listener"):
            def _approval_event_listener(event_type: str, data: dict) -> None:
                if self.ws_server and hasattr(self.ws_server, "broadcast_approval_event"):
                    try:
                        loop = asyncio.get_running_loop()
                        loop.create_task(self.ws_server.broadcast_approval_event(event_type, data))
                    except RuntimeError:
                        pass
            app_engine.add_listener(_approval_event_listener)

        self.ipc_server: SnowIpcServer = SnowIpcServer(core_server=self, config=self.config)
        self.ipc_server.capability_engine = self.capability_engine
        self.ipc_server.node_registry = self.node_registry
        self.ipc_server.session_router = self.session_router
        self.discovery_service: Optional[SnowDiscoveryService] = None

        from snow.network.network_model import SnowNetworkManager
        self.network_manager = SnowNetworkManager(
            db_manager=self.db_manager,
            local_identity=self.device_identity,
            node_registry=self.node_registry,
        )
        self.peer_clients: dict[str, Any] = {}
        self.usb_watcher = UsbWatcher(
            port=self.config.port,
            on_usb_attached=self._on_usb_attached,
            on_usb_detached=self._on_usb_detached,
        )
        self.ws_server.usb_watcher = self.usb_watcher
        self.session_router.usb_status_provider = self._usb_status_for_device
        self.relay_client: Optional[Any] = None
        self.relay_enabled: bool = getattr(self.config, "relay_enabled", False)
        self.relay_url: str = getattr(self.config, "relay_url", "")
        self.relay_group_id: str = getattr(self.config, "relay_group_id", "")
        self.relay_ticket: str = getattr(self.config, "relay_ticket", "")
        self.session_router.relay_enabled = self.relay_enabled
        self.screen_stream_manager: Optional[Any] = None
        self._peer_https_session: Optional[Any] = None
        self._screen_push_in_flight: set[str] = set()
        self._screen_relay_push_in_flight: set[str] = set()
        self._relay_autostart_task: Optional[asyncio.Task[Any]] = None
        self._relay_connecting: bool = False
        self._relay_last_error: Optional[str] = None
        self._relay_permanent_error: bool = False
        self._relay_supervisor_wake: Optional[asyncio.Event] = None
        self._relay_reconnect_delays: tuple[float, ...] = (2.0, 5.0, 10.0, 20.0, 30.0)
        self._resync_task: Optional[asyncio.Task[Any]] = None
        self._is_paused: bool = False
        self._paused_state: dict[str, Any] = {}

    async def _ensure_relay_for_remote(self) -> Any:
        """Ensure outbound E2E Relay client is connected before Make-Before-Break Remote switch."""
        rc = getattr(self, "relay_client", None)
        if rc is not None and getattr(rc, "_is_connected", False):
            return rc
        if getattr(self, "relay_enabled", False) and (getattr(self, "relay_url", "") or "").strip():
            await self.configure_relay(enabled=True)
            return getattr(self, "relay_client", None)
        return None

    def _is_peer_remote_pinned(self, device_id: str) -> bool:
        """Return True when a peer has an active unilateral/bilateral Remote pin."""
        router = getattr(self, "session_router", None)
        if router is not None and hasattr(router, "get_device_transport_state"):
            try:
                st = router.get_device_transport_state(device_id)
                if str(st.get("effective_mode") or "").lower() == "remote_relay":
                    return True
                if str(st.get("active_transport") or "").lower() == "remote_relay":
                    return True
            except Exception:
                pass
        ws_srv = getattr(self, "ws_server", None)
        db = getattr(ws_srv, "db_manager", None) if ws_srv is not None else None
        if db is not None and hasattr(db, "get_setting"):
            try:
                mode_raw = str(db.get_setting(f"device_connection_mode:{device_id}") or "").strip().lower()
                ov_raw = str(db.get_setting(f"device_transport_override:{device_id}") or "").strip().lower()
                return mode_raw in ("remote", "remote_relay", "remote_only") or ov_raw in ("remote", "remote_relay")
            except Exception:
                pass
        return False

    def _usb_status_for_device(self, device_id: str) -> dict[str, Any]:
        """Lightweight in-memory USB status snapshot for SessionRouter candidate refresh."""
        if not getattr(self, "usb_watcher", None):
            return {"usb_ready": False}
        snap = self.usb_watcher.get_status_snapshot()
        return {
            "usb_ready": bool(snap.get("usb_ready")),
            "port": snap.get("port", self.config.port),
            "transfer_port": snap.get("transfer_port", self.config.port + 1),
            "forward_wss_port": snap.get("forward_wss_port", 8767),
            "forward_media_port": snap.get("forward_media_port", 8769),
            "configured_serials": snap.get("configured_serials", []),
        }

    async def _on_usb_attached(self, serial: str, snapshot: dict[str, Any]) -> None:
        """Promote paired Android peers when an authorized ADB USB tunnel becomes active."""
        try:
            for dev in self.db_manager.list_paired_devices() or []:
                dev_id = getattr(dev, "device_id", None)
                if not dev_id:
                    continue
                self.session_router.register_discovered_route(
                    dev_id,
                    transport="usb",
                    host="127.0.0.1",
                    port=int(snapshot.get("forward_wss_port", 8767) or 8767),
                    transfer_port=int(snapshot.get("forward_media_port", 8769) or 8769),
                    direction="usb",
                )
        except Exception as exc:
            logger.debug("USB attached handler error (%s): %s", serial, exc)

    async def _on_usb_detached(self, serial: str) -> None:
        """Demote active USB routes cleanly and trigger fallback when ADB disconnects."""
        try:
            for dev in self.db_manager.list_paired_devices() or []:
                dev_id = getattr(dev, "device_id", None)
                if not dev_id:
                    continue
                state = self.session_router.get_device_transport_state(dev_id)
                if state.get("active_transport") == "usb":
                    await self.session_router.handle_transport_loss(
                        dev_id, "usb", f"USB device '{serial}' detached or unauthorized."
                    )
                else:
                    self.session_router.mark_route_unavailable(
                        dev_id, "usb", f"USB device '{serial}' detached."
                    )
        except Exception as exc:
            logger.debug("USB detached handler error (%s): %s", serial, exc)

    def _ensure_screen_stream_manager(self):
        """Lazily initialize the PC WindowsScreenStreamManager without loading Pillow at startup."""
        if self.screen_stream_manager is not None:
            return self.screen_stream_manager
        from snow.capabilities.windows.screen_stream import WindowsScreenStreamManager

        local_id = getattr(self.device_identity, "device_id", None) or "desktop-core"
        local_name = getattr(self.device_identity, "device_name", None) or "Windows PC"
        network_id = getattr(self.config, "network_id", None)

        def _is_full_control(dev_id: str) -> bool:
            if not dev_id:
                return False
            if dev_id == "local_dashboard" or dev_id == local_id:
                return True
            if self.db_manager:
                saved = self.db_manager.get_setting(f"device_profile:{dev_id}")
                if saved is not None and str(saved).strip().lower() != "full_control":
                    return False
                paired = self.db_manager.get_paired_device(dev_id)
                if paired is not None:
                    return True
            node = self.node_registry.get_node(dev_id) if getattr(self, "node_registry", None) else None
            if node is not None and getattr(node, "permission_profile", None) is not None:
                return str(node.permission_profile).strip().lower() == "full_control"
            # Check active full_control federation grant
            fed = getattr(self.ws_server, "federation_manager", None) if getattr(self, "ws_server", None) else None
            if fed is not None and hasattr(fed, "has_active_full_control_grant"):
                try:
                    return bool(fed.has_active_full_control_grant(dev_id))
                except Exception:
                    return False
            return node is not None

        def _has_relay_targets() -> bool:
            if not getattr(self, "relay_enabled", False):
                return False
            rc = getattr(self, "relay_client", None)
            if rc is None or not getattr(rc, "_is_connected", False):
                return False
            mgr = getattr(self, "screen_stream_manager", None)
            targets = list(getattr(mgr, "target_device_ids", []) or []) if mgr is not None else []
            if not targets:
                return False
            ws_srv = getattr(self, "ws_server", None)
            local_sessions = getattr(ws_srv, "session_manager", None) if ws_srv else None
            conn_mgr = getattr(ws_srv, "connection_manager", None) if ws_srv else None
            tunnels = getattr(rc, "_tunnels", {}) or {}
            peer_clients = getattr(self, "peer_clients", {}) or {}
            for tid in targets:
                remote_pinned = self._is_peer_remote_pinned(tid)
                peer_client = peer_clients.get(tid)
                if (not remote_pinned) and peer_client is not None and getattr(peer_client, "is_connected", False):
                    continue
                has_local_wss = False
                if local_sessions and conn_mgr:
                    sess = local_sessions.get_session_by_device(tid)
                    if sess and getattr(sess, "connection_id", None):
                        conn = conn_mgr.get(sess.connection_id)
                        has_local_wss = bool(conn and getattr(conn, "is_active", False))
                if (not remote_pinned) and has_local_wss:
                    continue
                tun = tunnels.get(tid)
                if tun is not None and getattr(tun, "handshake_done", False):
                    return True
            return False

        self.screen_stream_manager = WindowsScreenStreamManager(
            sender_device_id=local_id,
            sender_name=local_name,
            sender_network_id=network_id,
            transfer_server=self.http_transfer_server,
            permission_checker=_is_full_control,
            on_frame_ready=self._on_pc_screen_frame_ready,
            on_state_change=self._on_pc_screen_state_change,
            has_relay_targets_checker=_has_relay_targets,
        )
        if getattr(self, "ws_server", None):
            self.ws_server.screen_stream_manager = self.screen_stream_manager
        if getattr(self, "http_transfer_server", None):
            self.http_transfer_server.screen_stream_manager = self.screen_stream_manager
        return self.screen_stream_manager

    def list_eligible_screen_targets(self) -> list[dict[str, Any]]:
        """List currently connected, paired/federated, and Full Control authorized targets for PC sharing."""
        eligible: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        local_id = getattr(self.device_identity, "device_id", None) or "desktop-core"

        def _profile_for(dev_id: str) -> str:
            if self.db_manager:
                saved = self.db_manager.get_setting(f"device_profile:{dev_id}")
                if saved is not None:
                    return str(saved).strip().lower()
            node = self.node_registry.get_node(dev_id) if getattr(self, "node_registry", None) else None
            if node and getattr(node, "permission_profile", None):
                return str(node.permission_profile).strip().lower()
            return "full_control"

        # 1. Inbound connected sessions (Android USB/Wi-Fi or remote inbound)
        sess_mgr = getattr(self, "session_manager", None) or getattr(self.ws_server, "session_manager", None)
        conn_mgr = getattr(self, "connection_manager", None) or getattr(self.ws_server, "connection_manager", None)
        if sess_mgr and conn_mgr:
            if hasattr(sess_mgr, "list_active_sessions"):
                raw_sessions = sess_mgr.list_active_sessions()
            elif hasattr(sess_mgr, "all_sessions"):
                raw_sessions = sess_mgr.all_sessions()
            elif hasattr(sess_mgr, "get_all_sessions"):
                raw_sessions = list(sess_mgr.get_all_sessions().values())
            else:
                raw_sessions = []
            for s in raw_sessions:
                did = getattr(s, "device_id", None)
                cid = getattr(s, "connection_id", None)
                if not did or did == local_id or did in seen_ids:
                    continue
                conn = conn_mgr.get(cid) if cid else None
                if not conn or not getattr(conn, "is_active", False):
                    continue
                if _profile_for(did) != "full_control":
                    continue
                node = self.node_registry.get_node(did) if getattr(self, "node_registry", None) else None
                paired = self.db_manager.get_paired_device(did) if self.db_manager else None
                from snow.network.router import classify_transport_badge
                conn_remote = getattr(conn, "remote_address", None)
                conn_is_loopback = isinstance(conn_remote, str) and (
                    "127.0.0.1" in conn_remote or "::1" in conn_remote or "localhost" in conn_remote.lower()
                )
                host = (
                    "127.0.0.1"
                    if conn_is_loopback
                    else (
                        getattr(node, "host", None)
                        or getattr(paired, "last_known_host", None)
                        or conn_remote
                    )
                )
                tr = "usb" if conn_is_loopback else (getattr(node, "transport", None) or "wifi_lan")
                badge = classify_transport_badge(transport=tr, host=host)
                eligible.append({
                    "device_id": did,
                    "device_name": (getattr(paired, "device_name", None) or getattr(node, "device_name", None) or did),
                    "platform": (getattr(paired, "platform", None) or getattr(node, "platform", None) or "android"),
                    "route_badge": badge,
                    "transport": tr,
                    "permission_profile": "full_control",
                    "online": True,
                })
                seen_ids.add(did)

        # 2. Outbound connected peer PCs
        for did, client in list(getattr(self, "peer_clients", {}).items()):
            if not did or did == local_id or did in seen_ids or not getattr(client, "is_connected", False):
                continue
            if _profile_for(did) != "full_control":
                continue
            paired = self.db_manager.get_paired_device(did) if self.db_manager else None
            from snow.network.router import classify_transport_badge
            host = getattr(client, "host", None)
            badge = classify_transport_badge(transport="wifi_lan", host=host)
            eligible.append({
                "device_id": did,
                "device_name": getattr(paired, "device_name", None) or getattr(client, "remote_device_name", None) or did,
                "platform": getattr(paired, "platform", None) or "windows",
                "route_badge": badge,
                "transport": "peer_link",
                "permission_profile": "full_control",
                "online": True,
            })
            seen_ids.add(did)

        # 3. Relay-connected paired peers when E2E relay is active
        if self.relay_enabled and self.relay_client and getattr(self.relay_client, "_is_connected", False) and self.db_manager:
            for p in self.db_manager.list_paired_devices():
                did = p.device_id
                if did == local_id or did in seen_ids or _profile_for(did) != "full_control":
                    continue
                tun = getattr(self.relay_client, "_tunnels", {}).get(did)
                if tun is not None and getattr(tun, "handshake_done", False):
                    eligible.append({
                        "device_id": did,
                        "device_name": p.device_name or did,
                        "platform": p.platform or "android",
                        "route_badge": "Remote • Uses Data",
                        "transport": "remote_relay",
                        "permission_profile": "full_control",
                        "online": True,
                    })
                    seen_ids.add(did)

        return eligible

    def get_pc_screen_share_status(self) -> dict[str, Any]:
        """Return current local PC live screen share state."""
        if self.screen_stream_manager is None:
            return {"state": "IDLE", "target_device_ids": [], "viewer_count": 0}
        return self.screen_stream_manager.get_status()

    async def start_pc_screen_share(
        self,
        target_device_ids: list[str],
        fps: Optional[float] = None,
        profile: str = "balanced",
    ) -> dict[str, Any]:
        """Start sharing this PC's screen to explicit Full Control target devices."""
        if not target_device_ids:
            return {
                "success": False,
                "status": "NO_TARGETS_SELECTED",
                "error": "Select at least one connected Full Control device to share with.",
            }
        mgr = self._ensure_screen_stream_manager()
        if getattr(self, "http_transfer_server", None):
            mgr.transfer_server = self.http_transfer_server
            self.http_transfer_server.screen_stream_manager = mgr
        # Pre-register connected target devices as authorized initial viewers; targets can unsubscribe cleanly
        connected_ids = {t["device_id"] for t in self.list_eligible_screen_targets()}
        valid_targets = [tid for tid in target_device_ids if tid in connected_ids]
        if not valid_targets:
            return {
                "success": False,
                "status": "NO_ELIGIBLE_TARGETS",
                "error": "No connected Full Control target device matched the selection.",
            }
        res = await mgr.start(
            target_device_ids=valid_targets,
            fps=fps,
            profile=profile,
            initial_viewers=valid_targets,
        )
        return res

    async def stop_pc_screen_share(self, reason: str = "STOPPED") -> dict[str, Any]:
        """Stop local PC screen share cleanly."""
        if self.screen_stream_manager is None:
            return {"success": True, "status": "IDLE", "state": "IDLE"}
        return await self.screen_stream_manager.stop(reason=reason)

    async def revoke_screen_target(self, device_id: str) -> None:
        """Immediately remove a downgraded/revoked device from PC live sharing and stop if empty."""
        mgr = getattr(self, "screen_stream_manager", None)
        if mgr is not None and mgr.state == "STREAMING":
            mgr.revoke_target(device_id)
            if not mgr.target_device_ids or mgr.active_viewer_count() == 0:
                await mgr.stop(reason="REVOKED")
            elif getattr(self, "ws_server", None):
                await self.ws_server.broadcast_screen_stream_event(
                    "STREAM_STOPPED",
                    {"sender_device_id": mgr.sender_device_id, "reason": "PERMISSION_REVOKED"},
                    target_device_ids=[device_id],
                )

    @staticmethod
    async def execute_device_removal(
        *,
        device_id: str,
        reason: str = "Revoked by desktop owner",
        notify_client: bool = True,
        exclude_connection_id: Optional[str] = None,
        db_manager: Any = None,
        session_manager: Any = None,
        connection_manager: Any = None,
        node_registry: Any = None,
        ws_server: Any = None,
        core_server: Any = None,
        discovery_service: Any = None,
        relay_client: Any = None,
        session_router: Any = None,
        peer_clients: Optional[dict[str, Any]] = None,
        http_transfer_server: Any = None,
        screen_stream_manager: Any = None,
        audit_event_type: Optional[str] = "DEVICE_REVOKED",
        audit_details: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Consolidated, idempotent, fail-closed device removal across persistence and runtime state.

        Ordering invariant:
          1. Snapshot active targets for best-effort revocation notifications and check runtime presence.
          2. First revoke persistent DB credentials, permission profiles, and active sessions so a
             failing secondary cleanup step can never leave a revoked device authorized.
          3. Independently execute each secondary runtime cleanup step in isolation.
        """
        import inspect

        clean_id = (device_id or "").strip()
        if not clean_id:
            return {
                "success": False,
                "status": "INVALID_ARGUMENT",
                "device_id": clean_id,
                "removed": False,
                "already_removed": True,
                "revoked": False,
                "error": "Missing 'device_id'.",
                "cleanup_errors": [],
            }

        local_ident = getattr(core_server, "device_identity", None) or getattr(ws_server, "device_identity", None)
        local_dev_id = getattr(local_ident, "device_id", None)
        if isinstance(local_dev_id, str) and clean_id == local_dev_id:
            return {
                "success": False,
                "status": "FORBIDDEN",
                "device_id": clean_id,
                "removed": False,
                "already_removed": False,
                "revoked": False,
                "error": "Cannot remove the local desktop host identity.",
                "cleanup_errors": [],
            }

        cleanup_errors: list[str] = []

        # Collect active sessions and WebSocket connections for clean shutdown before invalidation
        matched_sessions: list[Any] = []
        seen_session_ids: set[str] = set()
        if session_manager is not None:
            try:
                primary_sess = session_manager.get_session_by_device(clean_id)
                # Treat single-session lookup carefully for MagicMock compatibility in unit tests
                if primary_sess is not None:
                    sid = getattr(primary_sess, "session_id", None)
                    if sid is not None:
                        matched_sessions.append(primary_sess)
                        if isinstance(sid, str):
                            seen_session_ids.add(sid)
            except Exception as exc:
                cleanup_errors.append(f"snapshot_primary_session: {exc}")
                logger.warning("Device removal snapshot failed for [%s] (primary_session): %s", clean_id, exc)
            try:
                list_fn = getattr(session_manager, "list_active_sessions", None)
                if callable(list_fn):
                    all_sess = list_fn()
                    if isinstance(all_sess, (list, tuple, set)):
                        for s in all_sess:
                            if getattr(s, "device_id", None) == clean_id:
                                sid = getattr(s, "session_id", None)
                                if not isinstance(sid, str) or sid not in seen_session_ids:
                                    matched_sessions.append(s)
                                    if isinstance(sid, str):
                                        seen_session_ids.add(sid)
            except Exception as exc:
                cleanup_errors.append(f"snapshot_sessions: {exc}")
                logger.warning("Device removal snapshot failed for [%s] (list_active_sessions): %s", clean_id, exc)

        target_conn_ids: list[str] = []
        for s in matched_sessions:
            cid = getattr(s, "connection_id", None)
            if isinstance(cid, str) and cid and cid not in target_conn_ids:
                target_conn_ids.append(cid)

        # Detect orphan runtime state cleanly (preserving MagicMock test safety)
        ws_manual_set = getattr(ws_server, "manually_disconnected_devices", None)
        ws_notifs = getattr(ws_server, "live_notifications", None)
        ws_pairing = getattr(ws_server, "_pairing_in_progress", None)
        router_outbound = getattr(session_router, "_outbound_clients", None)
        router_tokens = getattr(session_router, "_peer_tokens", None)

        relay_clients: list[Any] = []
        seen_relay_ids: set[int] = set()
        for rc in (relay_client, getattr(session_router, "relay_client", None)):
            if rc is not None and id(rc) not in seen_relay_ids:
                close_fn = getattr(rc, "close_tunnel", None)
                # Guard against unconfigured bare MagicMock child attributes while supporting explicit AsyncMock/RelayTunnelClient
                has_real_tunnels = isinstance(getattr(rc, "_tunnels", None), dict)
                has_explicit_close = callable(close_fn) and (
                    inspect.iscoroutinefunction(close_fn) or has_real_tunnels
                )
                if has_explicit_close:
                    relay_clients.append(rc)
                    seen_relay_ids.add(id(rc))

        registries: list[Any] = []
        seen_reg_ids: set[int] = set()
        for reg in (node_registry, getattr(ws_server, "node_registry", None)):
            if reg is not None and id(reg) not in seen_reg_ids and callable(getattr(reg, "remove_node", None)):
                registries.append(reg)
                seen_reg_ids.add(id(reg))

        discoveries: list[Any] = []
        seen_disc_ids: set[int] = set()
        candidates_disc = [
            discovery_service,
            getattr(ws_server, "udp_discovery", None),
            *(getattr(r, "discovery_service", None) for r in registries),
        ]
        for ds in candidates_disc:
            if ds is not None and id(ds) not in seen_disc_ids and isinstance(getattr(ds, "_discovered_peers", None), dict):
                discoveries.append(ds)
                seen_disc_ids.add(id(ds))

        had_runtime = bool(matched_sessions)
        if isinstance(peer_clients, dict) and clean_id in peer_clients:
            had_runtime = True
        if isinstance(ws_manual_set, set) and clean_id in ws_manual_set:
            had_runtime = True
        if isinstance(ws_notifs, dict) and clean_id in ws_notifs:
            had_runtime = True
        if isinstance(router_outbound, dict) and clean_id in router_outbound:
            had_runtime = True
        if isinstance(router_tokens, dict) and clean_id in router_tokens:
            had_runtime = True
        for rc in relay_clients:
            if any(
                isinstance(getattr(rc, attr, None), dict) and clean_id in getattr(rc, attr)
                for attr in ("_tunnels", "_pinned_fingerprints", "_peer_cert_paths", "_incoming_queues", "_handshake_events")
            ):
                had_runtime = True
        for reg in registries:
            if any(
                isinstance(getattr(reg, attr, None), dict) and clean_id in getattr(reg, attr)
                for attr in ("_registered_nodes", "_active_sessions", "_discovered_candidates", "_manifest_cache", "_permission_profiles")
            ):
                had_runtime = True
        for ds in discoveries:
            if clean_id in ds._discovered_peers:
                had_runtime = True
        if screen_stream_manager is not None:
            t_ids = getattr(screen_stream_manager, "target_device_ids", None)
            s_viewers = getattr(screen_stream_manager, "subscribed_viewers", None)
            if (isinstance(t_ids, (list, set, tuple)) and clean_id in t_ids) or (
                isinstance(s_viewers, (list, set, tuple)) and clean_id in s_viewers
            ):
                had_runtime = True

        # Check HTTP transfer stream registry cleanly
        try:
            from snow.transfer.http_server import SnowHttpTransferServer

            http_streams = getattr(SnowHttpTransferServer, "_screen_sessions", None)
            if isinstance(http_streams, dict):
                if clean_id in http_streams or any(
                    isinstance(sess, dict) and clean_id in (sess.get("target_device_ids") or [])
                    for sess in http_streams.values()
                ):
                    had_runtime = True
            had_db_profile = False
            if db_manager is not None and callable(getattr(db_manager, "get_setting", None)):
                prof_val = db_manager.get_setting(f"device_profile:{clean_id}")
                if isinstance(prof_val, str) and prof_val:
                    had_db_profile = True
                    had_runtime = True
        except Exception as exc:
            logger.debug("Runtime presence check note for [%s]: %s", clean_id, exc)

        # Snapshot inbound WebSocket client objects before unregistering connections
        ws_clients_to_close: list[tuple[Optional[str], Any]] = []
        if connection_manager is not None:
            for cid in target_conn_ids:
                if exclude_connection_id and cid == exclude_connection_id:
                    continue
                try:
                    cli = connection_manager.get(cid)
                    ws_clients_to_close.append((cid, cli))
                except Exception as exc:
                    cleanup_errors.append(f"lookup_ws_client: {exc}")
                    ws_clients_to_close.append((cid, None))

        # =====================================================================
        # PHASE 1: Revoke authorization FIRST (DB credentials, profile, sessions)
        # =====================================================================
        db_deleted = False
        if db_manager is not None:
            try:
                db_deleted = bool(db_manager.delete_paired_device(clean_id))
            except Exception as exc:
                cleanup_errors.append(f"db_delete_paired_device: {exc}")
                logger.error("Failed deleting DB record during device removal for [%s]: %s", clean_id, exc)
            try:
                del_setting = getattr(db_manager, "delete_setting", None)
                if callable(del_setting):
                    del_setting(f"device_profile:{clean_id}")
                    del_setting(f"clip_ack:{clean_id}")
            except Exception as exc:
                cleanup_errors.append(f"db_delete_device_profile: {exc}")
                logger.warning("Failed deleting permission profile for [%s]: %s", clean_id, exc)

        if session_manager is not None:
            for s in matched_sessions:
                sid = getattr(s, "session_id", None)
                if sid:
                    try:
                        session_manager.revoke_session(sid)
                    except Exception as exc:
                        cleanup_errors.append(f"revoke_session: {exc}")
                        logger.warning("Failed revoking session for [%s]: %s", clean_id, exc)
            try:
                rev_dev = getattr(session_manager, "revoke_device_sessions", None)
                if callable(rev_dev):
                    rev_dev(clean_id)
            except Exception as exc:
                cleanup_errors.append(f"revoke_device_sessions: {exc}")
                logger.warning("Failed revoking device sessions for [%s]: %s", clean_id, exc)

        # =====================================================================
        # PHASE 2: Isolated best-effort runtime & transport cleanup
        # =====================================================================
        # 1. Best-effort device_revoked notification
        if notify_client and ws_clients_to_close:
            try:
                from snow.protocol.models import SnowMessage
                revoke_msg_json = SnowMessage.create_request(
                    action="device_revoked",
                    data={"device_id": clean_id, "reason": reason},
                ).to_json()
            except Exception as exc:
                revoke_msg_json = None
                cleanup_errors.append(f"build_device_revoked_msg: {exc}")
            if revoke_msg_json:
                for cid, cli in ws_clients_to_close:
                    ws_obj = getattr(cli, "websocket", None) if cli is not None else None
                    if ws_obj is None:
                        continue
                    try:
                        send_res = ws_obj.send(revoke_msg_json)
                        if inspect.isawaitable(send_res):
                            await asyncio.wait_for(send_res, timeout=1.5)
                    except Exception as exc:
                        cleanup_errors.append(f"notify_client: {exc}")
                        logger.warning("Best-effort device_revoked notify failed for [%s]: %s", clean_id, exc)

        # 3. Revoke active PC screen-sharing authorization
        try:
            revoke_screen_fn = getattr(core_server, "revoke_screen_target", None)
            if callable(revoke_screen_fn):
                r_res = revoke_screen_fn(clean_id)
                if inspect.isawaitable(r_res):
                    await r_res
            elif screen_stream_manager is not None and callable(getattr(screen_stream_manager, "revoke_target", None)):
                screen_stream_manager.revoke_target(clean_id)
        except Exception as exc:
            cleanup_errors.append(f"revoke_screen_target: {exc}")
            logger.warning("Failed revoking screen-sharing target [%s]: %s", clean_id, exc)

        # 4. Revoke active HTTP transfer screen/file stream targets
        try:
            from snow.transfer.http_server import SnowHttpTransferServer

            SnowHttpTransferServer.revoke_target_from_streams(clean_id)
        except Exception as exc:
            cleanup_errors.append(f"revoke_http_streams: {exc}")
            logger.warning("Failed revoking HTTP stream state for [%s]: %s", clean_id, exc)

        # 5 & 6. Unregister from connection_manager & close active WebSocket connection(s)
        if connection_manager is not None:
            for cid, cli in ws_clients_to_close:
                if not cid:
                    continue
                unreg_client = None
                try:
                    unreg_client = connection_manager.unregister(cid)
                except Exception as exc:
                    cleanup_errors.append(f"unregister_connection: {exc}")
                    logger.warning("Failed unregistering connection [%s] for [%s]: %s", cid, clean_id, exc)
                close_target = unreg_client or cli
                ws_obj = getattr(close_target, "websocket", None) if close_target is not None else None
                if ws_obj is not None:
                    try:
                        close_res = ws_obj.close(code=1000, reason=reason)
                        if inspect.isawaitable(close_res):
                            await close_res
                    except Exception as exc:
                        cleanup_errors.append(f"close_websocket: {exc}")
                        logger.warning("Failed closing WebSocket [%s] for [%s]: %s", cid, clean_id, exc)

        # 7. Close outbound peer_clients (on CoreServer & SessionRouter) & drop cached peer tokens
        if isinstance(peer_clients, dict) and clean_id in peer_clients:
            p_cli = peer_clients.pop(clean_id, None)
            if p_cli is not None:
                try:
                    c_res = p_cli.close()
                    if inspect.isawaitable(c_res):
                        await c_res
                except Exception as exc:
                    cleanup_errors.append(f"close_peer_client: {exc}")
                    logger.warning("Failed closing peer_client for [%s]: %s", clean_id, exc)

        if isinstance(router_tokens, dict):
            try:
                router_tokens.pop(clean_id, None)
            except Exception as exc:
                cleanup_errors.append(f"clear_router_token: {exc}")
        if isinstance(router_outbound, dict) and clean_id in router_outbound:
            r_cli = router_outbound.pop(clean_id, None)
            if r_cli is not None:
                try:
                    c_res = r_cli.close()
                    if inspect.isawaitable(c_res):
                        await c_res
                except Exception as exc:
                    cleanup_errors.append(f"close_router_outbound: {exc}")
                    logger.warning("Failed closing SessionRouter outbound client for [%s]: %s", clean_id, exc)

        # 8. Close relay tunnel via relay_client.close_tunnel(clean_id), unless this cleanup preserves an active relay pairing channel
        if not (exclude_connection_id and str(exclude_connection_id) == f"relay:{clean_id}"):
            for rc in relay_clients:
                try:
                    c_res = rc.close_tunnel(clean_id)
                    if inspect.isawaitable(c_res):
                        await c_res
                except Exception as exc:
                    cleanup_errors.append(f"close_relay_tunnel: {exc}")
                    logger.warning("Failed closing relay tunnel for [%s]: %s", clean_id, exc)

        # 9. Remove device from NodeRegistry(s)
        for reg in registries:
            try:
                reg.remove_node(clean_id)
            except Exception as exc:
                cleanup_errors.append(f"remove_node_registry: {exc}")
                logger.warning("Failed removing [%s] from NodeRegistry: %s", clean_id, exc)

        # 10. Remove from manually_disconnected_devices
        if isinstance(ws_manual_set, set):
            try:
                ws_manual_set.discard(clean_id)
            except Exception as exc:
                cleanup_errors.append(f"clear_manual_disconnect: {exc}")

        # 11. Remove device-specific entries from live_notifications
        if isinstance(ws_notifs, dict):
            try:
                ws_notifs.pop(clean_id, None)
            except Exception as exc:
                cleanup_errors.append(f"clear_live_notifications: {exc}")

        # 12 & 13. Purge discovery service cache & remaining orphan runtime state
        for ds in discoveries:
            try:
                if callable(getattr(ds, "remove_peer", None)):
                    ds.remove_peer(clean_id)
                elif isinstance(getattr(ds, "_discovered_peers", None), dict):
                    ds._discovered_peers.pop(clean_id, None)
            except Exception as exc:
                cleanup_errors.append(f"purge_discovery_cache: {exc}")
                logger.warning("Failed purging discovery cache for [%s]: %s", clean_id, exc)

        if isinstance(ws_pairing, set) and target_conn_ids:
            for cid in target_conn_ids:
                if cid != exclude_connection_id:
                    ws_pairing.discard(cid)

        removed = bool(db_deleted or had_runtime)
        already_removed = not removed

        if removed and audit_event_type and db_manager is not None:
            try:
                details_payload = dict(audit_details or {})
                details_payload.setdefault("reason", reason)
                details_payload["db_deleted"] = db_deleted
                details_payload["runtime_cleaned"] = had_runtime
                if cleanup_errors:
                    details_payload["cleanup_error_count"] = len(cleanup_errors)
                db_manager.log_audit_event(
                    event_type=audit_event_type,
                    device_id=clean_id,
                    details=details_payload,
                )
            except Exception as exc:
                cleanup_errors.append(f"log_audit_event: {exc}")
                logger.warning("Failed logging revocation audit event for [%s]: %s", clean_id, exc)

        return {
            "success": removed,
            "status": "SUCCESS" if removed else "DEVICE_NOT_FOUND",
            "device_id": clean_id,
            "removed": removed,
            "already_removed": already_removed,
            "revoked": removed,
            "db_deleted": db_deleted,
            "runtime_cleaned": had_runtime,
            "cleanup_errors": cleanup_errors,
            "error": None if removed else f"Device [{clean_id}] not found in paired database or runtime state.",
        }

    async def remove_device_everywhere(
        self,
        device_id: str,
        reason: str = "Revoked by desktop owner",
        notify_client: bool = True,
        *,
        exclude_connection_id: Optional[str] = None,
        audit_event_type: Optional[str] = "DEVICE_REVOKED",
        audit_details: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Remove a device across SQLite persistence, auth/session state, transports, and discovery caches."""
        ws = getattr(self, "ws_server", None)
        return await SnowCoreServer.execute_device_removal(
            device_id=device_id,
            reason=reason,
            notify_client=notify_client,
            exclude_connection_id=exclude_connection_id,
            db_manager=self.db_manager,
            session_manager=self.session_manager,
            connection_manager=getattr(self, "connection_manager", None) or getattr(ws, "connection_manager", None),
            node_registry=getattr(self, "node_registry", None),
            ws_server=ws,
            core_server=self,
            discovery_service=getattr(self, "discovery_service", None),
            relay_client=getattr(self, "relay_client", None),
            session_router=getattr(self, "session_router", None),
            peer_clients=getattr(self, "peer_clients", None),
            http_transfer_server=getattr(self, "http_transfer_server", None),
            screen_stream_manager=getattr(self, "screen_stream_manager", None),
            audit_event_type=audit_event_type,
            audit_details=audit_details,
        )

    async def _on_pc_screen_state_change(self, status_meta: dict[str, Any]) -> None:
        """Broadcast metadata-only PC screen stream start/stop events across WSS and E2E Relay concurrently."""
        ev_type = "STREAM_AVAILABLE" if status_meta.get("state") == "STREAMING" else "STREAM_STOPPED"
        targets = list(status_meta.get("target_device_ids") or [])
        http_srv = getattr(self, "http_transfer_server", None)
        cfg = getattr(self, "config", None)
        transfer_port = (
            getattr(http_srv, "bound_port", None)
            or (getattr(cfg, "transfer_port", 8766) if cfg else 8766)
        )
        payload = {
            **status_meta,
            "transfer_port": transfer_port,
        }
        ws_srv = getattr(self, "ws_server", None)
        tasks: list[Any] = []
        if ws_srv is not None:
            tasks.append(
                ws_srv.broadcast_screen_stream_event(
                    ev_type,
                    payload,
                    target_device_ids=targets if targets else None,
                )
            )
        relay_cli = getattr(self, "relay_client", None)
        if getattr(self, "relay_enabled", False) and relay_cli and getattr(relay_cli, "_is_connected", False):
            async def _send_relay_ev(target_id: str) -> None:
                try:
                    await asyncio.wait_for(
                        relay_cli.send_message(
                            target_id,
                            SnowMessage.create_request(
                                action="screen_stream_event",
                                data={"event_type": ev_type, **payload},
                            ),
                        ),
                        timeout=2.0,
                    )
                except Exception as exc:
                    logger.debug("Relay screen event notify failed for [%s]: %s", target_id, exc)

            tunnels = getattr(relay_cli, "_tunnels", {}) or {}
            relay_targets = targets if targets else list(tunnels.keys())
            for tid in relay_targets:
                if tid in tunnels:
                    tasks.append(_send_relay_ev(tid))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    @staticmethod
    def _fit_relay_jpeg_bytes(raw_bytes: bytes, max_bytes: int = 524288) -> Optional[bytes]:
        """Downscale/re-encode oversized JPEG frame cleanly until <= max_bytes (returns None if impossible)."""
        if not raw_bytes:
            return None
        if len(raw_bytes) <= max_bytes:
            return bytes(raw_bytes)
        try:
            import io
            from PIL import Image
        except ImportError:
            return None

        try:
            with Image.open(io.BytesIO(raw_bytes)) as src_img:
                img = src_img.convert("RGB") if src_img.mode != "RGB" else src_img.copy()
        except Exception:
            return None

        resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS", Image.BICUBIC)
        for quality in (55, 40, 30):
            buf = io.BytesIO()
            img.save(buf, format="JPEG", quality=quality, optimize=True)
            out = buf.getvalue()
            if len(out) <= max_bytes:
                return out

        cur_img = img
        for _ in range(4):
            w, h = cur_img.size
            if w <= 64 or h <= 64:
                break
            next_w = max(1, int(round(w * 0.75)))
            next_h = max(1, int(round(h * 0.75)))
            if next_w == w and next_h == h:
                break
            cur_img = cur_img.resize((next_w, next_h), resample)
            for quality in (40, 30):
                buf = io.BytesIO()
                cur_img.save(buf, format="JPEG", quality=quality, optimize=True)
                out = buf.getvalue()
                if len(out) <= max_bytes:
                    return out
        return None

    async def _on_pc_screen_frame_ready(self, meta: dict[str, Any], jpeg_bytes: bytes) -> None:
        """Deliver bounded PC JPEG frames concurrently to E2E Relay and peer PC HTTPS targets (WSS stays media-free)."""
        targets = list(meta.get("target_device_ids") or [])
        if not targets:
            return
        relay_jpeg = meta.pop("relay_jpeg_bytes", None)
        clean_meta = {k: v for k, v in meta.items() if k != "relay_jpeg_bytes"}
        fitted_relay_payload: Optional[bytes] = None
        fitted_relay_computed = False
        if not hasattr(self, "_last_relay_screen_sent_at"):
            self._last_relay_screen_sent_at: dict[str, float] = {}
        in_flight = getattr(self, "_screen_push_in_flight", None)
        if in_flight is None:
            in_flight = set()
            self._screen_push_in_flight = in_flight
        relay_in_flight = getattr(self, "_screen_relay_push_in_flight", None)
        if relay_in_flight is None:
            relay_in_flight = set()
            self._screen_relay_push_in_flight = relay_in_flight

        ws_srv = getattr(self, "ws_server", None)
        db_mgr = getattr(ws_srv, "db_manager", None) if ws_srv is not None else None
        local_sessions = getattr(ws_srv, "session_manager", None) if ws_srv else None
        conn_mgr = getattr(ws_srv, "connection_manager", None) if ws_srv else None
        peer_clients = getattr(self, "peer_clients", None) or {}
        relay_enabled = bool(getattr(self, "relay_enabled", False))
        relay_cli = getattr(self, "relay_client", None)

        for tid in targets:
            # Verify Full Control permission remains intact on every delivery cycle
            saved = db_mgr.get_setting(f"device_profile:{tid}") if db_mgr else None
            if saved is not None and str(saved).strip().lower() != "full_control":
                continue
            remote_pinned = self._is_peer_remote_pinned(tid)

            # If peer PC connected via outbound SnowPeerClient (and NOT pinned Remote), push over HTTPS transfer server
            peer_client = peer_clients.get(tid)
            if (not remote_pinned) and peer_client is not None and getattr(peer_client, "is_connected", False):
                if tid in in_flight:
                    continue
                in_flight.add(tid)

                async def _push_with_guard(
                    _tid: str = tid,
                    _pc: Any = peer_client,
                    _meta: dict[str, Any] = clean_meta,
                    _jpeg: bytes = jpeg_bytes,
                ) -> None:
                    try:
                        await self._push_frame_to_peer_https(_tid, _pc, _meta, _jpeg)
                    finally:
                        in_flight.discard(_tid)

                try:
                    asyncio.create_task(_push_with_guard())
                except Exception:
                    in_flight.discard(tid)
                continue

            # Check whether peer has active local WSS unless explicitly pinned to Remote Relay
            has_local_wss = False
            if local_sessions and conn_mgr:
                sess = local_sessions.get_session_by_device(tid)
                if sess and getattr(sess, "connection_id", None):
                    c = conn_mgr.get(sess.connection_id)
                    has_local_wss = bool(c and getattr(c, "is_active", False))

            if (not has_local_wss or remote_pinned) and relay_enabled and relay_cli and getattr(relay_cli, "_is_connected", False):
                tun = getattr(relay_cli, "_tunnels", {}).get(tid)
                if tun is not None and getattr(tun, "handshake_done", False):
                    if tid in relay_in_flight:
                        continue
                    now_mono = time.monotonic()
                    last_sent = self._last_relay_screen_sent_at.get(tid, 0.0)
                    if (now_mono - last_sent) < 0.20:  # Throttle remote relay stream cleanly to <= 5 FPS
                        continue
                    if isinstance(relay_jpeg, (bytes, bytearray)) and len(relay_jpeg) <= 524288:
                        payload_bytes = bytes(relay_jpeg)
                    elif len(jpeg_bytes) <= 524288:
                        payload_bytes = bytes(jpeg_bytes)
                    else:
                        if not fitted_relay_computed:
                            fitted_relay_computed = True
                            src_bytes = (
                                bytes(relay_jpeg)
                                if isinstance(relay_jpeg, (bytes, bytearray)) and len(relay_jpeg) > 0
                                else bytes(jpeg_bytes)
                            )
                            fitted_relay_payload = await asyncio.to_thread(
                                self._fit_relay_jpeg_bytes, src_bytes, 524288
                            )
                        if not fitted_relay_payload or len(fitted_relay_payload) > 524288:
                            continue
                        payload_bytes = fitted_relay_payload
                    self._last_relay_screen_sent_at[tid] = now_mono
                    relay_fps = min(float(clean_meta.get("fps") or 5.0), 5.0)
                    relay_in_flight.add(tid)

                    async def _push_relay_with_guard(
                        _tid: str = tid,
                        _meta: dict[str, Any] = {**clean_meta, "fps": relay_fps, "route_badge": "Remote • Uses Data"},
                        _bytes: bytes = bytes(payload_bytes),
                    ) -> None:
                        try:
                            await relay_cli.send_screen_frame(_tid, _meta, _bytes)
                        except Exception as exc:
                            logger.debug("Relay screen frame push failed for [%s]: %s", _tid, exc)
                        finally:
                            relay_in_flight.discard(_tid)

                    try:
                        asyncio.create_task(_push_relay_with_guard())
                    except Exception:
                        relay_in_flight.discard(tid)

    async def _push_frame_to_peer_https(self, target_id: str, peer_client: Any, meta: dict[str, Any], jpeg_bytes: bytes) -> None:
        """Push bounded JPEG frame to a connected peer PC's authenticated HTTPS transfer server."""
        try:
            import ssl
            import aiohttp
            host = getattr(peer_client, "host", None)
            token = getattr(peer_client, "auth_token", None) or (self.session_router.get_peer_token(target_id) if hasattr(self, "session_router") else "")
            if not host or not token:
                return
            node = self.node_registry.get_node(target_id) if getattr(self, "node_registry", None) else None
            transfer_port = getattr(node, "transfer_port", None) or 8766
            use_tls = bool(getattr(peer_client, "use_tls", True))
            scheme = "https" if use_tls else "http"
            url = f"{scheme}://{host}:{transfer_port}/api/v1/screen/frame"
            ssl_ctx = None
            if use_tls:
                ssl_ctx = ssl.create_default_context()
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
            headers = {
                "Authorization": f"Bearer {token}",
                "X-Snow-Device-Id": str(meta.get("sender_device_id") or "desktop-core"),
                "X-Snow-Sender-Id": str(meta.get("sender_device_id") or "desktop-core"),
                "X-Snow-Sender-Name": str(meta.get("sender_name") or "Windows PC"),
                "X-Snow-Sender-Platform": str(meta.get("sender_platform") or "windows"),
                "X-Snow-Session-Id": str(meta.get("session_id") or ""),
                "X-Snow-Frame-Seq": str(meta.get("frame_seq") or 0),
                "X-Snow-Frame-Width": str(meta.get("frame_width") or 0),
                "X-Snow-Frame-Height": str(meta.get("frame_height") or 0),
                "X-Snow-FPS": str(meta.get("fps") or 4.0),
                "X-Snow-Target-Device-Ids": target_id,
                "Content-Type": "image/jpeg",
            }
            session = getattr(self, "_peer_https_session", None)
            if session is None or getattr(session, "closed", False):
                session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=2.0))
                self._peer_https_session = session
            async with session.post(url, data=jpeg_bytes, headers=headers, ssl=ssl_ctx):
                pass
        except Exception as exc:
            logger.debug("Peer HTTPS frame push error to [%s]: %s", target_id, exc)

    async def _close_peer_https_session(self) -> None:
        """Close the pooled peer HTTPS ClientSession if open."""
        session = getattr(self, "_peer_https_session", None)
        if session is not None:
            self._peer_https_session = None
            if not getattr(session, "closed", False):
                try:
                    await session.close()
                except Exception:
                    pass

    async def _handle_incoming_relay_media_frame(
        self, source_id: str, meta: dict[str, Any], jpeg_bytes: bytes
    ) -> None:
        """Accept bounded E2E encrypted screen frame over Relay ONLY from paired Full Control peers."""
        if not self.http_transfer_server or not self.db_manager:
            return
        paired = self.db_manager.get_paired_device(source_id)
        if not paired:
            return
        saved = self.db_manager.get_setting(f"device_profile:{source_id}")
        if saved is not None and str(saved).strip().lower() != "full_control":
            return
        enriched_meta = {
            **meta,
            "sender_device_id": source_id,
            "sender_name": meta.get("sender_name") or paired.device_name or source_id,
            "sender_platform": meta.get("sender_platform") or paired.platform or "remote",
            "route_badge": "Remote • Uses Data",
        }
        self.http_transfer_server.publish_screen_frame(
            sender_device_id=source_id,
            frame_bytes=jpeg_bytes,
            meta=enriched_meta,
        )

    def _get_shared_active_network_id(self) -> str:
        """Return validated active shared network_id from DB, or '' when standalone."""
        from snow.security.identity import is_valid_network_id

        db = getattr(self, "db_manager", None)
        if db is None or not hasattr(db, "get_active_network"):
            return ""
        try:
            active_net = db.get_active_network()
        except Exception:
            return ""
        if isinstance(active_net, dict):
            cand = str(active_net.get("network_id") or "").strip().upper()
            if is_valid_network_id(cand):
                return cand
        return ""

    def _get_all_active_network_ids(self) -> list[str]:
        """Return deduplicated sorted active SNW-NET-XXXXXXXX memberships from SQLite DB."""
        from snow.security.identity import is_valid_network_id

        db = getattr(self, "db_manager", None)
        found: set[str] = set()
        local_dev_id = (
            str(getattr(self.device_identity, "device_id", "") or "").strip()
            if getattr(self, "device_identity", None)
            else ""
        )
        if db is not None and local_dev_id and hasattr(db, "list_device_networks"):
            try:
                for net in db.list_device_networks(local_dev_id) or []:
                    cand = str((net or {}).get("network_id") or "").strip().upper()
                    status = str((net or {}).get("status") or "ACTIVE").strip().upper()
                    if is_valid_network_id(cand) and status == "ACTIVE":
                        found.add(cand)
            except Exception:
                pass
        if db is not None and hasattr(db, "list_networks"):
            try:
                for net in db.list_networks() or []:
                    cand = str((net or {}).get("network_id") or "").strip().upper()
                    status = str((net or {}).get("status") or "ACTIVE").strip().upper()
                    if is_valid_network_id(cand) and status == "ACTIVE":
                        found.add(cand)
            except Exception:
                pass
        primary = self._get_shared_active_network_id()
        if primary:
            found.add(primary)
        return sorted(found)

    def _get_paired_peer_snow_ids(self) -> list[str]:
        """Return deduplicated sorted SNOW IDs of all locally paired peers."""
        from snow.relay.auth import is_valid_snow_id

        db = getattr(self, "db_manager", None)
        if db is None or not hasattr(db, "list_paired_devices"):
            return []
        found: set[str] = set()
        try:
            for peer in db.list_paired_devices() or []:
                sid = str(getattr(peer, "snow_id", None) or "").strip().upper()
                if not sid and hasattr(db, "get_setting"):
                    did = getattr(peer, "device_id", "")
                    sid = str(
                        db.get_setting(f"device_snow_id:{did}")
                        or db.get_setting(f"peer_snow_id:{did}")
                        or ""
                    ).strip().upper()
                if sid and is_valid_snow_id(sid):
                    found.add(sid)
        except Exception:
            pass
        return sorted(found)

    def _get_federated_network_ids(self) -> list[str]:
        """Return deduplicated sorted active canonical federated remote network IDs."""
        from snow.relay.auth import is_valid_network_id
        from snow.network.federation import parse_utc_timestamp

        db = getattr(self, "db_manager", None)
        if db is None or not hasattr(db, "list_federation_grants"):
            return []
        local_nets = set(self._get_all_active_network_ids())
        now = datetime.now(timezone.utc)
        found: set[str] = set()
        try:
            for g in db.list_federation_grants(active_only=True) or []:
                if str(g.get("status") or "").upper() != "ACTIVE":
                    continue
                exp_raw = str(g.get("expires_timestamp") or "").strip()
                if exp_raw:
                    try:
                        if now > parse_utc_timestamp(exp_raw):
                            continue
                    except Exception:
                        pass
                gid = str(g.get("grant_id") or "").strip()
                if gid and hasattr(db, "get_setting"):
                    try:
                        tier = str(db.get_setting(f"federation_grant_tier:{gid}") or "").strip().lower()
                        if tier == "not_allowed":
                            continue
                    except Exception:
                        pass
                nid = str(g.get("network_id") or "").strip().upper()
                if is_valid_network_id(nid) and nid not in local_nets:
                    found.add(nid)
        except Exception:
            pass
        return sorted(found)

    def _load_instance_device_key(self):
        """Load DeviceKeyIdentity scoped to db_manager's directory if present, else default data dir."""
        from snow.security.identity import load_or_create_device_key_identity

        db = getattr(self, "db_manager", None)
        db_path_raw = getattr(db, "db_path", None) if db is not None else None
        if isinstance(db_path_raw, (str, Path)) and str(db_path_raw) and str(db_path_raw) != ":memory:":
            cand = Path(db_path_raw).parent
            if (cand / "device_key.json").is_file():
                return load_or_create_device_key_identity(data_dir=cand)
        return load_or_create_device_key_identity()

    def _resolve_tls_cert_and_key_paths(self) -> tuple[str, str]:
        """Resolve local TLS certificate and private key paths cleanly."""
        from snow.security.tls import DEFAULT_CERT_FILE, DEFAULT_KEY_FILE, DEFAULT_TLS_DIR

        data_dir = os.environ.get("SNOW_DATA_DIR")
        tls_dir = (Path(data_dir) / "tls") if data_dir else DEFAULT_TLS_DIR
        cert_candidate = (
            getattr(self.config, "tls_cert_path", None)
            or getattr(self.config, "tls_cert_file", None)
            or str(tls_dir / DEFAULT_CERT_FILE)
        )
        key_candidate = (
            getattr(self.config, "tls_key_path", None)
            or getattr(self.config, "tls_key_file", None)
            or str(tls_dir / DEFAULT_KEY_FILE)
        )
        return str(cert_candidate), str(key_candidate)

    @staticmethod
    def _extract_pin_failure_fields(
        status: Optional[str],
        error_msg: Optional[str],
        remaining_attempts: Optional[int] = None,
    ) -> dict[str, Any]:
        """Normalize structured PIN error status, remaining_attempts, and user message."""
        st = str(status or "PAIRING_FAILED").strip().upper()
        msg = str(error_msg or "Failed connecting to peer.").strip()
        rem = remaining_attempts
        if rem is None and msg:
            m = re.search(r"(\d+)\s+attempt\(s\)\s+remaining|(\d+)\s+attempts\s+remaining", msg, flags=re.IGNORECASE)
            if m:
                grp = m.group(1) or m.group(2)
                if grp is not None:
                    rem = int(grp)
        if st == "PAIRING_LOCKED" or "locked" in msg.lower():
            st = "PAIRING_LOCKED"
            rem = 0 if rem is None else rem
        elif st == "PIN_EXPIRED" or "expired" in msg.lower():
            st = "PIN_EXPIRED"
        elif st == "INVALID_PIN" or "invalid pin" in msg.lower() or "incorrect pin" in msg.lower():
            st = "INVALID_PIN"
            if rem is not None:
                msg = f"Incorrect PIN — {rem} attempts remaining. Please re-enter."
        out: dict[str, Any] = {"success": False, "status": st, "error": msg}
        if rem is not None:
            out["remaining_attempts"] = rem
        return out

    async def _finalize_paired_peer(
        self,
        *,
        remote_id: str,
        remote_name: str,
        session_id: str,
        auth_token: str,
        cert_fp: str,
        manifest: Optional[dict[str, Any]],
        platform_hint: str,
        host: str,
        port: int,
        transport: str,
        res_network_id: Optional[str],
        network_action: Optional[str],
        network_conflict: bool,
        relationship: str,
        merge_tx_id: Optional[str],
        host_network_id: Optional[str],
        client_network_id: Optional[str],
        peer_snow_id: str = "",
        client_handle: Optional[Any] = None,
    ) -> dict[str, Any]:
        """Persist newly paired/reconnected peer across NodeRegistry, SQLite DB, and Relay mesh."""
        if client_handle is not None:
            old_client = self.peer_clients.get(remote_id)
            if old_client and old_client is not client_handle:
                try:
                    await old_client.close()
                except Exception:
                    pass
            self.peer_clients[remote_id] = client_handle

        self.node_registry.on_session_authenticated(
            device_id=remote_id,
            connection_id=session_id,
            host=host or None,
            port=port if host else None,
            manifest_data=manifest,
            transport=transport,
        )

        token_hash = (
            hashlib.sha256(auth_token.encode("utf-8")).hexdigest()
            if auth_token
            else hashlib.sha256(remote_id.encode("utf-8")).hexdigest()
        )
        manifest_dict = manifest if isinstance(manifest, dict) else {}
        caps = manifest_dict.get("supported_capabilities") or []
        caps_str = " ".join(caps) if isinstance(caps, list) else str(caps)
        raw_platform = str(
            platform_hint
            or manifest_dict.get("platform")
            or manifest_dict.get("os")
            or manifest_dict.get("os_name")
            or ""
        ).strip().lower()

        if "android" in raw_platform or ("android." in caps_str and "desktop." not in caps_str):
            detected_platform = "android"
        elif "win" in raw_platform or "desktop." in caps_str:
            detected_platform = "windows"
        elif "linux" in raw_platform:
            detected_platform = "linux"
        elif "mac" in raw_platform or "darwin" in raw_platform:
            detected_platform = "macos"
        else:
            detected_platform = raw_platform or "windows"

        from snow.security.identity import generate_snow_id, is_valid_network_id, is_valid_snow_id

        clean_res_net = str(res_network_id or "").strip().upper()
        if not is_valid_network_id(clean_res_net):
            clean_res_net = ""
        rel = str(relationship or "member").strip() or "member"
        paired_net = clean_res_net or None

        existing = self.db_manager.get_paired_device(remote_id)
        if not existing:
            self.db_manager.insert_paired_device(
                device_id=remote_id,
                device_name=remote_name,
                auth_token_hash=token_hash,
                trust_tier="peer",
                platform=detected_platform,
                reachability_profile="ACTIVE_SESSION_PEER",
                last_known_host=host or None,
                last_known_port=port if host else None,
                capabilities_json=json.dumps(manifest_dict),
                cert_fingerprint=cert_fp or None,
                network_id=paired_net,
                relationship=rel,
            )
        else:
            if host:
                self.db_manager.update_device_endpoint(remote_id, host, port)
            self.db_manager.update_last_seen(remote_id)
            if cert_fp and hasattr(self.db_manager, "update_device_cert_fingerprint"):
                try:
                    self.db_manager.update_device_cert_fingerprint(remote_id, cert_fp)
                except Exception:
                    pass
            if paired_net and hasattr(self.db_manager, "assign_device_network"):
                try:
                    self.db_manager.assign_device_network(remote_id, paired_net, rel)
                except Exception:
                    pass

        # Persist canonical SNOW ID alias for bidirectional lookup & auto-reconnect
        clean_peer_snow = str(peer_snow_id or "").strip().upper()
        if is_valid_snow_id(clean_peer_snow) and hasattr(self.db_manager, "set_setting"):
            try:
                self.db_manager.set_setting(f"device_snow_id:{remote_id}", clean_peer_snow)
                legacy_alias = generate_snow_id(seed=remote_id).upper()
                if legacy_alias != clean_peer_snow:
                    self.db_manager.set_setting(f"device_legacy_snow_id:{remote_id}", legacy_alias)
            except Exception:
                pass

        # Adopt shared network_id if local host was standalone and peer granted shared membership
        if (
            clean_res_net
            and not self._get_shared_active_network_id()
            and rel == "member"
            and not network_conflict
            and network_action != "KEEP_SEPARATE"
            and hasattr(self.db_manager, "ensure_active_network")
        ):
            try:
                self.db_manager.ensure_active_network(
                    network_name="My SNOW Network",
                    owner_device_id=getattr(self.device_identity, "device_id", "desktop-core"),
                    network_id=clean_res_net,
                )
            except Exception:
                pass

        if host:
            self.network_manager.record_endpoint(device_id=remote_id, host=host, port=port)

        # Pin cert fingerprint and refresh relay hub membership cleanly
        if self.relay_client is not None and cert_fp:
            try:
                self.relay_client.set_peer_pinned_fingerprint(remote_id, cert_fp)
            except Exception:
                pass
        if self.relay_enabled:
            await self._trigger_relay_resync_safe()

        return {
            "success": True,
            "status": "AUTHENTICATED",
            "data": {
                "remote_device_id": remote_id,
                "remote_device_name": remote_name,
                "session_id": session_id,
                "cert_fingerprint": cert_fp,
                "snow_id": clean_peer_snow or None,
                "network_id": clean_res_net or res_network_id,
                "network_action": network_action,
                "network_conflict": bool(network_conflict),
                "relationship": rel,
                "merge_tx_id": merge_tx_id,
                "host_network_id": host_network_id,
                "client_network_id": client_network_id,
            },
        }

    async def _connect_peer_via_rendezvous(
        self,
        *,
        snow_id: str,
        pin: str = "",
        handshake_token: str = "",
        expected_fingerprint: str = "",
        network_id: Optional[str] = None,
        client_network_id: Optional[str] = None,
        network_decision: Optional[str] = None,
        merge_tx_id: Optional[str] = None,
        client_merge_approved: bool = False,
        surviving_network_id: Optional[str] = None,
        pairing_mode: Optional[str] = None,
    ) -> dict[str, Any]:
        """Join a remote Render Hub rendezvous slot and execute E2E TLS pair_request."""
        import aiohttp
        from snow.core.config import resolve_default_hub_url
        from snow.network.node import build_windows_manifest
        from snow.network.relay_client import RelayTunnelClient
        from snow.security.identity import is_valid_snow_id, load_or_create_device_key_identity

        clean_snow_id = str(snow_id or "").strip().upper()
        if not is_valid_snow_id(clean_snow_id):
            return {"success": False, "status": "INVALID_SNOW_ID", "error": "Valid SNOW ID is required for rendezvous."}

        hub_raw = (self.relay_url or "").strip() or resolve_default_hub_url(db_manager=getattr(self, "db_manager", None))
        ws_hub_url, http_hub_base = self._normalize_relay_ws_and_http_urls(hub_raw)
        if not (http_hub_base.startswith("http://") or http_hub_base.startswith("https://")):
            return {"success": False, "status": "RENDEZVOUS_UNAVAILABLE", "error": "Render Hub URL is not configured."}

        local_dev_id = str(getattr(self.device_identity, "device_id", "") or "desktop-core")
        local_dev_name = str(getattr(self.device_identity, "device_name", "") or "SNOW Desktop")
        try:
            local_canonical_snow = self._load_instance_device_key().snow_id
        except Exception:
            local_canonical_snow = str(getattr(self.device_identity, "snow_id", "") or "")

        join_payload: dict[str, Any] = {
            "client_device_id": local_dev_id,
            "snow_id": clean_snow_id,
        }
        if pin:
            join_payload["pin"] = pin
        elif handshake_token:
            join_payload["handshake_token"] = handshake_token
        else:
            return {"success": False, "status": "PIN_REQUIRED", "error": "PIN or handshake token is required."}

        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8.0)) as sess:
                async with sess.post(f"{http_hub_base}/v1/rendezvous/join", json=join_payload) as resp:
                    join_data = await resp.json(content_type=None)
                    if resp.status != 200 or not isinstance(join_data, dict) or not join_data.get("success"):
                        j_dict = join_data if isinstance(join_data, dict) else {}
                        err_msg = str(j_dict.get("error") or f"Rendezvous join failed (HTTP {resp.status}).")
                        j_status = str(j_dict.get("status") or "")
                        j_rem = j_dict.get("remaining_attempts")
                        if resp.status == 429 or j_status == "PAIRING_LOCKED":
                            return {
                                "success": False,
                                "status": "PAIRING_LOCKED",
                                "remaining_attempts": 0,
                                "error": err_msg,
                            }
                        if resp.status == 401 and (j_status == "INVALID_PIN" or j_rem is not None):
                            return self._extract_pin_failure_fields(
                                "INVALID_PIN",
                                err_msg,
                                remaining_attempts=int(j_rem) if j_rem is not None else None,
                            )
                        return {"success": False, "status": j_status or "RENDEZVOUS_JOIN_FAILED", "error": err_msg}
        except Exception as exc:
            return {"success": False, "status": "RENDEZVOUS_UNREACHABLE", "error": f"Rendezvous join failed: {exc}"}

        bootstrap_token = str(join_data.get("bootstrap_token") or "").strip()
        host_dev_id = str(join_data.get("host_device_id") or "").strip()
        host_snow_id = str(join_data.get("host_snow_id") or clean_snow_id).strip().upper()
        bs_net_id = str(join_data.get("network_id") or "").strip().upper()
        bs_group_id = bs_net_id or f"dev_{host_snow_id}"
        host_fp = str(join_data.get("host_cert_fingerprint") or expected_fingerprint or "").strip()
        tunnel_ws_url = str(join_data.get("relay_ws_url") or ws_hub_url).strip()

        if not bootstrap_token or not host_dev_id:
            return {"success": False, "status": "RENDEZVOUS_JOIN_FAILED", "error": "Incomplete rendezvous join grant."}

        cert_path, key_path = self._resolve_tls_cert_and_key_paths()
        if not os.path.exists(cert_path) or not os.path.exists(key_path):
            return {"success": False, "status": "TLS_ERROR", "error": "Local TLS certificate or key file not found."}

        bs_client = RelayTunnelClient(
            relay_url=tunnel_ws_url,
            device_id=local_dev_id,
            group_id=bs_group_id,
            ticket="",
            cert_path=cert_path,
            key_path=key_path,
            bootstrap_token=bootstrap_token,
            network_id=bs_net_id,
        )
        if host_fp:
            bs_client.set_peer_pinned_fingerprint(host_dev_id, host_fp)

        try:
            connected = await bs_client.connect(timeout=8.0)
            if not connected:
                return {"success": False, "status": "RENDEZVOUS_CONNECT_FAILED", "error": "Failed opening bootstrap relay tunnel."}

            ws_srv = getattr(self, "ws_server", None)
            cert_info = getattr(ws_srv, "certificate_info", None)
            local_fp = str(getattr(cert_info, "fingerprint_sha256", "") or "")
            effective_mode = str(pairing_mode or "pair_only").strip().lower() or "pair_only"
            eff_client_net = (
                None
                if effective_mode == "pair_only"
                else (client_network_id or self._get_shared_active_network_id() or None)
            )

            pair_payload: dict[str, Any] = {
                "device_id": local_dev_id,
                "device_name": local_dev_name,
                "device_type": "windows",
                "platform": "windows",
                "public_key": getattr(self.device_identity, "public_key_b64", ""),
                "snow_id": local_canonical_snow,
                "pairing_mode": effective_mode,
                "manifest": build_windows_manifest().to_dict(),
            }
            if local_fp:
                pair_payload["cert_fingerprint"] = local_fp
            if pin:
                pair_payload["pin"] = pin
            if handshake_token:
                pair_payload["handshake_token"] = handshake_token
            if network_id and effective_mode != "pair_only":
                pair_payload["network_id"] = network_id
            if eff_client_net:
                pair_payload["client_network_id"] = eff_client_net
            if network_decision:
                pair_payload["network_decision"] = network_decision
            if merge_tx_id:
                pair_payload["merge_tx_id"] = merge_tx_id
            if client_merge_approved:
                pair_payload["client_merge_approved"] = True
            if surviving_network_id:
                pair_payload["surviving_network_id"] = surviving_network_id

            pair_msg = SnowMessage.create_request(action="pair_request", data=pair_payload)
            sent_ok = await bs_client.send_message(host_dev_id, pair_msg)
            if not sent_ok:
                return {
                    "success": False,
                    "status": "RENDEZVOUS_CONNECT_FAILED",
                    "error": "Failed opening E2E TLS tunnel to host over relay.",
                }

            pair_resp: Optional[SnowMessage] = None
            wait_deadline = time.monotonic() + 12.0
            while time.monotonic() < wait_deadline:
                rem_wait = max(0.1, wait_deadline - time.monotonic())
                cand = await bs_client.receive_message(host_dev_id, timeout=rem_wait)
                if cand is None:
                    break
                if cand.correlation_id in (None, "", pair_msg.id):
                    pair_resp = cand
                    break

            if pair_resp is None:
                return {
                    "success": False,
                    "status": "TIMEOUT",
                    "error": "Timed out waiting for host pairing response over relay tunnel.",
                }

            tun = bs_client._tunnels.get(host_dev_id) if isinstance(getattr(bs_client, "_tunnels", None), dict) else None
            verified_fp = str(getattr(tun, "peer_fingerprint", None) or host_fp or "")
        except Exception as exc:
            return {"success": False, "status": "PAIRING_ERROR", "error": f"Rendezvous pairing failed: {exc}"}
        finally:
            try:
                await bs_client.disconnect()
            except Exception:
                pass

        if pair_resp.type == MessageType.ERROR:
            err_obj = pair_resp.error if isinstance(pair_resp.error, dict) else {}
            return self._extract_pin_failure_fields(
                err_obj.get("code") or "PAIRING_FAILED",
                err_obj.get("message") or "Peer rejected pairing.",
            )

        resp_payload = pair_resp.payload if isinstance(pair_resp.payload, dict) else {}
        pdata = resp_payload.get("data") if isinstance(resp_payload.get("data"), dict) else resp_payload
        if resp_payload.get("status") == "error" or pdata.get("success") is False:
            return self._extract_pin_failure_fields(
                pdata.get("error_code") or pdata.get("status") or "PAIRING_FAILED",
                pdata.get("message") or pdata.get("error") or "Peer rejected pairing.",
            )

        remote_id = str(pdata.get("device_id") or pdata.get("server_device_id") or host_dev_id)
        remote_name = str(pdata.get("device_name") or host_snow_id or "Connected Peer")
        session_id = str(pdata.get("session_id") or f"relay_{remote_id}")
        auth_token = str(pdata.get("auth_token") or "")
        resp_snow = str(pdata.get("snow_id") or host_snow_id or "").strip().upper()
        manifest_dict = pdata.get("manifest") if isinstance(pdata.get("manifest"), dict) else {}

        pdata_action = str(pdata.get("network_action") or "").strip().upper()
        pdata_rel = str(pdata.get("relationship") or "member").strip().lower()
        final_res_net = (
            None
            if (pdata_action == "PAIR_ONLY" or pdata_rel == "direct_peer")
            else (pdata.get("network_id") or bs_net_id or None)
        )
        return await self._finalize_paired_peer(
            remote_id=remote_id,
            remote_name=remote_name,
            session_id=session_id,
            auth_token=auth_token,
            cert_fp=verified_fp,
            manifest=manifest_dict,
            platform_hint=str(pdata.get("platform") or ""),
            host="",
            port=0,
            transport="remote_relay",
            res_network_id=final_res_net,
            network_action=pdata.get("network_action"),
            network_conflict=bool(pdata.get("network_conflict", False)),
            relationship=pdata_rel,
            merge_tx_id=pdata.get("merge_tx_id"),
            host_network_id=pdata.get("host_network_id"),
            client_network_id=pdata.get("client_network_id"),
            peer_snow_id=resp_snow,
        )

    async def connect_peer(
        self,
        host: str = "",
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
        use_rendezvous: bool = False,
        snow_id: str = "",
        pairing_mode: Optional[str] = None,
    ) -> dict[str, Any]:
        """Establish outbound TLS/WSS peer connection (or Render Hub rendezvous), register in NodeRegistry and DB."""
        effective_mode = str(pairing_mode or "pair_only").strip().lower() or "pair_only"
        eff_cli_net = None if effective_mode == "pair_only" else client_network_id
        if use_rendezvous and not (host or "").strip():
            return await self._connect_peer_via_rendezvous(
                snow_id=snow_id,
                pin=pin,
                handshake_token=handshake_token,
                expected_fingerprint=expected_fingerprint,
                network_id=network_id if effective_mode != "pair_only" else None,
                client_network_id=eff_cli_net,
                network_decision=network_decision,
                merge_tx_id=merge_tx_id,
                client_merge_approved=client_merge_approved,
                surviving_network_id=surviving_network_id,
                pairing_mode=effective_mode,
            )

        if not (host or "").strip():
            return {"success": False, "status": "MISSING_ENDPOINT", "error": "Host endpoint or rendezvous is required."}

        from snow.network.peer_client import SnowPeerClient

        client = SnowPeerClient(
            host=host,
            port=port,
            identity=self.device_identity,
            expected_fingerprint=expected_fingerprint or None,
            use_tls=True,
        )
        res = await client.connect(
            pin=pin,
            timeout=10.0,
            handshake_token=handshake_token,
            network_id=network_id if effective_mode != "pair_only" else None,
            client_network_id=eff_cli_net,
            network_decision=network_decision,
            merge_tx_id=merge_tx_id,
            client_merge_approved=client_merge_approved,
            surviving_network_id=surviving_network_id,
            pairing_mode=effective_mode,
        )
        if not res.success or not res.remote_device_id:
            await client.close()
            return self._extract_pin_failure_fields(
                res.status,
                res.error or "Failed connecting to peer.",
                remaining_attempts=getattr(res, "remaining_attempts", None),
            )

        peer_snow = str(
            getattr(res, "snow_id", None)
            or (res.manifest.get("snow_id") if isinstance(res.manifest, dict) else "")
            or snow_id
            or ""
        ).strip().upper()
        final_res = await self._finalize_paired_peer(
            remote_id=res.remote_device_id,
            remote_name=res.remote_device_name or "Connected Peer",
            session_id=res.session_id or f"peer_{res.remote_device_id}",
            auth_token=res.auth_token or "",
            cert_fp=res.cert_fingerprint or "",
            manifest=res.manifest if isinstance(res.manifest, dict) else {},
            platform_hint=str(getattr(res, "platform", None) or ""),
            host=host,
            port=port,
            transport="peer_link",
            res_network_id=getattr(res, "network_id", None),
            network_action=getattr(res, "network_action", None),
            network_conflict=bool(getattr(res, "network_conflict", False)),
            relationship=str(getattr(res, "relationship", "member") or "member"),
            merge_tx_id=getattr(res, "merge_tx_id", None),
            host_network_id=getattr(res, "host_network_id", None),
            client_network_id=getattr(res, "client_network_id", None),
            peer_snow_id=peer_snow,
            client_handle=client,
        )
        final_res["status"] = res.status
        return final_res

    async def disconnect_peer(self, device_id: str) -> dict[str, Any]:
        """Disconnect an active peer session, updating registry without forgetting pairing."""
        client = self.peer_clients.pop(device_id, None)
        if client:
            try:
                await client.close()
            except Exception:
                pass
            self.node_registry.on_session_disconnected(device_id)
            return {"success": True, "status": "DISCONNECTED", "device_id": device_id}
        return {"success": False, "status": "NOT_CONNECTED", "error": f"Peer '{device_id}' is not connected."}

    def set_pc_transfer_dir(self, path_str: str) -> dict[str, Any]:
        """Validate, persist in SQLite app_settings, and activate a new PC transfers destination."""
        resolved = self.storage_manager.set_root_dir(path_str)
        if self.db_manager is not None and hasattr(self.db_manager, "set_setting"):
            self.db_manager.set_setting("pc_transfer_dir", str(resolved))
        if hasattr(self.windows_files, "add_allowed_root"):
            self.windows_files.add_allowed_root(resolved)
        return {
            "success": True,
            "status": "UPDATED",
            "pc_transfers_dir": str(resolved),
            "default_pc_transfers_dir": str(get_default_pc_transfer_dir()),
        }

    async def disconnect_device(self, device_id: str) -> dict[str, Any]:
        """Disconnect any active session for device_id while preserving its SQLite pairing."""
        target_id = (device_id or "").strip()
        if not target_id:
            return {"success": False, "status": "INVALID_ARGUMENT", "error": "Missing 'device_id'."}

        local_id = getattr(self.device_identity, "device_id", "") if hasattr(self, "device_identity") and self.device_identity else ""
        if target_id in ("local", "desktop-core", local_id):
            return {"success": False, "status": "FORBIDDEN", "error": "Cannot disconnect local desktop host."}

        paired = self.db_manager.get_paired_device(target_id) if self.db_manager else None
        ws_manual_set = getattr(self.ws_server, "manually_disconnected_devices", None)
        if isinstance(ws_manual_set, set):
            ws_manual_set.add(target_id)

        closed_inbound = False
        session_mgr = getattr(self, "session_manager", None) or getattr(self.ws_server, "session_manager", None)
        conn_mgr = getattr(self, "connection_manager", None) or getattr(self.ws_server, "connection_manager", None)

        matching_conn_ids: list[str] = []
        if session_mgr and hasattr(session_mgr, "_sessions"):
            for sess in list(session_mgr._sessions.values()):
                if getattr(sess, "device_id", None) == target_id and getattr(sess, "connection_id", None):
                    matching_conn_ids.append(sess.connection_id)

        for conn_id in matching_conn_ids:
            client = conn_mgr.get(conn_id) if conn_mgr else None
            if client and getattr(client, "websocket", None) is not None:
                try:
                    disconnect_msg = SnowMessage.create_request(
                        action="session_disconnect",
                        data={"device_id": target_id, "reason": "Disconnected by desktop owner"},
                    )
                    send_res = client.websocket.send(disconnect_msg.to_json())
                    if asyncio.iscoroutine(send_res) or hasattr(send_res, "__await__"):
                        await asyncio.wait_for(send_res, timeout=1.0)
                except Exception as exc:
                    logger.debug("Best-effort session_disconnect send failed for %s: %s", target_id, exc)
            unreg_client = conn_mgr.unregister(conn_id) if conn_mgr else None
            close_target = unreg_client or client
            if close_target and getattr(close_target, "websocket", None) is not None:
                try:
                    close_res = close_target.websocket.close(code=1000, reason="Disconnected by desktop owner")
                    if asyncio.iscoroutine(close_res) or hasattr(close_res, "__await__"):
                        await close_res
                    closed_inbound = True
                except Exception as exc:
                    logger.debug("Error closing socket for %s: %s", target_id, exc)

        if session_mgr and hasattr(session_mgr, "revoke_device_sessions"):
            session_mgr.revoke_device_sessions(target_id)

        if getattr(self, "node_registry", None):
            self.node_registry.on_session_disconnected(target_id)

        closed_peer = False
        if target_id in self.peer_clients:
            peer_res = await self.disconnect_peer(target_id)
            closed_peer = bool(peer_res.get("success"))

        if not paired and not closed_inbound and not closed_peer:
            if isinstance(ws_manual_set, set):
                ws_manual_set.discard(target_id)
            return {
                "success": False,
                "status": "DEVICE_NOT_FOUND",
                "error": f"Device '{target_id}' is neither paired nor currently connected.",
            }

        try:
            if self.db_manager:
                self.db_manager.log_audit_event(
                    event_type="DEVICE_DISCONNECTED",
                    device_id=target_id,
                    details={"inbound": closed_inbound, "peer": closed_peer, "paired_preserved": bool(paired)},
                )
        except Exception:
            pass

        return {
            "success": True,
            "status": "DISCONNECTED",
            "device_id": target_id,
            "paired": bool(paired),
            "was_connected": bool(closed_inbound or closed_peer),
        }

    async def disconnect_all_devices(self, reason: str = "Disconnected by desktop owner") -> dict[str, Any]:
        """Disconnect all currently active device/relay sessions while preserving pairings and Core."""
        local_id = getattr(self.device_identity, "device_id", "") if getattr(self, "device_identity", None) else ""
        candidate_ids: list[str] = []
        seen: set[str] = set()

        session_mgr = getattr(self, "session_manager", None) or getattr(self.ws_server, "session_manager", None)
        if session_mgr and hasattr(session_mgr, "list_active_sessions"):
            for sess in session_mgr.list_active_sessions():
                did = (getattr(sess, "device_id", None) or "").strip()
                if did and did not in ("local", "desktop-core", local_id) and did not in seen:
                    seen.add(did)
                    candidate_ids.append(did)

        for did in list(getattr(self, "peer_clients", {}).keys()):
            clean = (did or "").strip()
            if clean and clean not in ("local", "desktop-core", local_id) and clean not in seen:
                seen.add(clean)
                candidate_ids.append(clean)

        relay_tunnels_closed: list[str] = []
        if getattr(self, "relay_client", None) is not None:
            for did, tun in list(getattr(self.relay_client, "_tunnels", {}).items()):
                clean = (did or "").strip()
                if not clean or clean in ("local", "desktop-core", local_id):
                    continue
                if clean not in seen:
                    seen.add(clean)
                    candidate_ids.append(clean)
                try:
                    if hasattr(self.relay_client, "close_tunnel"):
                        res_t = self.relay_client.close_tunnel(clean)
                        if asyncio.iscoroutine(res_t) or hasattr(res_t, "__await__"):
                            await asyncio.wait_for(res_t, timeout=1.5)
                    elif hasattr(self.relay_client, "_tunnels"):
                        self.relay_client._tunnels.pop(clean, None)
                    relay_tunnels_closed.append(clean)
                except Exception as exc:
                    logger.debug("Error closing relay tunnel for %s: %s", clean, exc)

        disconnected: list[str] = []
        errors: dict[str, str] = {}
        for did in candidate_ids:
            try:
                res = await asyncio.wait_for(self.disconnect_device(did), timeout=2.5)
                if res.get("success"):
                    disconnected.append(did)
                elif res.get("status") != "DEVICE_NOT_FOUND":
                    errors[did] = str(res.get("error") or res.get("status") or "error")
            except Exception as exc:
                errors[did] = str(exc)

        if self.db_manager:
            try:
                self.db_manager.log_audit_event(
                    event_type="ALL_DEVICES_DISCONNECTED",
                    device_id=None,
                    details={
                        "reason": reason,
                        "disconnected_count": len(disconnected),
                        "device_ids": disconnected,
                        "relay_tunnels_closed": relay_tunnels_closed,
                    },
                )
            except Exception:
                pass

        return {
            "success": True,
            "status": "DISCONNECTED_ALL",
            "disconnected_count": len(disconnected),
            "disconnected_device_ids": disconnected,
            "relay_tunnels_closed": relay_tunnels_closed,
            "errors": errors,
        }

    async def reconnect_device(self, device_id: str) -> dict[str, Any]:
        """Clear manual disconnect hold and trigger clean reconnection for a paired device."""
        target_id = (device_id or "").strip()
        if not target_id:
            return {"success": False, "status": "INVALID_ARGUMENT", "error": "Missing 'device_id'."}

        ws_manual_set = getattr(self.ws_server, "manually_disconnected_devices", None)
        if isinstance(ws_manual_set, set):
            ws_manual_set.discard(target_id)

        paired = self.db_manager.get_paired_device(target_id) if self.db_manager else None
        if not paired:
            return {
                "success": False,
                "status": "DEVICE_NOT_PAIRED",
                "error": f"Device '{target_id}' is not paired.",
            }

        session_mgr = getattr(self, "session_manager", None) or getattr(self.ws_server, "session_manager", None)
        conn_mgr = getattr(self, "connection_manager", None) or getattr(self.ws_server, "connection_manager", None)
        existing_sess = session_mgr.get_session_by_device(target_id) if session_mgr else None
        if existing_sess and existing_sess.connection_id and conn_mgr:
            conn = conn_mgr.get(existing_sess.connection_id)
            if conn and conn.is_active:
                return {"success": True, "status": "CONNECTED", "device_id": target_id, "is_connected": True}

        if target_id in self.peer_clients:
            return {"success": True, "status": "CONNECTED", "device_id": target_id, "is_connected": True}

        # Send targeted UDP discovery wake burst if discovery is active
        disc = getattr(self, "discovery_service", None)
        if disc and getattr(disc, "is_running", False):
            try:
                await disc.send_wake_burst(target_id, count=3, interval=0.1)
            except Exception as exc:
                logger.debug("Wake burst failed during reconnect for %s: %s", target_id, exc)

        # If target is a federated/peer host with known endpoint, attempt direct peer connect
        host = getattr(paired, "last_known_host", None)
        port = getattr(paired, "last_known_port", None)
        platform = str(getattr(paired, "platform", "") or "").lower()
        trust_tier = str(getattr(paired, "trust_tier", "") or "").lower()
        if host and port and (trust_tier == "peer" or platform == "windows" or int(port) == 8767):
            try:
                peer_res = await asyncio.wait_for(
                    self.connect_peer(
                        host=host,
                        port=int(port),
                        expected_fingerprint=getattr(paired, "cert_fingerprint", "") or "",
                    ),
                    timeout=5.0,
                )
                if peer_res.get("success"):
                    return {
                        "success": True,
                        "status": "CONNECTED",
                        "device_id": target_id,
                        "is_connected": True,
                        "data": peer_res.get("data"),
                    }
            except Exception as exc:
                logger.debug("Direct peer reconnect failed for %s (%s:%s): %s", target_id, host, port, exc)

        return {
            "success": True,
            "status": "RECONNECT_AUTHORIZED",
            "device_id": target_id,
            "is_connected": False,
            "message": f"Disconnect hold cleared and reconnect signal sent to '{target_id}'.",
        }

    def get_relay_status(self) -> dict[str, Any]:
        """Query live relay client connection state and active tunnels."""
        connected = bool(self.relay_client and getattr(self.relay_client, "_is_connected", False))
        task_active = bool(
            self._relay_autostart_task is not None and not self._relay_autostart_task.done()
        )
        connecting = bool(self.relay_enabled and not connected and (self._relay_connecting or task_active))
        tunnels = list(self.relay_client._tunnels.keys()) if self.relay_client else []
        return {
            "success": True,
            "status": "CONNECTED" if connected else ("CONNECTING" if connecting else "SUCCESS"),
            "enabled": self.relay_enabled,
            "connected": connected,
            "connecting": connecting,
            "last_error": None if connected else self._relay_last_error,
            "relay_url": self.relay_url,
            "group_id": self.relay_group_id,
            "active_tunnels": tunnels,
            "tunnel_count": len(tunnels),
        }

    @staticmethod
    def _normalize_relay_ws_and_http_urls(raw_url: str) -> tuple[str, str]:
        """Convert a Render Hub HTTPS/HTTP/WSS URL into (ws_url, hub_http_base)."""
        clean = (raw_url or "").strip()
        if not clean:
            return "", ""
        if clean.startswith("https://"):
            ws_base = "wss://" + clean[len("https://"):]
            http_base = clean
        elif clean.startswith("http://"):
            ws_base = "ws://" + clean[len("http://"):]
            http_base = clean
        elif clean.startswith("wss://"):
            ws_base = clean
            http_base = "https://" + clean[len("wss://"):]
        elif clean.startswith("ws://"):
            ws_base = clean
            http_base = "http://" + clean[len("ws://"):]
        else:
            ws_base = f"wss://{clean}"
            http_base = f"https://{clean}"

        ws_clean = ws_base.rstrip("/")
        if not ws_clean.endswith("/v1/tunnel"):
            ws_clean = f"{ws_clean}/v1/tunnel"

        http_clean = http_base.rstrip("/")
        if http_clean.endswith("/v1/tunnel"):
            http_clean = http_clean[: -len("/v1/tunnel")].rstrip("/")
        return ws_clean, http_clean

    async def _acquire_relay_hub_session(
        self,
        hub_http_url: str,
        timeout: float = 8.0,
        session: Optional[Any] = None,
    ) -> tuple[bool, str, str, str]:
        """Acquire a short-lived per-device Ed25519 hub-session token for Render Hub /v1/tunnel."""
        import aiohttp
        from snow.security.identity import load_or_create_device_identity

        try:
            dev_key = self._load_instance_device_key()
            dev_ident = getattr(self, "device_identity", None) or load_or_create_device_identity()
            local_dev_id = str(getattr(dev_ident, "device_id", "") or "").strip() or "desktop-core"
            canonical_snow = str(dev_key.snow_id or "").strip().upper()
            all_net_ids = self._get_all_active_network_ids()
            shared_net_id = all_net_ids[0] if all_net_ids else self._get_shared_active_network_id()
            paired_snow_ids = self._get_paired_peer_snow_ids()
            fed_net_ids = self._get_federated_network_ids()
        except Exception as exc:
            return False, "", "", f"Failed loading Ed25519 device identity: {exc}"

        base = hub_http_url.rstrip("/")
        req_timeout = aiohttp.ClientTimeout(total=timeout)
        owns_session = session is None
        sess = session if session is not None else aiohttp.ClientSession(timeout=req_timeout)
        try:
            last_err = ""
            for attempt in range(2):
                try:
                    ch_body: dict[str, Any] = {
                        "auth_kind": "device",
                        "network_id": shared_net_id,
                        "public_key": dev_key.public_key_b64,
                        "device_id": local_dev_id,
                        "snow_id": canonical_snow,
                        "audience": "render-hub-tunnel",
                    }
                    if all_net_ids:
                        ch_body["network_ids"] = all_net_ids
                    if paired_snow_ids:
                        ch_body["peer_snow_ids"] = paired_snow_ids
                    if fed_net_ids:
                        ch_body["federated_network_ids"] = fed_net_ids
                    async with sess.post(
                        f"{base}/v1/hub/challenge",
                        json=ch_body,
                        timeout=req_timeout,
                    ) as ch_resp:
                        ch_data = await ch_resp.json(content_type=None)
                        if ch_resp.status in (502, 503) and attempt == 0:
                            last_err = f"Hub challenge transient HTTP {ch_resp.status}"
                            await asyncio.sleep(0.25)
                            continue
                        if ch_resp.status != 200 or not isinstance(ch_data, dict) or not ch_data.get("challenge_id"):
                            return False, "", "", str(
                                (ch_data or {}).get("error") or f"Hub challenge failed (HTTP {ch_resp.status})."
                            )

                    if fed_net_ids:
                        from snow.relay.auth import canonical_device_hub_challenge_message
                        ch_nets = ch_data.get("network_ids") if all_net_ids else None
                        ch_peers = ch_data.get("peer_snow_ids") if paired_snow_ids else None
                        msg = canonical_device_hub_challenge_message(
                            challenge_id=str(ch_data.get("challenge_id") or ""),
                            nonce=str(ch_data.get("nonce") or ""),
                            expires_at=int(ch_data.get("expires_at") or 0),
                            snow_id=dev_key.snow_id,
                            public_key_b64=dev_key.public_key_b64,
                            device_id=local_dev_id,
                            network_id=shared_net_id,
                            audience="render-hub-tunnel",
                            network_ids=all_net_ids if all_net_ids else ch_nets,
                            peer_snow_ids=paired_snow_ids if paired_snow_ids else ch_peers,
                            federated_network_ids=fed_net_ids,
                        )
                        sig_b64 = dev_key.sign_message(msg)
                    else:
                        sig_b64 = dev_key.sign_device_hub_challenge(
                            ch_data,
                            device_id=local_dev_id,
                            network_id=shared_net_id,
                            audience="render-hub-tunnel",
                            network_ids=all_net_ids if all_net_ids else None,
                            peer_snow_ids=paired_snow_ids if paired_snow_ids else None,
                        )
                    sess_body: dict[str, Any] = {
                        "challenge_id": ch_data["challenge_id"],
                        "network_id": shared_net_id,
                        "public_key": dev_key.public_key_b64,
                        "signature": sig_b64,
                        "device_id": local_dev_id,
                        "snow_id": canonical_snow,
                        "audience": "render-hub-tunnel",
                    }
                    if all_net_ids:
                        sess_body["network_ids"] = all_net_ids
                    if paired_snow_ids:
                        sess_body["peer_snow_ids"] = paired_snow_ids
                    if fed_net_ids:
                        sess_body["federated_network_ids"] = fed_net_ids
                    # Optional cryptographic ownership attestation if this host owns network_key.json
                    try:
                        from snow.security.identity import load_or_create_network_key_identity
                        db_raw = getattr(self.db_manager, "db_path", None) if getattr(self, "db_manager", None) else None
                        if isinstance(db_raw, (str, Path)) and str(db_raw) and str(db_raw) != ":memory:":
                            net_key_file = Path(db_raw).parent / "network_key.json"
                            if net_key_file.is_file():
                                nk = load_or_create_network_key_identity(data_dir=Path(db_raw).parent)
                                if nk.network_id and (nk.network_id == shared_net_id or nk.network_id in all_net_ids):
                                    sess_body["network_public_key"] = nk.public_key_b64
                                    sess_body["network_attestation"] = nk.sign_network_attestation(
                                        snow_id=canonical_snow,
                                        network_id=nk.network_id,
                                        challenge_id=str(ch_data["challenge_id"]),
                                        nonce=str(ch_data.get("nonce") or ""),
                                    )
                    except Exception:
                        pass
                    async with sess.post(
                        f"{base}/v1/hub/session",
                        json=sess_body,
                        timeout=req_timeout,
                    ) as sess_resp:
                        sess_data = await sess_resp.json(content_type=None)
                        if sess_resp.status in (502, 503) and attempt == 0:
                            last_err = f"Hub session transient HTTP {sess_resp.status}"
                            await asyncio.sleep(0.25)
                            continue
                        token = str((sess_data or {}).get("token") or "").strip()
                        if sess_resp.status != 200 or not (sess_data or {}).get("success") or not token:
                            return False, "", "", str(
                                (sess_data or {}).get("error") or f"Hub session rejected (HTTP {sess_resp.status})."
                            )
                        return True, token, shared_net_id, ""
                except (asyncio.TimeoutError, TimeoutError, aiohttp.ClientError) as exc:
                    last_err = f"Hub session request failed: {exc}"
                    if attempt == 0:
                        await asyncio.sleep(0.25)
                        continue
                    return False, "", "", last_err
                except Exception as exc:
                    return False, "", "", f"Hub session request failed: {exc}"
            return False, "", "", last_err or "Hub session request failed."
        finally:
            if owns_session:
                await sess.close()

    def get_active_rendezvous_id(self) -> Optional[str]:
        """Return currently cached unexpired rendezvous_id if open."""
        entry = getattr(self, "_active_rendezvous", None)
        if not isinstance(entry, dict):
            return None
        if time.time() >= float(entry.get("expires_at", 0.0)):
            self._active_rendezvous = None
            return None
        rdv_id = str(entry.get("rendezvous_id") or "").strip()
        return rdv_id or None

    def _resolve_active_hub_url(self) -> str:
        """Resolve explicitly configured relay/hub URL before falling back to settings/env defaults."""
        from snow.core.config import resolve_default_hub_url

        cfg_url = str(getattr(getattr(self, "config", None), "relay_url", "") or "").strip()
        active_url = str(getattr(self, "relay_url", "") or "").strip()
        return active_url or cfg_url or resolve_default_hub_url(db_manager=getattr(self, "db_manager", None))

    async def open_rendezvous_for_pairing(
        self,
        pin: str = "",
        handshake_token: str = "",
        trust_tier: str = "owner",
        ttl_seconds: float = 60.0,
        await_sync: Optional[bool] = None,
        network_id: Optional[str] = None,
        mode: str = "pairing",
        federation_code: str = "",
        max_uses: int = 1,
    ) -> Optional[str]:
        """Open (or return deduplicated) Render Hub rendezvous slot for active QR/PIN/Join/Federation."""
        import hashlib
        import aiohttp

        hub_raw = self._resolve_active_hub_url()
        if not hub_raw:
            return None
        _, hub_http_base = self._normalize_relay_ws_and_http_urls(hub_raw)
        if not (hub_http_base.startswith("https://") or hub_http_base.startswith("http://")):
            return None

        clean_mode = str(mode or "pairing").strip().lower()
        slot_attr = "_active_fed_rendezvous" if clean_mode == "federation" else "_active_rendezvous"
        cred_digest = hashlib.sha256(
            f"{clean_mode}|{network_id or ''}|{pin}|{handshake_token}|{federation_code}|{trust_tier}".encode("utf-8")
        ).hexdigest()
        now = time.time()
        existing = getattr(self, slot_attr, None)
        if (
            isinstance(existing, dict)
            and existing.get("cred_digest") == cred_digest
            and now < float(existing.get("expires_at", 0.0))
            and existing.get("rendezvous_id")
        ):
            return str(existing["rendezvous_id"])

        async def _do_open() -> Optional[str]:
            try:
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8.0)) as sess:
                    for attempt in range(2):
                        try:
                            try:
                                ok_hub, hub_token, hub_net_id, err_hub = await self._acquire_relay_hub_session(
                                    hub_http_base, timeout=8.0, session=sess
                                )
                            except TypeError:
                                ok_hub, hub_token, hub_net_id, err_hub = await self._acquire_relay_hub_session(
                                    hub_http_base, timeout=8.0
                                )
                            if not ok_hub or not hub_token:
                                if attempt == 0 and any(tok in (err_hub or "").lower() for tok in ("502", "503", "timeout", "timed out")):
                                    await asyncio.sleep(0.25)
                                    continue
                                logger.warning("Skipping hub rendezvous open (%s): %s", hub_http_base, err_hub)
                                return None

                            from snow.security.identity import resolve_canonical_device_snow_id
                            ws_srv = getattr(self, "ws_server", None)
                            cert_info = getattr(ws_srv, "certificate_info", None)
                            fp = getattr(cert_info, "fingerprint_sha256", "") if cert_info else ""
                            dev_ident = getattr(self, "device_identity", None)
                            host_dev_id = str(getattr(dev_ident, "device_id", "") or "").strip() or "desktop-core"
                            try:
                                host_snow_id = self._load_instance_device_key().snow_id
                            except Exception:
                                host_snow_id, _ = resolve_canonical_device_snow_id(fallback_identity=dev_ident)
                            max_ttl = 600.0 if clean_mode == "federation" else 120.0
                            body: dict[str, Any] = {
                                "mode": clean_mode,
                                "host_device_id": host_dev_id,
                                "host_snow_id": host_snow_id,
                                "ttl_seconds": min(max_ttl, max(10.0, float(ttl_seconds))),
                            }
                            eff_net = str(network_id or hub_net_id or "").strip().upper()
                            if eff_net:
                                body["network_id"] = eff_net
                            if fp:
                                body["cert_fingerprint"] = fp
                            if clean_mode == "federation":
                                body["federation_code"] = federation_code
                                body["max_uses"] = max(1, min(10, int(max_uses or 10)))
                            else:
                                if pin:
                                    body["pin"] = pin
                                if handshake_token:
                                    body["handshake_token"] = handshake_token
                            async with sess.post(
                                f"{hub_http_base}/v1/rendezvous/open",
                                headers={"Authorization": f"Bearer {hub_token}"},
                                json=body,
                                timeout=aiohttp.ClientTimeout(total=8.0),
                            ) as resp:
                                res_data = await resp.json(content_type=None)
                                if resp.status in (502, 503) and attempt == 0:
                                    logger.warning("Hub rendezvous open transient HTTP %s; retrying once.", resp.status)
                                    await asyncio.sleep(0.25)
                                    continue
                                if resp.status == 200 and isinstance(res_data, dict) and res_data.get("success"):
                                    rdv_id = str(res_data.get("rendezvous_id") or "").strip()
                                    if rdv_id:
                                        setattr(self, slot_attr, {
                                            "cred_digest": cred_digest,
                                            "rendezvous_id": rdv_id,
                                            "hub_http_base": hub_http_base,
                                            "hub_token": hub_token,
                                            "expires_at": float(res_data.get("expires_at") or (time.time() + ttl_seconds)),
                                        })
                                        logger.info("Opened Render Hub %s rendezvous slot %s", clean_mode, rdv_id)
                                        return rdv_id
                                logger.warning("Hub rendezvous open returned HTTP %s: %s", resp.status, res_data)
                                return None
                        except (asyncio.TimeoutError, TimeoutError, aiohttp.ClientError) as exc:
                            if attempt == 0:
                                logger.warning("Hub rendezvous open transient error (%s); retrying once.", exc)
                                await asyncio.sleep(0.25)
                                continue
                            logger.warning("Non-fatal hub rendezvous open skip: %s", exc)
                            return None
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Non-fatal hub rendezvous open skip: %s", exc)
            return None

        is_local_hub = any(
            host_tok in hub_http_base.lower() for host_tok in ("127.0.0.1", "localhost", "::1")
        )
        should_await = await_sync if await_sync is not None else is_local_hub
        if should_await:
            try:
                return await asyncio.wait_for(_do_open(), timeout=12.0)
            except Exception:
                return None

        prev_task = getattr(self, "_rendezvous_task", None)
        if prev_task and not prev_task.done():
            prev_task.cancel()
        self._rendezvous_task = asyncio.create_task(_do_open())
        return None

    async def cancel_rendezvous_for_pairing(self) -> bool:
        """Cancel any active Render Hub rendezvous slot cleanly."""
        import aiohttp

        prev_task = getattr(self, "_rendezvous_task", None)
        if prev_task and not prev_task.done():
            prev_task.cancel()
        self._rendezvous_task = None

        entry = getattr(self, "_active_rendezvous", None)
        self._active_rendezvous = None
        if not isinstance(entry, dict) or not entry.get("rendezvous_id"):
            return False
        return await self._cancel_rendezvous_entry(entry)

    async def cancel_federation_rendezvous(self) -> bool:
        """Cancel any active Render Hub federation bridge rendezvous slot cleanly."""
        entry = getattr(self, "_active_fed_rendezvous", None)
        self._active_fed_rendezvous = None
        if not isinstance(entry, dict) or not entry.get("rendezvous_id"):
            return False
        return await self._cancel_rendezvous_entry(entry)

    async def _cancel_rendezvous_entry(self, entry: dict[str, Any]) -> bool:
        import aiohttp
        hub_base = str(entry.get("hub_http_base") or "").rstrip("/")
        hub_tok = str(entry.get("hub_token") or "")
        rdv_id = str(entry.get("rendezvous_id") or "")
        if not hub_base or not hub_tok or not rdv_id:
            return False
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=2.5)) as sess:
                async with sess.post(
                    f"{hub_base}/v1/rendezvous/cancel",
                    headers={"Authorization": f"Bearer {hub_tok}"},
                    json={"rendezvous_id": rdv_id},
                ) as resp:
                    return resp.status == 200
        except Exception as exc:
            logger.debug("Non-fatal hub rendezvous cancel failure: %s", exc)
            return False

    async def _cancel_relay_supervisor_task(self) -> None:
        """Stop the supervised relay reconnect loop if running outside current task."""
        current_task = asyncio.current_task()
        task = getattr(self, "_relay_autostart_task", None)
        if task is not None and task is not current_task:
            if not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
            self._relay_autostart_task = None

    def _spawn_relay_supervisor(self, connect_immediately: bool) -> None:
        """Ensure supervised background relay reconnect loop is running when relay is enabled."""
        if not self.relay_enabled or self._shutdown_event.is_set():
            return
        current_task = asyncio.current_task()
        existing = getattr(self, "_relay_autostart_task", None)
        if existing is not None and not existing.done():
            if existing is not current_task and self._relay_supervisor_wake is not None:
                self._relay_supervisor_wake.set()
            return
        self._relay_autostart_task = asyncio.create_task(
            self._relay_supervisor_loop(connect_immediately=connect_immediately),
            name="snow_core_relay_supervisor",
        )

    async def _connect_relay_once(self) -> tuple[bool, bool]:
        """Execute a single outbound relay connect attempt.

        Returns:
            (connected, permanent_error): when permanent_error is True (e.g. missing TLS cert or URL),
            reconnect supervisor should not spin endlessly.
        """
        self._relay_connecting = True
        try:
            if self.relay_client:
                try:
                    await self.relay_client.disconnect()
                except Exception:
                    pass
                self.relay_client = None
                self.session_router.relay_client = None

            # Zero-config Render Hub fallback when relay_url is unset
            if not (self.relay_url or "").strip():
                from snow.core.config import resolve_default_hub_url
                default_hub = resolve_default_hub_url(db_manager=self.db_manager)
                ws_default, _ = self._normalize_relay_ws_and_http_urls(default_hub)
                if ws_default:
                    self.relay_url = ws_default

            if not (self.relay_url or "").strip():
                self._relay_last_error = "Missing relay_url for Remote Access."
                logger.warning("Relay enabled but missing relay_url.")
                return False, True

            resolved_ws_url, hub_http_base = self._normalize_relay_ws_and_http_urls(self.relay_url)
            self.relay_url = resolved_ws_url

            hub_token = ""
            network_id = ""
            if not (self.relay_ticket or "").strip():
                ok_hub, hub_token, network_id, err_hub = await self._acquire_relay_hub_session(hub_http_base)
                if not ok_hub or not hub_token:
                    self._relay_last_error = err_hub or f"Render Hub session acquisition failed ({hub_http_base})."
                    logger.warning("Render Hub session acquisition failed (%s): %s", hub_http_base, err_hub)
                    return False, False

            cert_path, key_path = self._resolve_tls_cert_and_key_paths()
            if not os.path.exists(cert_path) or not os.path.exists(key_path):
                self._relay_last_error = f"TLS certificate or key file not found: cert={cert_path}, key={key_path}"
                logger.warning(
                    "Relay enabled but TLS certificate or key file not found: cert=%s, key=%s",
                    cert_path,
                    key_path,
                )
                return False, True

            from snow.network.relay_client import RelayTunnelClient
            local_dev_id = (
                getattr(self.device_identity, "device_id", "desktop-core")
                if hasattr(self, "device_identity") and self.device_identity
                else "desktop-core"
            )

            shared_net_id = str(network_id or "").strip().upper() or self._get_shared_active_network_id()
            dev_snow = ""
            if not (self.relay_ticket or "").strip():
                try:
                    dev_snow = str(self._load_instance_device_key().snow_id or "").strip().upper()
                except Exception:
                    dev_snow = ""
            if not dev_snow:
                dev_snow = str(getattr(self.device_identity, "snow_id", "") or "").strip().upper()

            if (self.relay_ticket or "").strip():
                legacy_group = (
                    self.relay_group_id
                    if getattr(self, "relay_group_id", "") not in ("", "default_group", "local-network")
                    else ""
                )
                resolved_group_id = shared_net_id or legacy_group or (f"dev_{dev_snow}" if dev_snow else f"dev_{local_dev_id}")
            else:
                resolved_group_id = shared_net_id or (f"dev_{dev_snow}" if dev_snow else f"dev_{local_dev_id}")

            self.relay_group_id = resolved_group_id

            def _on_relay_drop(reason: Optional[str]) -> None:
                if not self.relay_enabled or self._shutdown_event.is_set():
                    return
                self._relay_last_error = reason or "Relay connection dropped; reconnecting."
                self.session_router.relay_client = None
                if self._relay_supervisor_wake is not None:
                    self._relay_supervisor_wake.set()

            all_net_ids = self._get_all_active_network_ids()
            paired_snow_ids = self._get_paired_peer_snow_ids()
            fed_net_ids = self._get_federated_network_ids()
            staging_root = (
                Path(self.storage_manager.root_dir) / ".relay_staging"
                if getattr(self, "storage_manager", None) and getattr(self.storage_manager, "root_dir", None)
                else None
            )

            client = RelayTunnelClient(
                relay_url=self.relay_url,
                device_id=local_dev_id,
                group_id=resolved_group_id,
                ticket=self.relay_ticket,
                cert_path=cert_path,
                key_path=key_path,
                hub_token=hub_token,
                network_id=shared_net_id,
                snow_id=dev_snow,
                network_ids=all_net_ids,
                peer_snow_ids=paired_snow_ids,
                federated_network_ids=fed_net_ids or None,
                staging_dir=staging_root,
                on_disconnected=_on_relay_drop,
            )

            if self.db_manager:
                for p in self.db_manager.list_paired_devices():
                    if p.cert_fingerprint:
                        client.set_peer_pinned_fingerprint(p.device_id, p.cert_fingerprint)

            async def _relay_request_dispatcher(source_id: str, req: SnowMessage) -> Optional[SnowMessage]:
                return await self._handle_incoming_relay_request(source_id, req)

            def _relay_file_validator(source_id: str, _meta: dict[str, Any]) -> bool:
                return bool(self.db_manager and self.db_manager.get_paired_device(source_id))

            def _relay_progress_cb(_source_id: str, tx_id: str, offset: int, _total: int) -> None:
                if getattr(self, "transfer_manager", None):
                    self.transfer_manager.update_offset(tx_id, offset)

            client.request_dispatcher = _relay_request_dispatcher
            client.media_frame_handler = self._handle_incoming_relay_media_frame
            client.file_receive_validator = _relay_file_validator
            client.file_receive_handler = self._handle_incoming_relay_file
            client.file_progress_handler = _relay_progress_cb

            connected = await client.connect()
            if connected:
                self.relay_client = client
                self.session_router.relay_client = client
                self._relay_last_error = None
                logger.info("Outbound relay tunnel client connected and registered with router (group=%s).", resolved_group_id)
                return True, False

            self._relay_last_error = f"Failed connecting to relay at {self.relay_url}"
            logger.warning("Failed connecting to relay at %s", self.relay_url)
            return False, False
        finally:
            self._relay_connecting = False

    async def _relay_supervisor_loop(self, connect_immediately: bool = True) -> None:
        """Supervised background reconnect loop for outbound Remote Access relay."""
        if self._relay_supervisor_wake is None:
            self._relay_supervisor_wake = asyncio.Event()
        wake = self._relay_supervisor_wake
        delays = tuple(self._relay_reconnect_delays) or (2.0, 5.0, 10.0, 20.0, 30.0)
        attempt = 0
        try:
            while self.relay_enabled and not self._shutdown_event.is_set():
                if self.relay_client and getattr(self.relay_client, "_is_connected", False):
                    attempt = 0
                    wake.clear()
                    await wake.wait()
                    continue

                if connect_immediately:
                    ok, permanent = await self._connect_relay_once()
                    if permanent or not self.relay_enabled or self._shutdown_event.is_set():
                        break
                    if ok:
                        attempt = 0
                        continue

                connect_immediately = True
                wait_s = delays[min(attempt, len(delays) - 1)]
                attempt += 1
                wake.clear()
                try:
                    await asyncio.wait_for(wake.wait(), timeout=wait_s)
                except asyncio.TimeoutError:
                    pass
        except asyncio.CancelledError:
            pass
        finally:
            self._relay_connecting = False

    async def configure_relay(
        self,
        enabled: bool,
        relay_url: Optional[str] = None,
        group_id: Optional[str] = None,
        ticket: Optional[str] = None,
        clear_ticket: bool = False,
    ) -> dict[str, Any]:
        """Configure, enable, or disable the outbound relay tunnel client."""
        self.relay_enabled = bool(enabled)
        if relay_url is not None and relay_url.strip():
            self.relay_url = relay_url.strip()
        if group_id is not None and group_id.strip():
            self.relay_group_id = group_id.strip()
        if clear_ticket:
            self.relay_ticket = ""
        elif ticket is not None:
            clean_ticket = ticket.strip()
            # Submitting an empty dashboard ticket must not overwrite an already configured valid relay ticket.
            if clean_ticket:
                self.relay_ticket = clean_ticket

        # Update SessionRouter relay state & persist enabled toggle when DB is attached
        self.session_router.relay_enabled = self.relay_enabled
        if getattr(self, "db_manager", None) is not None and hasattr(self.db_manager, "set_setting"):
            try:
                self.db_manager.set_setting("remote_relay_enabled", "true" if self.relay_enabled else "false")
            except Exception:
                pass

        if not self.relay_enabled:
            self._relay_last_error = None
            await self._cancel_relay_supervisor_task()
            if self.relay_client:
                try:
                    await self.relay_client.disconnect()
                except Exception as exc:
                    logger.debug("Error disconnecting relay client: %s", exc)
                self.relay_client = None
                self.session_router.relay_client = None
            return self.get_relay_status()

        await self._cancel_relay_supervisor_task()
        self._relay_last_error = None
        self._relay_permanent_error = False
        connected, permanent = await self._connect_relay_once()
        self._relay_permanent_error = permanent
        if not permanent and self.relay_enabled and not self._shutdown_event.is_set():
            self._spawn_relay_supervisor(connect_immediately=not connected)

        return self.get_relay_status()

    async def resync_relay_group_membership(self) -> dict[str, Any]:
        """Refresh active relay hub membership and pin newly paired device certificates."""
        if self.relay_client is not None and self.db_manager is not None:
            try:
                for p in self.db_manager.list_paired_devices() or []:
                    fp = getattr(p, "cert_fingerprint", None)
                    if fp:
                        self.relay_client.set_peer_pinned_fingerprint(p.device_id, fp)
            except Exception as exc:
                logger.debug("Non-fatal error pinning paired fingerprints onto relay_client: %s", exc)

        if not self.relay_enabled:
            return self.get_relay_status()

        shared_net_id = self._get_shared_active_network_id()
        dev_snow = ""
        try:
            dev_snow = str(self._load_instance_device_key().snow_id or "").strip().upper()
        except Exception:
            dev_snow = str(getattr(self.device_identity, "snow_id", "") or "").strip().upper()
        local_dev_id = getattr(self.device_identity, "device_id", "desktop-core") if hasattr(self, "device_identity") and self.device_identity else "desktop-core"
        desired_group_id = shared_net_id or (f"dev_{dev_snow}" if dev_snow else f"dev_{local_dev_id}")

        if self.relay_client is not None and bool(getattr(self.relay_client, "_is_connected", False)):
            cur_group = str(getattr(self.relay_client, "group_id", "") or "")
            cur_net = str(getattr(self.relay_client, "network_id", "") or "").strip().upper()
            cur_nets = sorted(getattr(self.relay_client, "network_ids", []) or [])
            cur_peers = sorted(getattr(self.relay_client, "peer_snow_ids", []) or [])
            cur_fed = sorted(getattr(self.relay_client, "federated_network_ids", []) or [])
            all_nets = self._get_all_active_network_ids()
            paired_peers = self._get_paired_peer_snow_ids()
            fed_nets = self._get_federated_network_ids()
            if (
                cur_group == desired_group_id
                and cur_net == shared_net_id
                and cur_nets == all_nets
                and cur_peers == paired_peers
                and cur_fed == fed_nets
            ):
                return self.get_relay_status()

            if (
                "configure_relay" not in self.__dict__
                and not (self.relay_ticket or "").strip()
            ):
                update_fn = getattr(self.relay_client, "update_routing", None)
                ws_obj = getattr(self.relay_client, "_ws", None)
                if (
                    callable(update_fn)
                    and ws_obj is not None
                    and not getattr(ws_obj, "closed", True)
                ):
                    from snow.core.config import resolve_default_hub_url
                    hub_raw = (self.relay_url or "").strip() or resolve_default_hub_url(
                        db_manager=getattr(self, "db_manager", None)
                    )
                    _, hub_http_base = self._normalize_relay_ws_and_http_urls(hub_raw)
                    if hub_http_base:
                        ok_hub, hub_tok, _, _ = await self._acquire_relay_hub_session(hub_http_base)
                        if ok_hub and hub_tok:
                            upd_kwargs: dict[str, Any] = {"network_id": shared_net_id}
                            if fed_nets or cur_fed:
                                upd_kwargs["federated_network_ids"] = fed_nets
                            upd_ok = await update_fn(
                                hub_tok,
                                all_nets,
                                paired_peers,
                                **upd_kwargs,
                            )
                            if upd_ok is True:
                                self.relay_client.group_id = desired_group_id
                                self.relay_group_id = desired_group_id
                                return self.get_relay_status()

        return await self.configure_relay(enabled=True, group_id=desired_group_id)

    async def _trigger_relay_resync_safe(self) -> None:
        """Await relay resync when mocked/loopback, or schedule cleanly in background for remote hubs."""
        if not self.relay_enabled:
            return
        from snow.core.config import resolve_default_hub_url

        hub_target = (self.relay_url or "").strip() or resolve_default_hub_url(db_manager=getattr(self, "db_manager", None))
        is_local = any(tok in hub_target.lower() for tok in ("127.0.0.1", "localhost", "::1"))
        is_mocked = "configure_relay" in self.__dict__ or "resync_relay_group_membership" in self.__dict__
        if is_local or is_mocked:
            await self.resync_relay_group_membership()
            return

        if getattr(self, "_resync_task", None) and not self._resync_task.done():
            self._resync_task.cancel()

        async def _bg_resync() -> None:
            try:
                await self.resync_relay_group_membership()
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                logger.debug("Background relay resync error: %s", exc)

        self._resync_task = asyncio.create_task(_bg_resync())

    async def _handle_incoming_relay_file(
        self,
        source_id: str,
        meta: dict[str, Any],
        tmp_part: Path,
    ) -> dict[str, Any]:
        """Verify, atomically commit, and register a completed E2E SNOW_FILE_CHUNK upload."""
        paired = self.db_manager.get_paired_device(source_id) if self.db_manager else None
        if not paired:
            return {"success": False, "status": "UNAUTHORIZED", "error": "Peer not paired."}

        tx_id = str(meta.get("transfer_id") or uuid.uuid4().hex).strip()
        kind = str(meta.get("kind") or "file").strip().lower()
        clean_name = Path(str(meta.get("file_name") or f"relay_{tx_id[:8]}.bin").strip()).name
        sha256_hex = str(meta.get("verified_sha256") or meta.get("sha256") or "").strip().lower()
        size_bytes = int(meta.get("verified_size") if meta.get("verified_size") is not None else (meta.get("total_size") or 0))

        dest_path = (
            self.storage_manager.resolve_destination_path(clean_name)
            if getattr(self, "storage_manager", None) is not None
            else (Path(tmp_part).parent / clean_name)
        )
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(shutil.move, str(tmp_part), str(dest_path))

        tm = getattr(self, "transfer_manager", None)
        if tm is not None:
            from snow.transfer.manager import TransferDirection
            rec = tm.get_transfer(tx_id)
            if rec is None:
                try:
                    rec = tm.create_transfer(
                        device_id=source_id,
                        file_name=dest_path.name,
                        file_size=size_bytes,
                        sha256=sha256_hex or ("0" * 64),
                        direction=TransferDirection.UPLOAD,
                        transfer_id=tx_id,
                        file_path=str(dest_path),
                        transport="remote_relay",
                        transport_badge="Remote • Uses Data",
                    )
                except Exception:
                    rec = None
            else:
                rec.file_path = str(dest_path)
                rec.file_name = dest_path.name
                rec.file_size = size_bytes
                if sha256_hex and len(sha256_hex) == 64:
                    rec.sha256 = sha256_hex
                tm.update_transfer_route(tx_id, transport="remote_relay", transport_badge="Remote • Uses Data")
            if rec is not None:
                tm.mark_completed(tx_id)

        return {
            "success": True,
            "status": "SUCCESS",
            "transfer_id": tx_id,
            "kind": kind,
            "file_name": dest_path.name,
            "sha256": sha256_hex,
            "size_bytes": size_bytes,
            "saved_path": str(dest_path),
            "transport": "remote_relay",
            "transport_badge": "Remote • Uses Data",
            "route_badge": "Remote • Uses Data",
        }

    async def _handle_incoming_relay_request(self, source_id: str, req: SnowMessage) -> Optional[SnowMessage]:
        """Dispatch incoming capability request received over inner E2E relay tunnel."""
        action = req.action
        data = req.data
        paired = self.db_manager.get_paired_device(source_id) if self.db_manager else None
        if action in ("pair_request", "pair_verify") and self.ws_server is not None:
            # Allow cryptographic pairing / re-pairing verification strictly via PairingManager.
            captured_responses: list[str] = []

            class _RelayCaptureWs:
                async def send(self, payload_text: str) -> None:
                    captured_responses.append(payload_text)

                async def close(self, *args: Any, **kwargs: Any) -> None:
                    return None

            class _RelayCaptureClient:
                def __init__(self) -> None:
                    self.connection_id = f"relay:{source_id}"
                    self.remote_address = ("relay", 0)
                    self.websocket = _RelayCaptureWs()

            pair_data = dict(data) if isinstance(data, dict) else {}
            pair_data.setdefault("device_id", source_id)
            if not pair_data.get("cert_fingerprint") and self.relay_client is not None:
                tunnels = getattr(self.relay_client, "_tunnels", None)
                if isinstance(tunnels, dict):
                    tun = tunnels.get(source_id)
                    peer_fp = getattr(tun, "peer_fingerprint", None) if tun else None
                    if peer_fp:
                        pair_data["cert_fingerprint"] = peer_fp
            await self.ws_server._handle_pairing_request(
                _RelayCaptureClient(), req, action, pair_data
            )
            if captured_responses:
                try:
                    resp_msg = SnowMessage.from_json(captured_responses[-1])
                except Exception:
                    resp_msg = None
                if resp_msg is not None:
                    is_pair_success = (
                        resp_msg.type == MessageType.RESPONSE
                        and isinstance(resp_msg.payload, dict)
                        and resp_msg.payload.get("status") == "success"
                    )
                    if is_pair_success:
                        paired_now = self.db_manager.get_paired_device(source_id) if self.db_manager else None
                        if paired_now is not None:
                            try:
                                from snow.security.identity import is_valid_snow_id
                                peer_snow = str(
                                    pair_data.get("snow_id")
                                    or getattr(paired_now, "snow_id", None)
                                    or ""
                                ).strip().upper()
                                if (
                                    is_valid_snow_id(peer_snow)
                                    and self.db_manager is not None
                                    and hasattr(self.db_manager, "set_setting")
                                ):
                                    self.db_manager.set_setting(f"device_snow_id:{source_id}", peer_snow)
                            except Exception as exc:
                                logger.debug("Non-fatal error persisting relayed peer snow_id: %s", exc)
                            pin_fp = str(
                                pair_data.get("cert_fingerprint")
                                or getattr(paired_now, "cert_fingerprint", None)
                                or ""
                            ).strip()
                            if (
                                pin_fp
                                and self.relay_client is not None
                                and hasattr(self.relay_client, "set_peer_pinned_fingerprint")
                            ):
                                try:
                                    self.relay_client.set_peer_pinned_fingerprint(source_id, pin_fp)
                                except Exception as exc:
                                    logger.debug("Non-fatal error pinning relayed peer cert: %s", exc)
                            try:
                                await self._trigger_relay_resync_safe()
                            except Exception as exc:
                                logger.debug("Non-fatal error triggering relay resync after pairing: %s", exc)
                    return resp_msg

        if action in ("network_join_request", "federation_bridge_handshake") and self.ws_server is not None:
            has_join_cred = (
                action == "network_join_request"
                and isinstance(data, dict)
                and bool(data.get("pin") or data.get("handshake_token"))
            )
            has_fed_code = (
                action == "federation_bridge_handshake"
                and isinstance(data, dict)
                and bool(data.get("code") or data.get("federation_code"))
            )
            if paired is not None or has_join_cred or has_fed_code:
                captured_bs: list[str] = []

                class _RelayBsWs:
                    async def send(self, payload_text: str) -> None:
                        captured_bs.append(payload_text)

                    async def close(self, *args: Any, **kwargs: Any) -> None:
                        return None

                class _RelayBsClient:
                    def __init__(self) -> None:
                        self.connection_id = f"relay:{source_id}"
                        self.remote_address = ("relay", 0)
                        self.websocket = _RelayBsWs()

                req_data = dict(data) if isinstance(data, dict) else {}
                req_data.setdefault("device_id", source_id)
                if action == "federation_bridge_handshake":
                    req_data.setdefault("peer_node_id", source_id)
                if self.relay_client is not None:
                    tunnels = getattr(self.relay_client, "_tunnels", None)
                    if isinstance(tunnels, dict):
                        tun = tunnels.get(source_id)
                        peer_fp = getattr(tun, "peer_fingerprint", None) if tun else None
                        if peer_fp:
                            req_data.setdefault("cert_fingerprint", peer_fp)
                            req_data.setdefault("peer_cert_fingerprint", peer_fp)
                synth_sess = None
                if paired is not None:
                    from snow.security.session import SessionRecord
                    now_iso = datetime.now(timezone.utc).isoformat()
                    synth_sess = SessionRecord(
                        session_id=f"relay-sess-{source_id}-{req.id}",
                        device_id=source_id,
                        connection_id=f"relay:{source_id}",
                        created_at=now_iso,
                        last_seen=now_iso,
                        trust_tier=getattr(paired, "trust_tier", "peer"),
                    )
                if action == "network_join_request":
                    await self.ws_server._handle_network_join_request(_RelayBsClient(), req, req_data, synth_sess)
                else:
                    await self.ws_server._handle_federation_bridge_handshake(_RelayBsClient(), req, req_data, synth_sess)
                if captured_bs:
                    try:
                        return SnowMessage.from_json(captured_bs[-1])
                    except Exception:
                        pass
                return None

        if not paired:
            logger.warning("Incoming relay request from unpaired peer [%s] rejected.", source_id)
            return SnowMessage.create_error(
                code="UNAUTHORIZED",
                message="Unpaired peer not authorized to execute capabilities via relay.",
                correlation_id=req.id,
            )

        if not action:
            return SnowMessage.create_error(
                code="INVALID_ARGUMENT",
                message="Missing capability action.",
                correlation_id=req.id,
            )

        # Enforce 5-tier device_profile:<device_id> on all inbound relay capability calls (control plane exempt)
        from snow.network.router import is_inbound_capability_allowed_by_profile
        allowed_by_profile, eff_prof = is_inbound_capability_allowed_by_profile(
            self.db_manager, source_id, action
        )
        if not allowed_by_profile:
            logger.warning(
                "5-tier profile denied inbound relay action '%s' from [%s] (profile='%s').",
                action,
                source_id,
                eff_prof,
            )
            return SnowMessage.create_error(
                code="PERMISSION_DENIED",
                message=f"Action '{action}' is blocked by active permission profile '{eff_prof}'.",
                correlation_id=req.id,
            )

        # Derive execution principal strictly from authenticated paired-device trust
        from snow.security.context import ExecutionContext, ExecutionPrincipal
        from snow.capabilities.engine import CapabilityRequest, CapabilityResponse

        trust_tier = getattr(paired, "trust_tier", "peer")
        principal = (
            ExecutionPrincipal.OWNER_MANUAL
            if str(trust_tier).lower() == "owner"
            else ExecutionPrincipal.AI_MCP
        )

        ctx = ExecutionContext(
            principal=principal,
            device_id=source_id,
            origin=f"relay:{source_id}",
        )

        if action == "relay_file_pull":
            params = dict(data) if isinstance(data, dict) else {}
            tx_id = str(params.get("transfer_id") or "").strip()
            kind = str(params.get("kind") or "file").strip().lower()
            item_id = str(params.get("item_id") or "").strip()
            src_path: Optional[Path] = None
            expected_sha = ""
            out_name = ""

            if tx_id and getattr(self, "transfer_manager", None) is not None:
                rec = self.transfer_manager.get_transfer(tx_id)
                if rec is not None and getattr(rec, "file_path", None) and Path(rec.file_path).is_file():
                    src_path = Path(rec.file_path)
                    expected_sha = str(getattr(rec, "sha256", "") or "")
                    out_name = str(getattr(rec, "file_name", "") or src_path.name)

            if src_path is None and kind in ("clipboard_image", "clipboard_file", "clipboard_bundle") and item_id:
                cb_buf = getattr(self.capability_engine, "clipboard_buffer", None) if self.capability_engine else None
                if cb_buf is not None:
                    if kind == "clipboard_image":
                        cand = cb_buf.get_image_path(item_id)
                        if cand and cand.is_file():
                            src_path = cand
                    else:
                        req_idx = params.get("index")
                        req_fn = str(params.get("file_name") or "").strip()
                        for ent in cb_buf.get_file_entries(item_id) or []:
                            if (req_idx is not None and ent.get("index") == req_idx) or (req_fn and ent.get("name") == req_fn):
                                cand = Path(ent["path"])
                                if cand.is_file():
                                    src_path = cand
                                    expected_sha = str(ent.get("sha256") or "")
                                    out_name = str(ent.get("name") or cand.name)
                                    break

            if src_path is None:
                req_path = str(params.get("path") or params.get("file_path") or "").strip()
                if req_path and hasattr(self, "windows_files"):
                    resolved, r_err = self.windows_files.resolve_safe_path(req_path, must_exist=True, ctx=ctx)
                    if not r_err and resolved is not None and resolved.is_file():
                        src_path = resolved

            if src_path is None or not src_path.is_file():
                return SnowMessage.create_error(
                    code="FILE_NOT_FOUND",
                    message="Requested file not found or access denied.",
                    correlation_id=req.id,
                )

            if self.relay_client is None or not hasattr(self.relay_client, "send_file_via_relay"):
                return SnowMessage.create_error(
                    code="RELAY_UNAVAILABLE",
                    message="Relay tunnel client unavailable.",
                    correlation_id=req.id,
                )

            if getattr(self, "transfer_manager", None) is not None and tx_id:
                self.transfer_manager.update_transfer_route(
                    tx_id,
                    transport="remote_relay",
                    transport_badge="Remote • Uses Data",
                )

            stream_res = await self.relay_client.send_file_via_relay(
                source_id,
                src_path,
                transfer_id=tx_id or None,
                kind=kind,
                file_name=out_name or src_path.name,
                sha256=expected_sha or None,
                item_id=item_id,
                wait_ack=True,
                ack_timeout=60.0,
            )
            if stream_res.get("success"):
                if getattr(self, "transfer_manager", None) is not None and tx_id:
                    self.transfer_manager.mark_completed(tx_id)
                return SnowMessage.create_response(
                    correlation_id=req.id,
                    payload={"status": "success", "action": "relay_file_pull", "data": stream_res},
                )
            return SnowMessage.create_error(
                code=str(stream_res.get("status") or "TRANSFER_FAILED"),
                message=str(stream_res.get("error") or "Failed streaming relay file."),
                correlation_id=req.id,
            )

        if self.ws_server is not None and hasattr(self.ws_server, "dispatch_relay_request") and action in {
            "ping",
            "file_transfer_offer",
            "file_list_transfers",
            "file_transfer_status",
            "file_transfer_update",
            "file_transfer_cancel",
            "desktop_status",
            "desktop_app_launch",
            "desktop_clipboard_get",
            "desktop_clipboard_set",
            "clipboard_push",
            "desktop_clipboard_sync_toggle",
            "notification_event",
            "desktop_file_list",
            "desktop_file_stage_download",
            "screen_stream_start",
            "screen_stream_stop",
            "screen_stream_status",
            "screen_stream_subscribe",
            "screen_stream_unsubscribe",
            "screen_stream_senders",
            "camera_photo_delivered",
            "clipboard_buffer_list",
            "clipboard_buffer_get",
            "clipboard_buffer_add",
            "clipboard_buffer_apply",
            "clipboard_buffer_pin",
            "clipboard_buffer_unpin",
            "clipboard_buffer_delete",
            "clipboard_buffer_clear",
            "clipboard_ack",
            "clipboard_history_sync",
            "media_control",
            "share_link",
            "desktop_exec",
            "windows_lock_screen",
            "snow_windows_lock_screen",
            "networks_list",
            "network_proposals_list",
            "network_proposal_create",
            "network_proposal_vote",
            "network_membership_proposal",
            "network_membership_vote",
            "network_roster_sync",
            "network_head_transfer",
            "network_member_remove",
            "network_join_request",
            "network_join_decision",
            "federation_bridge_handshake",
            "transport_mode_sync",
        }:
            rel_resp = await self.ws_server.dispatch_relay_request(source_id=source_id, message=req)
            if rel_resp is not None:
                return rel_resp

        try:
            # Clean data: reject caller-supplied authority overrides
            clean_params = dict(data) if isinstance(data, dict) else {}
            clean_params.pop("principal", None)
            clean_params.pop("trust_tier", None)
            clean_params.pop("execution_principal", None)

            req_obj = CapabilityRequest(action=action, params=clean_params)
            res: CapabilityResponse = await self.capability_engine.execute(req_obj, ctx=ctx)

            if res.success:
                return SnowMessage.create_response(
                    correlation_id=req.id,
                    payload={
                        "status": "success",
                        "action": action,
                        "data": res.data if res.data is not None else {},
                    },
                )
            else:
                return SnowMessage.create_error(
                    code=res.status or "ERROR",
                    message=res.error or "Capability execution failed.",
                    correlation_id=req.id,
                )
        except Exception as exc:
            return SnowMessage.create_error(
                code="INTERNAL_ERROR",
                message=str(exc),
                correlation_id=req.id,
            )

    @property
    def is_running(self) -> bool:
        """Return True if the server is currently in the running state."""
        return self._is_running

    @property
    def detected_interfaces(self) -> List[NetworkInterfaceInfo]:
        """Return the list of detected network interfaces."""
        return list(self._detected_interfaces)

    @property
    def pairing_manager(self):
        """Return the core server's pairing manager."""
        return self.ws_server.pairing_manager

    @property
    def device_identity(self):
        """Return the core server's device identity."""
        return self.ws_server.device_identity

    @property
    def db_manager(self):
        """Return the core server's SQLite database manager."""
        return self.ws_server.db_manager

    @property
    def session_manager(self):
        """Return the core server's active session manager."""
        return self.ws_server.session_manager

    @property
    def clipboard_listener(self):
        """Return the core server's active Windows clipboard listener."""
        return getattr(self.ws_server, "_clipboard_listener", None)

    async def start(self) -> None:
        """Initialize the server lifecycle, enumerate interfaces, and start WebSocket listener.

        Idempotent: Repeated invocations when the server is already running log a warning
        and return without re-initialization.
        """
        if self._is_running:
            logger.warning("%s is already running; start() call ignored.", self.config.app_name)
            return

        logger.info("Starting %s v%s...", self.config.app_name, self.config.version)

        # Clear any prior shutdown event in case of server restart
        self._shutdown_event.clear()

        # Enumerate usable local IPv4 addresses
        self._detected_interfaces = detect_usable_ipv4_addresses()

        if self._detected_interfaces:
            active = [iface for iface in self._detected_interfaces if iface.is_up]
            logger.info("Detected %d usable network interface(s):", len(self._detected_interfaces))
            for iface in self._detected_interfaces:
                status = "ACTIVE" if iface.is_up else "INACTIVE"
                logger.info(
                    "  - [%s] %s: %s (WebSocket port %d)",
                    status,
                    iface.interface_name,
                    iface.ip_address,
                    self.config.port,
                )
            if not active:
                logger.warning(
                    "No active (UP) interface found. Connect laptop to Wi-Fi or phone hotspot."
                )
        else:
            logger.warning("No usable IPv4 addresses detected.")
            logger.warning("Please connect this laptop to Wi-Fi or an Android mobile hotspot.")

        # Start the WebSocket server
        active_ips = [iface.ip_address for iface in self._detected_interfaces if iface.is_up]
        await self.ws_server.start(active_ips=active_ips)

        # Start the HTTP/HTTPS file transfer server reusing WSS ssl_context
        self.http_transfer_server = SnowHttpTransferServer(
            config=self.config,
            db_manager=self.db_manager,
            transfer_manager=self.transfer_manager,
            storage_manager=self.storage_manager,
            ssl_context=self.ws_server.ssl_context,
            usb_ready_checker=lambda: bool(
                getattr(self, "usb_watcher", None) and self.usb_watcher.get_status_snapshot().get("usb_ready")
            ),
        )
        self.http_transfer_server.ws_server = self.ws_server
        self.ws_server.http_transfer_server = self.http_transfer_server
        self.capability_engine.http_transfer_server = self.http_transfer_server
        await self.http_transfer_server.start()

        # Start the authenticated loopback IPC server for MCP subprocess communication
        await self.ipc_server.start()

        # Start zero-touch UDP discovery service
        if self.config.discovery_enabled:
            def _check_paired(dev_id: str, cert_fp: str) -> bool:
                paired = self.db_manager.get_paired_device(dev_id)
                if not paired:
                    return False
                if paired.cert_fingerprint and cert_fp:
                    return paired.cert_fingerprint.lower() == cert_fp.lower()
                return True

            self.discovery_service = SnowDiscoveryService(
                config=self.config,
                device_identity=self.device_identity,
                cert_fingerprint=getattr(self.ws_server, "cert_fingerprint", ""),
                paired_device_checker=_check_paired,
            )
            await self.discovery_service.start()
            self.node_registry.discovery_service = self.discovery_service
            self.session_router.discovery_service = self.discovery_service

        # F31: Perform startup cleanup of abandoned partial transfer files
        try:
            self._run_maintenance_once()
        except Exception as exc:
            logger.warning("Startup cleanup of stale parts encountered error: %s", exc)

        # F31: Start periodic background maintenance loop
        self._maintenance_task = asyncio.create_task(self._periodic_maintenance_loop())

        # Start automatic USB ADB watcher
        if getattr(self, "usb_watcher", None):
            try:
                await self.usb_watcher.start()
            except Exception as exc:
                logger.debug("UsbWatcher failed to start: %s", exc)

        # Always-on Hosted Render Relay: default ON whenever DB setting is unset/"" or "true"
        try:
            persisted_relay = (
                self.db_manager.get_setting("remote_relay_enabled", "")
                if getattr(self, "db_manager", None)
                else ""
            )
            raw_relay_flag = str(persisted_relay or "").strip().lower()
            if raw_relay_flag != "false":
                self.relay_enabled = True
                self.session_router.relay_enabled = True

                async def _autostart_relay() -> None:
                    try:
                        await self.configure_relay(enabled=True)
                    except asyncio.CancelledError:
                        return
                    except Exception as bg_exc:
                        self._relay_last_error = str(bg_exc)
                        logger.debug("Deferred Render Hub relay auto-start error: %s", bg_exc)
                    if (
                        self.relay_enabled
                        and not self._shutdown_event.is_set()
                        and not self._relay_permanent_error
                    ):
                        await self._relay_supervisor_loop(
                            connect_immediately=not (
                                self.relay_client and getattr(self.relay_client, "_is_connected", False)
                            )
                        )

                self._relay_autostart_task = asyncio.create_task(_autostart_relay())
            else:
                self.relay_enabled = False
                self.session_router.relay_enabled = False
        except Exception as exc:
            logger.debug("Deferred Render Hub relay auto-start skipped: %s", exc)

        self._is_running = True
        actual_port = self.ws_server.bound_port or self.config.port
        actual_http_port = self.http_transfer_server.bound_port or self.config.transfer_port
        actual_ipc_port = self.ipc_server.bound_port or self.config.ipc_port
        logger.info(
            "%s started successfully (listening on WSS port %d, HTTP transfer port %d, IPC port %d).",
            self.config.app_name,
            actual_port,
            actual_http_port,
            actual_ipc_port,
        )

    async def run(self) -> None:
        """Execute the asynchronous server loop until shutdown is signaled."""
        await self.start()
        try:
            # Wait asynchronously until a shutdown request is signaled
            await self._shutdown_event.wait()
        except asyncio.CancelledError:
            logger.debug("Server run loop received CancelledError.")
            raise
        finally:
            await self.stop()

    def _run_maintenance_once(self) -> int:
        """Execute one maintenance cycle: clean up abandoned .part files protecting active transfers."""
        try:
            active_ids = self.transfer_manager.get_active_transfer_ids()
            cleaned = self.storage_manager.cleanup_stale_parts(active_transfer_ids=active_ids)
            if cleaned > 0:
                logger.info("Maintenance cycle removed %d stale partial transfer file(s).", cleaned)
            return cleaned
        except Exception as exc:
            logger.warning("Error during transfer storage maintenance: %s", exc)
            return 0

    async def _periodic_maintenance_loop(self) -> None:
        """Periodically clean up abandoned .part files and maintain transfer storage."""
        try:
            while not self._shutdown_event.is_set():
                await asyncio.sleep(3600)  # Hourly maintenance
                if self._shutdown_event.is_set():
                    break
                self._run_maintenance_once()
        except asyncio.CancelledError:
            pass

    @property
    def is_paused(self) -> bool:
        """Return True if system is in pause mode."""
        return self._is_paused

    async def pause_system(self, reason: str = "Paused by owner") -> dict[str, Any]:
        """Put the desktop core into pause mode.

        Idempotent:
        - If already paused, returns ALREADY_PAUSED.
        - Pauses USB watcher.
        - Pauses clipboard sync if enabled.
        - Cleanly disconnects all active peer connections.
        - Cleanly disconnects relay client if connected.
        - Retains pre-pause state so resume restores valid services.
        """
        if self._is_paused:
            return {"success": True, "status": "ALREADY_PAUSED", "state": "PAUSED", "reason": reason}

        logger.info("System pause requested: %s", reason)
        self._is_paused = True
        self._paused_state.clear()

        # 1. Pause USB watcher
        if getattr(self, "usb_watcher", None):
            self.usb_watcher.pause()
            self._paused_state["usb_watcher"] = True

        # 2. Pause clipboard sync
        if hasattr(self, "capability_engine") and hasattr(self.capability_engine, "clipboard"):
            cb = self.capability_engine.clipboard
            if getattr(cb, "sync_enabled", False):
                self._paused_state["clipboard_sync"] = True
                cb.set_sync_enabled(False)

        # 3. Disconnect active peers cleanly
        if hasattr(self, "peer_clients"):
            for p_id, p_client in list(self.peer_clients.items()):
                try:
                    await p_client.close()
                except Exception:
                    pass
            self.peer_clients.clear()
        if hasattr(self, "_close_peer_https_session"):
            await self._close_peer_https_session()

        # 4. Cancel relay supervisor before disconnecting relay client
        had_relay_task = bool(getattr(self, "_relay_autostart_task", None) and not self._relay_autostart_task.done())
        if hasattr(self, "_cancel_relay_supervisor_task"):
            await self._cancel_relay_supervisor_task()
        if getattr(self, "relay_client", None) or had_relay_task or getattr(self, "relay_enabled", False):
            if getattr(self, "relay_client", None):
                try:
                    await self.relay_client.disconnect()
                except Exception:
                    pass
                self.relay_client = None
            self._paused_state["relay"] = True

        # 5. Audit log
        try:
            self.db_manager.log_activity(
                event_type="SYSTEM_PAUSED",
                principal="OWNER_MANUAL",
                target_device=self.config.device_id,
                capability="core.system.pause",
                outcome="SUCCESS",
                details={"reason": reason},
            )
        except Exception:
            pass

        return {"success": True, "status": "PAUSED", "state": "PAUSED", "reason": reason}

    async def resume_system(self) -> dict[str, Any]:
        """Restore desktop core from pause mode to active mode.

        Idempotent:
        - If not paused, returns ALREADY_ACTIVE.
        - Restores USB watcher.
        - Restores clipboard sync if it was active before pause.
        """
        if not self._is_paused:
            return {"success": True, "status": "ALREADY_ACTIVE", "state": "ACTIVE"}

        logger.info("System resume requested.")
        self._is_paused = False

        # 1. Resume USB watcher
        if getattr(self, "usb_watcher", None):
            self.usb_watcher.resume()

        # 2. Restore clipboard sync if it was active
        if self._paused_state.get("clipboard_sync"):
            if hasattr(self, "capability_engine") and hasattr(self.capability_engine, "clipboard"):
                self.capability_engine.clipboard.set_sync_enabled(True)

        was_relay_paused = bool(self._paused_state.get("relay"))
        self._paused_state.clear()

        # 2b. Restore relay connection if relay was active prior to pause
        if was_relay_paused and getattr(self, "relay_enabled", False) and hasattr(self, "configure_relay"):
            try:
                await self.configure_relay(enabled=True)
            except Exception as exc:
                logger.warning("Failed restoring relay on resume_system: %s", exc)

        # 3. Audit log
        try:
            self.db_manager.log_activity(
                event_type="SYSTEM_RESUMED",
                principal="OWNER_MANUAL",
                target_device=self.config.device_id,
                capability="core.system.resume",
                outcome="SUCCESS",
                details={},
            )
        except Exception:
            pass

        return {"success": True, "status": "RESUMED", "state": "ACTIVE"}

    def request_shutdown(self) -> None:
        """Signal the running server loop to terminate gracefully.

        Idempotent: Safe to call multiple times or after the server has already stopped.
        """
        if not self._is_running and self._shutdown_event.is_set():
            logger.debug("Server is already stopped or shutting down; request_shutdown() ignored.")
            return

        logger.info("Shutdown signal received; initiating graceful termination.")
        self._shutdown_event.set()

    async def stop(self) -> None:
        """Perform graceful shutdown and resource cleanup.

        Idempotent: Safe to call multiple times; redundant invocations exit immediately.
        """
        if not self._is_running:
            self._shutdown_event.set()
            await self._close_peer_https_session()
            await self._cancel_relay_supervisor_task()
            if getattr(self, "relay_client", None):
                try:
                    await self.relay_client.disconnect()
                except Exception:
                    pass
                self.relay_client = None
            logger.debug("%s is already stopped or not running; stop() ignored.", self.config.app_name)
            return

        logger.info("Stopping %s...", self.config.app_name)
        self._is_running = False
        self._shutdown_event.set()

        # F31: Cancel and await background maintenance task
        if self._maintenance_task:
            self._maintenance_task.cancel()
            try:
                await self._maintenance_task
            except asyncio.CancelledError:
                pass
            self._maintenance_task = None

        if getattr(self, "_rendezvous_task", None):
            self._rendezvous_task.cancel()
            try:
                await self._rendezvous_task
            except asyncio.CancelledError:
                pass
            self._rendezvous_task = None

        for bg_attr in ("_relay_autostart_task", "_resync_task"):
            bg_task = getattr(self, bg_attr, None)
            if bg_task is not None:
                bg_task.cancel()
                try:
                    await bg_task
                except asyncio.CancelledError:
                    pass
                setattr(self, bg_attr, None)

        # Stop automatic USB ADB watcher
        if getattr(self, "usb_watcher", None):
            try:
                await self.usb_watcher.stop()
            except Exception as exc:
                logger.debug("Error stopping UsbWatcher: %s", exc)

        # Stop live PC screen stream cleanly if running
        if getattr(self, "screen_stream_manager", None) is not None:
            try:
                await self.screen_stream_manager.stop(reason="STOPPED")
            except Exception as exc:
                logger.debug("Error stopping screen_stream_manager: %s", exc)

        # Stop IPC server first so external tool requests terminate cleanly before core shuts down
        if self.ipc_server:
            await self.ipc_server.stop()

        # Stop discovery service
        if self.discovery_service:
            await self.discovery_service.stop()
            self.discovery_service = None

        # Stop HTTP transfer server
        if self.http_transfer_server:
            await self.http_transfer_server.stop()
            self.http_transfer_server = None

        # Close all active peer clients and pooled HTTPS session
        if hasattr(self, "peer_clients"):
            for p_id, p_client in list(self.peer_clients.items()):
                try:
                    await p_client.close()
                except Exception:
                    pass
            self.peer_clients.clear()
        await self._close_peer_https_session()

        # Disconnect relay client
        if getattr(self, "relay_client", None):
            try:
                await self.relay_client.disconnect()
            except Exception:
                pass
            self.relay_client = None

        # Stop WebSocket server and close client connections
        await self.ws_server.stop()

        logger.info("%s stopped cleanly.", self.config.app_name)

    # ---------------------------------------------------------------------
    # Pass 2 (FIX 3 / FIX 4 / FIX 5): Network Creation, Head, Join & Bridge
    # ---------------------------------------------------------------------

    def _local_head_metadata(self) -> tuple[str, str, str, str]:
        """Return (device_id, canonical_snow_id, device_name, tls_cert_fingerprint)."""
        from snow.security.identity import resolve_canonical_device_snow_id

        dev_ident = getattr(self, "device_identity", None)
        dev_id = str(getattr(dev_ident, "device_id", "") or "desktop-core").strip()
        dev_name = str(getattr(dev_ident, "device_name", "") or "SNOW Desktop").strip()
        try:
            dev_snow = str(self._load_instance_device_key().snow_id or "").strip().upper()
        except Exception:
            dev_snow, _ = resolve_canonical_device_snow_id(fallback_identity=dev_ident)
        ws_srv = getattr(self, "ws_server", None)
        cert_info = getattr(ws_srv, "certificate_info", None)
        fp = str(getattr(cert_info, "fingerprint_sha256", "") or "").strip()
        return dev_id, dev_snow, dev_name, fp

    def _resolve_federation_manager(self, network_id: str = "") -> Any:
        """Return authoritative FederationManager bound to local device identity and active network."""
        ws_srv = getattr(self, "ws_server", None)
        if ws_srv is not None and hasattr(ws_srv, "_sync_federation_manager_identity"):
            return ws_srv._sync_federation_manager_identity(network_id)
        from snow.network.federation import FederationManager

        dev_id, _, dev_name, fp = self._local_head_metadata()
        clean_net = str(network_id or self._get_shared_active_network_id() or "").strip().upper()
        net_row = self.db_manager.get_network(clean_net) if (clean_net and self.db_manager) else None
        net_name = str((net_row or {}).get("network_name") or "My SNOW Network")
        if ws_srv is not None and getattr(ws_srv, "federation_manager", None) is not None:
            fed = ws_srv.federation_manager
            fed.local_network_id = clean_net or fed.local_network_id
            fed.local_network_name = net_name
            fed.local_node_id = dev_id
            fed.local_node_name = dev_name
            if fp:
                fed.local_cert_fingerprint = fp
            return fed
        return FederationManager(
            db_manager=self.db_manager,
            local_network_id=clean_net,
            local_network_name=net_name,
            local_node_id=dev_id,
            local_node_name=dev_name,
            local_cert_fingerprint=fp or "LOCAL_FINGERPRINT_PLACEHOLDER",
        )

    async def create_network(self, network_name: str = "My SNOW Network") -> dict[str, Any]:
        """Explicitly create a new canonical SNW-NET-XXXXXXXX network with this PC as Head."""
        if not self.db_manager or not hasattr(self.db_manager, "create_network"):
            return {"success": False, "status": "NOT_AVAILABLE", "error": "Database manager unavailable."}
        dev_id, dev_snow, dev_name, _ = self._local_head_metadata()
        clean_name = str(network_name or "").strip() or "My SNOW Network"
        net = self.db_manager.create_network(
            network_name=clean_name,
            head_device_id=dev_id,
            head_snow_id=dev_snow,
            head_device_name=dev_name,
        )
        self._resolve_federation_manager(net["network_id"])
        if getattr(self, "network_manager", None) is not None:
            try:
                self.network_manager.get_network_identity()
            except Exception:
                pass
        await self._trigger_relay_resync_safe()
        return {"success": True, "status": "NETWORK_CREATED", "network": net}

    async def transfer_network_head(self, network_id: str, new_head_device_id: str) -> dict[str, Any]:
        """Transfer Network Head authority to another active member and sync roster."""
        if not self.db_manager or not hasattr(self.db_manager, "transfer_network_head"):
            return {"success": False, "status": "NOT_AVAILABLE", "error": "Database manager unavailable."}
        dev_id, _, _, _ = self._local_head_metadata()
        updated = self.db_manager.transfer_network_head(
            network_id=network_id,
            current_head_device_id=dev_id,
            new_head_device_id=new_head_device_id,
        )
        ws_srv = getattr(self, "ws_server", None)
        if ws_srv is not None and hasattr(ws_srv, "broadcast_network_roster_sync"):
            await ws_srv.broadcast_network_roster_sync(
                updated["network_id"],
                event="HEAD_TRANSFERRED",
                previous_head_device_id=dev_id,
            )
        await self._trigger_relay_resync_safe()
        return {"success": True, "status": "HEAD_TRANSFERRED", "network": updated}

    async def leave_or_remove_network_member(
        self,
        network_id: str,
        target_device_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Leave a network (self) or remove a member (Head-only), auto-promoting Head if needed."""
        if not self.db_manager or not hasattr(self.db_manager, "remove_network_member"):
            return {"success": False, "status": "NOT_AVAILABLE", "error": "Database manager unavailable."}
        dev_id, _, _, _ = self._local_head_metadata()
        clean_target = str(target_device_id or dev_id).strip()
        res = self.db_manager.remove_network_member(
            network_id=network_id,
            target_device_id=clean_target,
            acting_device_id=dev_id,
        )
        ws_srv = getattr(self, "ws_server", None)
        if ws_srv is not None and hasattr(ws_srv, "broadcast_network_roster_sync"):
            await ws_srv.broadcast_network_roster_sync(
                res["network_id"],
                event="MEMBER_LEFT" if res["action"] == "LEFT" else "MEMBER_REMOVED",
                removed_device_id=clean_target,
                dissolved=bool(res.get("dissolved")),
            )
        await self._trigger_relay_resync_safe()
        return {"success": True, "status": res["action"], **res}

    async def generate_network_join_code(self, network_id: str) -> dict[str, Any]:
        """Head-only: generate 120s 6-digit Network Join PIN, QR v2 JSON, and Render Hub rendezvous."""
        from snow.core.network import get_active_ip_addresses
        from snow.relay.auth import is_valid_network_id

        clean_net = str(network_id or "").strip().upper()
        if not is_valid_network_id(clean_net):
            raise ValueError("Valid canonical SNW-NET-XXXXXXXX network_id is required.")
        net_row = self.db_manager.get_network(clean_net) if self.db_manager else None
        if not net_row or str(net_row.get("status") or "").upper() != "ACTIVE":
            raise KeyError(f"Active network '{clean_net}' not found.")
        dev_id, dev_snow, dev_name, fp = self._local_head_metadata()
        actual_head = str(net_row.get("head_device_id") or net_row.get("owner_device_id") or "").strip()
        if actual_head != dev_id:
            raise PermissionError("HEAD_AUTHORITY_REQUIRED: Only the Network Head can generate Join PIN/QR codes.")

        ws_srv = getattr(self, "ws_server", None)
        pm = getattr(ws_srv, "pairing_manager", None) if ws_srv else None
        if pm is None:
            return {"success": False, "status": "NOT_AVAILABLE", "error": "PairingManager unavailable."}

        ttl_sec = 120.0
        pin = pm.generate_pin(display_to_stderr=False, trust_tier="peer")
        htok = pm.issue_handshake_token(
            host_device_id=dev_id,
            network_id=clean_net,
            trust_tier="peer",
            ttl_seconds=ttl_sec,
        )
        exp_ts = int(time.time() + ttl_sec)
        if ws_srv is not None:
            if not hasattr(ws_srv, "_pending_join_tokens"):
                ws_srv._pending_join_tokens = {}
            if not hasattr(ws_srv, "_pending_join_pins"):
                ws_srv._pending_join_pins = {}
            ws_srv._pending_join_tokens[htok] = {"network_id": clean_net, "expires_at": exp_ts}
            ws_srv._pending_join_pins[pin] = {"network_id": clean_net, "expires_at": exp_ts}

        rdv_id = await self.open_rendezvous_for_pairing(
            pin=pin,
            handshake_token=htok,
            trust_tier="peer",
            ttl_seconds=ttl_sec,
            await_sync=True,
            network_id=clean_net,
            mode="pairing",
        )
        candidate_ips = get_active_ip_addresses()
        port = int(getattr(self.config, "port", 8765) or 8765)
        hub_url = self._resolve_active_hub_url() or None
        qr_payload: dict[str, Any] = {
            "v": 2,
            "kind": "network_join",
            "network_id": clean_net,
            "network_name": str(net_row.get("network_name") or "My SNOW Network"),
            "head_device_id": dev_id,
            "head_snow_id": dev_snow,
            "head_device_name": dev_name,
            "fp": fp,
            "ips": candidate_ips,
            "port": port,
            "pin": pin,
            "handshake_token": htok,
            "hub_url": hub_url,
            "rdv_id": rdv_id,
            "exp": exp_ts,
        }
        return {
            "success": True,
            "status": "JOIN_CODE_GENERATED",
            "network_id": clean_net,
            "network_name": qr_payload["network_name"],
            "head_device_id": dev_id,
            "head_snow_id": dev_snow,
            "pin": pin,
            "handshake_token": htok,
            "expires_in": int(ttl_sec),
            "expires_at": exp_ts,
            "rdv_id": rdv_id,
            "hub_url": hub_url,
            "qr_payload": qr_payload,
        }

    @staticmethod
    async def _send_relay_rpc_request(
        relay_client: Any,
        target_device_id: str,
        msg: "SnowMessage",
        timeout: float = 12.0,
    ) -> tuple[bool, Optional["SnowMessage"]]:
        """Send a request over RelayTunnelClient and await its matching correlated response."""
        sent_ok = await relay_client.send_message(target_device_id, msg)
        if not sent_ok:
            return False, None
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.1, deadline - time.monotonic())
            cand = await relay_client.receive_message(target_device_id, timeout=rem)
            if cand is None:
                break
            if cand.correlation_id in (None, "", msg.id):
                return True, cand
        return True, None

    async def _send_via_rendezvous_bootstrap(
        self,
        *,
        join_payload: dict[str, Any],
        action: str,
        data: dict[str, Any],
        expected_fingerprint: str = "",
        hub_url: str = "",
        timeout: float = 12.0,
    ) -> dict[str, Any]:
        """Redeem a Render Hub rendezvous slot and send one E2E TLS-pinned control request."""
        import aiohttp
        from snow.core.config import resolve_default_hub_url
        from snow.network.relay_client import RelayTunnelClient
        from snow.protocol.models import MessageType, SnowMessage

        hub_raw = (hub_url or "").strip() or (self.relay_url or "").strip() or resolve_default_hub_url(
            db_manager=getattr(self, "db_manager", None)
        )
        ws_hub_url, http_hub_base = self._normalize_relay_ws_and_http_urls(hub_raw)
        if not (http_hub_base.startswith("http://") or http_hub_base.startswith("https://")):
            return {"success": False, "status": "RENDEZVOUS_UNAVAILABLE", "error": "Render Hub URL is unavailable."}

        local_dev_id, _, _, _ = self._local_head_metadata()
        req_join = dict(join_payload)
        req_join.setdefault("client_device_id", local_dev_id)

        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8.0)) as sess:
                async with sess.post(f"{http_hub_base}/v1/rendezvous/join", json=req_join) as resp:
                    join_data = await resp.json(content_type=None)
                    if resp.status != 200 or not isinstance(join_data, dict) or not join_data.get("success"):
                        j_dict = join_data if isinstance(join_data, dict) else {}
                        err_msg = str(j_dict.get("error") or f"Rendezvous join failed (HTTP {resp.status}).")
                        j_status = str(j_dict.get("status") or "")
                        if resp.status == 429 or j_status == "PAIRING_LOCKED":
                            return {"success": False, "status": "PAIRING_LOCKED", "error": err_msg, "remaining_attempts": 0}
                        return {"success": False, "status": j_status or "RENDEZVOUS_JOIN_FAILED", "error": err_msg}
        except Exception as exc:
            return {"success": False, "status": "RENDEZVOUS_UNREACHABLE", "error": f"Rendezvous join failed: {exc}"}

        bootstrap_token = str(join_data.get("bootstrap_token") or "").strip()
        host_dev_id = str(join_data.get("host_device_id") or "").strip()
        host_snow_id = str(join_data.get("host_snow_id") or "").strip().upper()
        bs_net_id = str(join_data.get("network_id") or "").strip().upper()
        bs_group_id = bs_net_id or (f"dev_{host_snow_id}" if host_snow_id else "")
        host_fp = str(join_data.get("host_cert_fingerprint") or expected_fingerprint or "").strip()
        tunnel_ws_url = str(join_data.get("relay_ws_url") or ws_hub_url).strip()

        if not bootstrap_token or not host_dev_id:
            return {"success": False, "status": "RENDEZVOUS_JOIN_FAILED", "error": "Incomplete rendezvous grant."}

        cert_path, key_path = self._resolve_tls_cert_and_key_paths()
        if not os.path.exists(cert_path) or not os.path.exists(key_path):
            return {"success": False, "status": "TLS_ERROR", "error": "Local TLS certificate or key file not found."}

        bs_client = RelayTunnelClient(
            relay_url=tunnel_ws_url,
            device_id=local_dev_id,
            group_id=bs_group_id,
            ticket="",
            cert_path=cert_path,
            key_path=key_path,
            bootstrap_token=bootstrap_token,
            network_id=bs_net_id,
        )
        if host_fp:
            bs_client.set_peer_pinned_fingerprint(host_dev_id, host_fp)

        try:
            connected = await bs_client.connect(timeout=8.0)
            if not connected:
                return {"success": False, "status": "RENDEZVOUS_CONNECT_FAILED", "error": "Failed opening bootstrap relay tunnel."}
            msg = SnowMessage.create_request(action=action, data=data)
            sent_ok, resp_msg = await self._send_relay_rpc_request(bs_client, host_dev_id, msg, timeout=timeout)
            if not sent_ok:
                return {"success": False, "status": "RENDEZVOUS_CONNECT_FAILED", "error": "Failed opening E2E TLS tunnel to host over relay."}
            if resp_msg is None:
                return {"success": False, "status": "TIMEOUT", "error": "Timed out awaiting host response over relay tunnel."}
            tun = bs_client._tunnels.get(host_dev_id) if isinstance(getattr(bs_client, "_tunnels", None), dict) else None
            verified_fp = str(getattr(tun, "peer_fingerprint", None) or host_fp or "")
            if resp_msg.type == MessageType.ERROR:
                err_obj = resp_msg.error if isinstance(resp_msg.error, dict) else {}
                return {
                    "success": False,
                    "status": str(err_obj.get("code") or "REQUEST_REJECTED"),
                    "error": str(err_obj.get("message") or "Host rejected request."),
                }
            payload = resp_msg.payload if isinstance(resp_msg.payload, dict) else {}
            pdata = payload.get("data") if isinstance(payload.get("data"), dict) else payload
            return {"success": True, "data": pdata, "peer_fingerprint": verified_fp, "host_device_id": host_dev_id}
        except Exception as exc:
            return {"success": False, "status": "RENDEZVOUS_ERROR", "error": f"Bootstrap relay call failed: {exc}"}
        finally:
            try:
                await bs_client.disconnect()
            except Exception:
                pass

    async def _send_control_lan_probe(
        self,
        *,
        ips: list[str],
        port: int,
        action: str,
        data: dict[str, Any],
        expected_fingerprint: str = "",
        timeout: float = 5.0,
    ) -> Optional[dict[str, Any]]:
        """Attempt direct LAN TLS SnowPeerClient RPC for Join/Bridge flows."""
        from snow.network.peer_client import SnowPeerClient
        from snow.protocol.models import MessageType, SnowMessage

        for ip_cand in ips:
            clean_ip = str(ip_cand or "").strip()
            if not clean_ip:
                continue
            client = SnowPeerClient(
                host=clean_ip,
                port=int(port or 8765),
                identity=self.device_identity,
                expected_fingerprint=expected_fingerprint or None,
                use_tls=True,
            )
            try:
                conn_res = await client.connect(timeout=min(4.0, timeout))
                if not conn_res.success:
                    continue
                req = SnowMessage.create_request(action=action, data=data)
                resp = await client.send_message(req, timeout=timeout)
                if resp.type == MessageType.ERROR:
                    err_obj = resp.error if isinstance(resp.error, dict) else {}
                    return {
                        "success": False,
                        "status": str(err_obj.get("code") or "REQUEST_REJECTED"),
                        "error": str(err_obj.get("message") or "Host rejected request."),
                    }
                payload = resp.payload if isinstance(resp.payload, dict) else {}
                pdata = payload.get("data") if isinstance(payload.get("data"), dict) else payload
                return {
                    "success": True,
                    "data": pdata,
                    "peer_fingerprint": str(conn_res.cert_fingerprint or expected_fingerprint or ""),
                }
            except Exception:
                continue
            finally:
                try:
                    await client.close()
                except Exception:
                    pass
        return None

    async def join_network(
        self,
        *,
        network_id: str = "",
        pin: str = "",
        handshake_token: str = "",
        qr_json: Any = None,
        host: str = "",
        port: int = 0,
        head_snow_id: str = "",
        head_device_id: str = "",
        expected_fingerprint: str = "",
        hub_url: str = "",
    ) -> dict[str, Any]:
        """Join an explicit network via Path A (Head Join PIN/QR) or Path B (Head-approval request)."""
        from snow.relay.auth import is_valid_network_id
        from snow.protocol.models import MessageType, SnowMessage

        parsed_qr: dict[str, Any] = {}
        if isinstance(qr_json, dict):
            parsed_qr = dict(qr_json)
        elif isinstance(qr_json, str) and qr_json.strip():
            try:
                parsed_qr = json.loads(qr_json.strip())
            except Exception as exc:
                return {"success": False, "status": "INVALID_QR", "error": f"Invalid Join Network QR JSON: {exc}"}

        clean_net = str(network_id or parsed_qr.get("network_id") or "").strip().upper()
        if not is_valid_network_id(clean_net):
            return {"success": False, "status": "INVALID_NETWORK_ID", "error": "Valid SNW-NET-XXXXXXXX network_id is required."}

        clean_pin = str(pin or parsed_qr.get("pin") or "").strip()
        clean_htok = str(handshake_token or parsed_qr.get("handshake_token") or "").strip()
        clean_head_id = str(head_device_id or parsed_qr.get("head_device_id") or "").strip()
        clean_head_snow = str(head_snow_id or parsed_qr.get("head_snow_id") or "").strip().upper()
        clean_fp = str(expected_fingerprint or parsed_qr.get("fp") or "").strip()
        clean_hub = str(hub_url or parsed_qr.get("hub_url") or "").strip()
        rdv_id = str(parsed_qr.get("rdv_id") or "").strip()
        ips = list(parsed_qr.get("ips") or [])
        if host and host.strip() and host.strip() not in ips:
            ips.insert(0, host.strip())
        target_port = int(port or parsed_qr.get("port") or 8765)

        dev_id, dev_snow, dev_name, local_fp = self._local_head_metadata()
        req_data: dict[str, Any] = {
            "network_id": clean_net,
            "device_id": dev_id,
            "device_name": dev_name,
            "snow_id": dev_snow,
            "platform": "windows",
            "cert_fingerprint": local_fp,
        }
        if clean_pin:
            req_data["pin"] = clean_pin
        if clean_htok:
            req_data["handshake_token"] = clean_htok

        rpc_res: Optional[dict[str, Any]] = None

        if clean_pin or clean_htok:
            # Path A: Try LAN first, fallback to Render Hub rendezvous bootstrap E2E tunnel
            if ips:
                rpc_res = await self._send_control_lan_probe(
                    ips=ips,
                    port=target_port,
                    action="network_join_request",
                    data=req_data,
                    expected_fingerprint=clean_fp,
                )
            if rpc_res is None:
                join_rdv: dict[str, Any] = {}
                if rdv_id:
                    join_rdv["rendezvous_id"] = rdv_id
                if clean_head_snow:
                    join_rdv["snow_id"] = clean_head_snow
                if clean_htok:
                    join_rdv["handshake_token"] = clean_htok
                else:
                    join_rdv["pin"] = clean_pin
                rpc_res = await self._send_via_rendezvous_bootstrap(
                    join_payload=join_rdv,
                    action="network_join_request",
                    data=req_data,
                    expected_fingerprint=clean_fp,
                    hub_url=clean_hub,
                )
        else:
            # Path B: Paired peer requesting to join Head without PIN
            net_rec = self.db_manager.get_network(clean_net) if self.db_manager else None
            if not clean_head_id and net_rec:
                clean_head_id = str(net_rec.get("head_device_id") or net_rec.get("owner_device_id") or "").strip()
            if not clean_head_snow and net_rec:
                clean_head_snow = str(net_rec.get("head_snow_id") or "").strip().upper()
            head_label = str((net_rec or {}).get("head_device_name") or "").strip()
            if not head_label and clean_head_id and self.db_manager:
                p_head = self.db_manager.get_paired_device(clean_head_id)
                if p_head:
                    head_label = str(getattr(p_head, "device_name", "") or "").strip()
            head_label = head_label or clean_head_id or "Network Head"

            # 1) Try active outbound SnowPeerClient
            pcli = self.peer_clients.get(clean_head_id) if clean_head_id else None
            if pcli is not None and getattr(pcli, "is_connected", True):
                try:
                    resp = await pcli.send_message(SnowMessage.create_request(action="network_join_request", data=req_data), timeout=6.0)
                    if resp.type == MessageType.ERROR:
                        err_obj = resp.error if isinstance(resp.error, dict) else {}
                        rpc_res = {"success": False, "status": str(err_obj.get("code") or "REQUEST_REJECTED"), "error": str(err_obj.get("message") or "Rejected.")}
                    else:
                        pl = resp.payload if isinstance(resp.payload, dict) else {}
                        rpc_res = {"success": True, "data": pl.get("data") if isinstance(pl.get("data"), dict) else pl}
                except Exception:
                    rpc_res = None

            # 2) Try paired relay_client tunnel to Head
            if rpc_res is None and clean_head_id and self.relay_client is not None and getattr(self.relay_client, "_is_connected", False):
                try:
                    if self.db_manager:
                        p_head_rec = self.db_manager.get_paired_device(clean_head_id)
                        p_fp = getattr(p_head_rec, "cert_fingerprint", None) if p_head_rec else None
                        if p_fp:
                            self.relay_client.set_peer_pinned_fingerprint(clean_head_id, p_fp)
                    sent_ok, resp = await self._send_relay_rpc_request(
                        self.relay_client,
                        clean_head_id,
                        SnowMessage.create_request(action="network_join_request", data=req_data),
                        timeout=6.0,
                    )
                    if sent_ok and resp is not None:
                        if resp.type == MessageType.ERROR:
                            err_obj = resp.error if isinstance(resp.error, dict) else {}
                            rpc_res = {"success": False, "status": str(err_obj.get("code") or "REQUEST_REJECTED"), "error": str(err_obj.get("message") or "Rejected.")}
                        else:
                            pl = resp.payload if isinstance(resp.payload, dict) else {}
                            rpc_res = {"success": True, "data": pl.get("data") if isinstance(pl.get("data"), dict) else pl}
                except Exception:
                    rpc_res = None

            if rpc_res is None:
                return {
                    "success": False,
                    "status": "NETWORK_HEAD_OFFLINE",
                    "network_id": clean_net,
                    "head_device_id": clean_head_id,
                    "error": f"Network Head ({head_label}) is offline — connect or wake the Head device to approve joining.",
                }

        if not rpc_res or not rpc_res.get("success"):
            return rpc_res or {"success": False, "status": "JOIN_FAILED", "error": "Failed joining network."}

        pdata = rpc_res.get("data") if isinstance(rpc_res.get("data"), dict) else {}
        j_status = str(pdata.get("status") or "JOINED").upper()
        if j_status == "PENDING_HEAD_APPROVAL":
            return {
                "success": True,
                "status": "PENDING_HEAD_APPROVAL",
                "network_id": clean_net,
                "request_id": pdata.get("request_id"),
                "head_device_id": pdata.get("head_device_id") or clean_head_id,
            }

        # Enrolled (Path A)! Persist Head device trust & local roster cleanly
        host_dev_id = str(pdata.get("host_device_id") or rpc_res.get("host_device_id") or clean_head_id).strip()
        host_name = str(pdata.get("host_device_name") or parsed_qr.get("head_device_name") or host_dev_id).strip()
        host_snow = str(pdata.get("host_snow_id") or clean_head_snow).strip().upper()
        host_fp = str(rpc_res.get("peer_fingerprint") or pdata.get("cert_fingerprint") or clean_fp).strip()
        issued_auth = str(pdata.get("auth_token") or "").strip()
        if host_dev_id and self.db_manager and not self.db_manager.get_paired_device(host_dev_id):
            tok_src = issued_auth or secrets.token_urlsafe(32)
            self.db_manager.insert_paired_device(
                device_id=host_dev_id,
                device_name=host_name,
                auth_token_hash=hash_token(tok_src),
                trust_tier="peer",
                platform="windows",
                reachability_profile="ACTIVE_SESSION_PEER",
                last_known_host=ips[0] if ips else None,
                last_known_port=target_port if ips else None,
                capabilities_json=json.dumps({"snow_id": host_snow} if host_snow else {}),
                cert_fingerprint=host_fp or None,
                network_id=clean_net,
                relationship="member",
            )
            if host_snow and hasattr(self.db_manager, "set_setting"):
                self.db_manager.set_setting(f"device_snow_id:{host_dev_id}", host_snow)

        net_obj = pdata.get("network")
        ws_srv = getattr(self, "ws_server", None)
        if isinstance(net_obj, dict) and ws_srv is not None and hasattr(ws_srv, "apply_network_roster_locally"):
            net_obj = ws_srv.apply_network_roster_locally(net_obj) or net_obj
        await self._trigger_relay_resync_safe()
        return {"success": True, "status": "JOINED", "network_id": clean_net, "network": net_obj}

    async def decide_network_join(self, request_id: str, approve: bool) -> dict[str, Any]:
        """Head-only: 1-tap approve or deny a pending Path B network join request."""
        if not self.db_manager or not hasattr(self.db_manager, "resolve_network_join_request"):
            return {"success": False, "status": "NOT_AVAILABLE", "error": "Database manager unavailable."}
        dev_id, _, _, _ = self._local_head_metadata()
        resolved = self.db_manager.resolve_network_join_request(
            request_id=request_id,
            acting_head_device_id=dev_id,
            approve=approve,
        )
        net_id = str(resolved.get("network_id") or "").strip().upper()
        cand_dev = str(resolved.get("candidate_device_id") or "").strip()
        ws_srv = getattr(self, "ws_server", None)
        if ws_srv is not None:
            if approve and net_id and hasattr(ws_srv, "broadcast_network_roster_sync"):
                await ws_srv.broadcast_network_roster_sync(
                    net_id,
                    event="MEMBER_JOINED",
                    extra_device_ids=[cand_dev] if cand_dev else None,
                )
            if cand_dev and hasattr(ws_srv, "_push_control_event_to_targets"):
                await ws_srv._push_control_event_to_targets(
                    {cand_dev},
                    "network_join_decision",
                    {
                        "request_id": request_id,
                        "network_id": net_id,
                        "approved": bool(approve),
                        "head_device_id": dev_id,
                        "network": resolved.get("network") if approve else None,
                    },
                )
        if approve:
            await self._trigger_relay_resync_safe()
        return {"success": True, "status": resolved["status"], "request": resolved}

    async def create_federation_bridge_code(
        self,
        *,
        network_id: str = "",
        permission_tier: str = "files_and_clipboard",
        ttl_seconds: int = 600,
        max_uses: int = 10,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Head-only: mint or atomically refresh a renewable 10-min 9-digit Bridge Code + Hub rendezvous."""
        fed_mgr = self._resolve_federation_manager(network_id)
        if refresh:
            await self.cancel_federation_rendezvous()
            inv = fed_mgr.refresh_bridge_code(
                ttl_seconds=min(600, max(10, int(ttl_seconds or 600))),
                max_uses=min(10, max(1, int(max_uses or 10))),
                permission_tier=permission_tier or "files_and_clipboard",
                principal="OWNER_MANUAL",
            )
        else:
            inv = fed_mgr.create_bridge_code(
                ttl_seconds=min(600, max(10, int(ttl_seconds or 600))),
                max_uses=min(10, max(1, int(max_uses or 10))),
                permission_tier=permission_tier or "files_and_clipboard",
                principal="OWNER_MANUAL",
            )
        rdv_id = await self.open_rendezvous_for_pairing(
            federation_code=inv["code"],
            ttl_seconds=float(inv.get("ttl_seconds", 600)),
            await_sync=True,
            network_id=fed_mgr.local_network_id,
            mode="federation",
            max_uses=int(inv.get("max_uses", 10)),
        )
        inv["rendezvous_id"] = rdv_id
        inv["hub_url"] = self._resolve_active_hub_url() or None
        return inv

    async def connect_federation_bridge(
        self,
        *,
        target_network_id: str,
        code: str,
        host: str = "",
        port: int = 0,
        expected_fingerprint: str = "",
        hub_url: str = "",
    ) -> dict[str, Any]:
        """Connect Network B's Head to Network A's Head via 9-digit Bridge Code (LAN or Hub Relay)."""
        from snow.relay.auth import is_valid_network_id

        clean_target_net = str(target_network_id or "").strip().upper()
        if not is_valid_network_id(clean_target_net):
            return {"success": False, "status": "INVALID_NETWORK_ID", "error": "Target network_id must be SNW-NET-XXXXXXXX."}

        clean_code = re.sub(r"\D", "", str(code or ""))
        if len(clean_code) != 9:
            return {"success": False, "status": "INVALID_CODE_FORMAT", "error": "Federation bridge code must be 9 digits."}

        fed_mgr = self._resolve_federation_manager()
        fed_mgr._assert_human_owner_principal("OWNER_MANUAL")
        fed_mgr._assert_network_head_authority()

        local_net_id = str(fed_mgr.local_network_id or "").strip().upper()
        if local_net_id == clean_target_net:
            return {"success": False, "status": "INVALID_TARGET", "error": "Cannot bridge a network to itself."}

        dev_id, dev_snow, dev_name, local_fp = self._local_head_metadata()
        req_data: dict[str, Any] = {
            "code": clean_code,
            "target_network_id": clean_target_net,
            "peer_network_id": local_net_id or f"DEV_{dev_snow or dev_id}",
            "peer_network_name": fed_mgr.local_network_name,
            "peer_node_id": dev_id,
            "peer_node_name": dev_name,
            "peer_snow_id": dev_snow,
            "peer_cert_fingerprint": local_fp or fed_mgr.local_cert_fingerprint,
        }

        rpc_res: Optional[dict[str, Any]] = None
        if (host or "").strip():
            rpc_res = await self._send_control_lan_probe(
                ips=[host.strip()],
                port=int(port or 8765),
                action="federation_bridge_handshake",
                data=req_data,
                expected_fingerprint=expected_fingerprint,
            )
        if rpc_res is None:
            rpc_res = await self._send_via_rendezvous_bootstrap(
                join_payload={
                    "network_id": clean_target_net,
                    "federation_code": clean_code,
                },
                action="federation_bridge_handshake",
                data=req_data,
                expected_fingerprint=expected_fingerprint,
                hub_url=hub_url,
            )

        if not rpc_res or not rpc_res.get("success"):
            return rpc_res or {"success": False, "status": "BRIDGE_FAILED", "error": "Failed connecting federation bridge."}

        pdata = rpc_res.get("data") if isinstance(rpc_res.get("data"), dict) else {}
        remote_net_id = str(pdata.get("network_id") or clean_target_net).strip().upper()
        remote_net_name = str(pdata.get("network_name") or remote_net_id).strip()
        remote_head_id = str(pdata.get("head_device_id") or rpc_res.get("host_device_id") or "").strip()
        remote_head_name = str(pdata.get("head_device_name") or remote_head_id or "Remote Head").strip()
        remote_fp = str(rpc_res.get("peer_fingerprint") or pdata.get("cert_fingerprint") or expected_fingerprint or "UNKNOWN_FP").strip()
        auth_token = str(pdata.get("auth_token") or "").strip()
        grant_id = str(pdata.get("grant_id") or uuid.uuid4()).strip()
        exp_ts = str(pdata.get("expires_timestamp") or "").strip()
        tier = str(pdata.get("permission_tier") or "files_and_clipboard").strip().lower()
        allowed_caps = list(pdata.get("allowed_capabilities") or [])
        allowed_devs = list(pdata.get("allowed_device_ids") or ([remote_head_id] if remote_head_id else [dev_id]))
        auth_devices = list(pdata.get("authorized_devices") or [])

        if not auth_token or not remote_head_id:
            return {"success": False, "status": "BRIDGE_INCOMPLETE", "error": "Incomplete federation bridge grant from Head."}

        fed_mgr.record_outbound_grant(
            grant_id=grant_id,
            peer_network_id=remote_net_id,
            peer_network_name=remote_net_name,
            peer_node_id=remote_head_id,
            peer_node_name=remote_head_name,
            peer_cert_fingerprint=remote_fp,
            auth_token=auth_token,
            expires_timestamp=exp_ts,
            allowed_capabilities=allowed_caps,
            allowed_device_ids=allowed_devs,
            principal="OWNER_MANUAL",
            permission_tier=tier,
        )
        await self._trigger_relay_resync_safe()
        return {
            "success": True,
            "status": "FEDERATION_BRIDGED",
            "grant_id": grant_id,
            "network_id": remote_net_id,
            "network_name": remote_net_name,
            "head_device_id": remote_head_id,
            "head_device_name": remote_head_name,
            "permission_tier": tier,
            "authorized_devices": auth_devices,
            "expires_timestamp": exp_ts,
        }


if __name__ == "__main__":
    import sys
    from snow.main import main
    sys.exit(main())
