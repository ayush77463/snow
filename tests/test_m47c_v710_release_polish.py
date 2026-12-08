from __future__ import annotations

import asyncio
import inspect
import json
import os
import sqlite3
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestM47CDbRelayAndCoreFixes(unittest.TestCase):
    """Verify M4.7C DB v8->v9 migration repair, SNOW ID lookups, relay actions, and SNW-NET resolution."""

    def test_schema_v8_to_v9_migration_preserves_role_and_endpoints_and_repairs_broken_v9(self) -> None:
        from snow.security.db import DatabaseManager, SCHEMA_VERSION

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "v8_legacy.db"
            conn = sqlite3.connect(db_path)
            conn.execute(
                """
                CREATE TABLE paired_devices (
                    device_id TEXT PRIMARY KEY,
                    device_name TEXT NOT NULL,
                    pairing_timestamp TEXT NOT NULL,
                    last_seen_timestamp TEXT NOT NULL,
                    auth_token_hash TEXT UNIQUE NOT NULL,
                    trust_tier TEXT NOT NULL DEFAULT 'peer',
                    platform TEXT NOT NULL DEFAULT 'android',
                    reachability_profile TEXT NOT NULL DEFAULT 'ACTIVE_SESSION_PEER',
                    last_known_host TEXT,
                    last_known_port INTEGER DEFAULT 8765,
                    capabilities_json TEXT NOT NULL DEFAULT '{}',
                    role TEXT NOT NULL DEFAULT 'member',
                    cert_fingerprint TEXT,
                    endpoints_json TEXT NOT NULL DEFAULT '[]',
                    connection_mode TEXT NOT NULL DEFAULT 'auto',
                    network_id TEXT,
                    relationship TEXT NOT NULL DEFAULT 'member' CHECK (relationship IN ('member', 'external_network'))
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE networks (
                    network_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    owner_device_id TEXT NOT NULL,
                    created_timestamp TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE'
                );
                """
            )
            conn.execute(
                """
                INSERT INTO paired_devices (
                    device_id, device_name, pairing_timestamp, last_seen_timestamp,
                    auth_token_hash, trust_tier, platform, role, endpoints_json
                ) VALUES (
                    'dev-1', 'Phone One', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z',
                    'hash-123', 'peer', 'android', 'member', '[{"host":"192.168.1.10","port":8767}]'
                );
                """
            )
            conn.execute("PRAGMA user_version = 8;")
            conn.commit()
            conn.close()

            mgr = DatabaseManager(db_path)
            with mgr._get_connection() as c:
                cols = {row["name"] for row in c.execute("PRAGMA table_info(paired_devices);").fetchall()}
                ver = c.execute("PRAGMA user_version;").fetchone()[0]
            self.assertEqual(SCHEMA_VERSION, ver)
            self.assertIn("role", cols)
            self.assertIn("endpoints_json", cols)
            self.assertIn("cert_fingerprint", cols)
            self.assertIn("permission_profile", cols)

            # Inserting a new paired device succeeds without SQLite column errors
            rec = mgr.insert_paired_device(
                device_id="dev-2",
                device_name="Phone Two",
                auth_token_hash="hash-456",
                platform="android",
                role="peer",
                endpoints_json='[{"host":"192.168.1.50","port":8767}]',
                relationship="direct_peer",
            )
            self.assertEqual(rec.device_id, "dev-2")
            self.assertEqual(rec.role, "peer")
            self.assertIn("192.168.1.50", rec.endpoints_json)

            # Simulate a pre-fix migrated v9 DB missing role/endpoints_json and ensure idempotent post-check repairs it
            conn2 = sqlite3.connect(db_path)
            conn2.execute("ALTER TABLE paired_devices DROP COLUMN endpoints_json;")
            conn2.execute("ALTER TABLE paired_devices DROP COLUMN role;")
            conn2.commit()
            conn2.close()

            mgr2 = DatabaseManager(db_path)
            with mgr2._get_connection() as c2:
                cols2 = {row["name"] for row in c2.execute("PRAGMA table_info(paired_devices);").fetchall()}
            self.assertIn("endpoints_json", cols2)
            self.assertIn("role", cols2)

    def test_get_paired_peer_snow_ids_reads_device_snow_id_and_fallback(self) -> None:
        from snow.core.server import SnowCoreServer

        fake = types.SimpleNamespace()
        fake.db_manager = MagicMock()
        dev_a = types.SimpleNamespace(device_id="dev-a", snow_id="")
        dev_b = types.SimpleNamespace(device_id="dev-b", snow_id="snw-bbbb-2222")
        dev_c = types.SimpleNamespace(device_id="dev-c", snow_id="")
        fake.db_manager.list_paired_devices.return_value = [dev_a, dev_b, dev_c]
        store = {
            "device_snow_id:dev-a": "snw-aaaa-1111",
            "peer_snow_id:dev-c": "snw-cccc-3333",
        }
        fake.db_manager.get_setting.side_effect = lambda key, default=None: store.get(key, default)

        res = SnowCoreServer._get_paired_peer_snow_ids(fake)
        self.assertEqual(set(res), {"SNW-AAAA-1111", "SNW-BBBB-2222", "SNW-CCCC-3333"})

    def test_relay_dispatch_includes_desktop_exec_and_windows_lock_screen(self) -> None:
        from snow.core.server import SnowCoreServer

        src = inspect.getsource(SnowCoreServer._handle_incoming_relay_request)
        self.assertIn('"desktop_exec"', src)
        self.assertIn('"windows_lock_screen"', src)
        self.assertIn('"snow_windows_lock_screen"', src)

    def test_directory_resolve_accepts_network_id_authorized_and_unauthorized(self) -> None:
        from snow.relay.server import RelayConfig, SnowRelayServer

        relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0))
        net_id = "SNW-NET-1234ABCD"
        host_snow = "SNW-HOST-1111"
        host_dev = "pc-host-1"
        other_snow = "SNW-PEER-2222"
        member_snow = "SNW-MEMB-3333"

        fake_ws = types.SimpleNamespace(closed=False)
        relay._snow_routes[host_snow] = {
            "ws": fake_ws,
            "data_ws": None,
            "mcp_ws": None,
            "snow_id": host_snow,
            "device_id": host_dev,
            "device_name": "Windows Desktop",
            "device_type": "windows",
            "network_id": net_id,
            "network_ids": [net_id],
            "last_seen": time.time(),
        }

        async def _run() -> None:
            # 1. Authorized member gets 200 is_network=True + members list
            req_auth = MagicMock()
            req_auth.remote = "127.0.0.1"
            req_auth.scheme = "https"
            req_auth.host = "relay.example"
            req_auth.match_info = {"snow_id": net_id}
            req_auth.headers = {"Authorization": "Bearer tok-m"}
            with patch.object(
                relay,
                "_authenticate_hub_or_control",
                return_value=(True, None, {"snow_id": member_snow, "network_id": net_id, "network_ids": [net_id], "auth_kind": "device"}),
            ):
                resp_ok = await relay.handle_directory_resolve(req_auth)
            self.assertEqual(resp_ok.status, 200)
            body_ok = json.loads(resp_ok.text)
            self.assertTrue(body_ok.get("is_network"))
            self.assertEqual(body_ok.get("network_id"), net_id)
            self.assertTrue(any(m.get("snow_id") == host_snow for m in body_ok.get("members", [])))

            # 2. Unauthorized caller gets 403 requires_pin=True when online host exists on network
            req_unauth = MagicMock()
            req_unauth.remote = "127.0.0.1"
            req_unauth.scheme = "https"
            req_unauth.host = "relay.example"
            req_unauth.match_info = {"snow_id": net_id}
            req_unauth.headers = {"Authorization": "Bearer tok-o"}
            with patch.object(
                relay,
                "_authenticate_hub_or_control",
                return_value=(True, None, {"snow_id": other_snow, "network_id": "SNW-NET-OTHER999", "auth_kind": "device"}),
            ):
                resp_403 = await relay.handle_directory_resolve(req_unauth)
            self.assertEqual(resp_403.status, 403)
            body_403 = json.loads(resp_403.text)
            self.assertTrue(body_403.get("requires_pin"))
            self.assertIn("PIN verification required", body_403.get("error", ""))

        asyncio.run(_run())


class TestM47CScreenTransferAndClipboard(unittest.TestCase):
    """Verify M4.7C 1080p screen ACLs, outbound transfer non-duplication, and PC Win+V deduplication."""

    def test_http_screen_privacy_ownership_stale_expiry_and_15mib_cap(self) -> None:
        from snow.core.config import CoreConfig
        from snow.security.db import DatabaseManager
        from snow.transfer.http_server import (
            MAX_SCREEN_FRAME_BYTES,
            STALE_SCREEN_SESSION_SECONDS,
            SnowHttpTransferServer,
        )
        from snow.transfer.storage import TransferStorageManager

        self.assertEqual(MAX_SCREEN_FRAME_BYTES, 1536 * 1024)
        self.assertEqual(STALE_SCREEN_SESSION_SECONDS, 15.0)

        with tempfile.TemporaryDirectory() as tmp:
            SnowHttpTransferServer._screen_sessions.clear()
            db = DatabaseManager(Path(tmp) / "http_test.db")
            db.insert_paired_device("sender-a", "Sender A", "hash-sa", permission_profile="full_control") if "permission_profile" in inspect.signature(db.insert_paired_device).parameters else db.insert_paired_device("sender-a", "Sender A", "hash-sa")
            db.insert_paired_device("phone-c", "Phone C", "hash-pc")
            with db._get_connection() as c:
                c.execute("UPDATE paired_devices SET permission_profile = 'full_control' WHERE device_id IN ('sender-a', 'phone-c');")

            srv = SnowHttpTransferServer(
                config=CoreConfig(),
                db_manager=db,
                transfer_manager=MagicMock(),
                storage_manager=TransferStorageManager(Path(tmp)),
            )
            SnowHttpTransferServer.publish_screen_frame(
                sender_device_id="sender-a",
                frame_bytes=b"\xff\xd8\x01\x02\xff\xd9",
                meta={
                    "sender_name": "Sender A",
                    "sender_platform": "windows",
                    "session_id": "sess-1",
                    "frame_seq": 1,
                    "width": 1920,
                    "height": 1080,
                    "fps": 12.0,
                    "target_device_ids": ["phone-b"],
                },
            )

            # Recipient ACL filtering
            visible_b = SnowHttpTransferServer.list_active_screen_streams(requester_device_id="phone-b")
            visible_c = SnowHttpTransferServer.list_active_screen_streams(requester_device_id="phone-c")
            self.assertEqual(len(visible_b), 1)
            self.assertEqual(len(visible_c), 0)

            async def _check_stop() -> None:
                req_forbidden = MagicMock()
                req_forbidden.get = lambda k, d=None: "phone-c" if k == "device_id" else d
                req_forbidden.query = {"sender_id": "sender-a"}
                req_forbidden.headers = {"X-Snow-Device-Id": "phone-c"}
                req_forbidden.can_read_body = False
                resp_403 = await srv.handle_screen_stop(req_forbidden)
                self.assertEqual(resp_403.status, 403)

                req_owner = MagicMock()
                req_owner.get = lambda k, d=None: "sender-a" if k == "device_id" else d
                req_owner.query = {"sender_id": "sender-a"}
                req_owner.headers = {"X-Snow-Device-Id": "sender-a"}
                req_owner.can_read_body = False
                resp_200 = await srv.handle_screen_stop(req_owner)
                self.assertEqual(resp_200.status, 200)

            asyncio.run(_check_stop())

            # Stale expiry > 15s
            SnowHttpTransferServer.publish_screen_frame(
                sender_device_id="sender-stale",
                frame_bytes=b"\xff\xd8\x01\x02\xff\xd9",
                meta={
                    "sender_name": "Stale Sender",
                    "sender_platform": "android",
                    "session_id": "sess-stale",
                    "frame_seq": 2,
                },
            )
            SnowHttpTransferServer._screen_sessions["sender-stale"]["timestamp"] = time.time() - 20.0
            self.assertEqual(len(SnowHttpTransferServer.list_active_screen_streams()), 0)
            SnowHttpTransferServer._screen_sessions.clear()

    def test_windows_screen_stream_profiles_and_fps_constants(self) -> None:
        from snow.capabilities.windows.screen_stream import (
            DEFAULT_PC_STREAM_FPS,
            MAX_PC_STREAM_FPS,
            MAX_SCREEN_FRAME_BYTES,
            RELAY_MAX_SCREEN_FRAME_BYTES,
            SCREEN_QUALITY_PROFILES,
            resolve_screen_quality_profile,
        )

        self.assertEqual(DEFAULT_PC_STREAM_FPS, 12.0)
        self.assertEqual(MAX_PC_STREAM_FPS, 20.0)
        self.assertEqual(MAX_SCREEN_FRAME_BYTES, 1536 * 1024)
        self.assertEqual(RELAY_MAX_SCREEN_FRAME_BYTES, 512 * 1024)
        self.assertIn("data_saver", SCREEN_QUALITY_PROFILES)
        self.assertIn("balanced", SCREEN_QUALITY_PROFILES)
        self.assertIn("smooth_hd", SCREEN_QUALITY_PROFILES)
        self.assertEqual(resolve_screen_quality_profile("smooth_hd")["max_long_edge"], 1920)
        self.assertEqual(resolve_screen_quality_profile("smooth_hd")["fps"], 20.0)

    def test_outbound_pc_send_does_not_copy_into_pc_transfer_dir_and_unlinks_temp_upload(self) -> None:
        from snow.core.ipc import SnowIpcServer
        from snow.protocol import MessageType, SnowMessage

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            incoming_dir = root / "pc_transfer_dir"
            incoming_dir.mkdir()
            src_dir = root / "user_docs"
            src_dir.mkdir()
            source_file = src_dir / "presentation.pdf"
            source_file.write_bytes(b"pdf-content-m47c")

            web_stage_dir = Path(tempfile.gettempdir()) / "snow_web_uploads"
            web_stage_dir.mkdir(parents=True, exist_ok=True)
            staged_temp = web_stage_dir / f"m47c_test_{os.getpid()}.bin"
            staged_temp.write_bytes(b"staged-web-upload")

            created_records = []

            class DummyRecord:
                def __init__(self, **kw):
                    self.transfer_id = "tx-m47c-1"
                    self.file_path = kw.get("file_path") or ""
                    self.file_name = kw["file_name"]
                    self.file_size = kw["file_size"]
                    self.sha256 = kw["sha256"]
                    self.status = types.SimpleNamespace(value="COMPLETED")

            def _create_transfer(**kw):
                rec = DummyRecord(**kw)
                created_records.append(rec)
                return rec

            ok_resp = SnowMessage.create_response(
                correlation_id="m1",
                payload={"status": "success"},
            )
            core_mock = types.SimpleNamespace(
                db_manager=types.SimpleNamespace(get_paired_device=lambda dev_id: True),
                windows_files=types.SimpleNamespace(resolve_safe_path=lambda p, must_exist=True: (Path(p), None)),
                storage_manager=types.SimpleNamespace(root_dir=incoming_dir),
                transfer_manager=types.SimpleNamespace(
                    list_transfers_for_device=lambda d: [],
                    create_transfer=_create_transfer,
                    get_transfer=lambda tid: created_records[-1],
                    complete_transfer=lambda tid: None,
                    fail_transfer=lambda tid, err="": None,
                    mark_failed=lambda *a, **k: None,
                ),
                config=types.SimpleNamespace(transfer_port=8766, max_transfer_size=16 * 1024 * 1024 * 1024),
                http_transfer_server=types.SimpleNamespace(bound_port=8766),
                session_manager=types.SimpleNamespace(
                    get_session_by_device=lambda dev_id: types.SimpleNamespace(device_id=dev_id, connection_id="c1")
                ),
                connection_manager=types.SimpleNamespace(
                    get=lambda cid: types.SimpleNamespace(is_active=True)
                ),
                ws_server=types.SimpleNamespace(send_request=AsyncMock(return_value=ok_resp)),
                session_router=None,
            )

            fake_ipc = SnowIpcServer.__new__(SnowIpcServer)
            fake_ipc.core_server = core_mock
            fake_ipc._async_transfer_tasks = {}

            async def _run() -> None:
                # 1. Existing local PC file: must serve directly from source_file without copying into incoming_dir
                res_local = await fake_ipc._handle_android_file_send({"device_id": "phone-1", "file_path": str(source_file)})
                self.assertTrue(res_local["success"], res_local)
                self.assertEqual(Path(created_records[-1].file_path).resolve(), source_file.resolve())
                self.assertFalse((incoming_dir / "presentation.pdf").exists())

                # 2. Staged Web upload: keeps in snow_web_uploads during serve (never copied to incoming_dir) and unlinks cleanly in finally
                res_web = await fake_ipc._handle_android_file_send({"device_id": "phone-1", "file_path": str(staged_temp), "staged_handoff": True})
                self.assertTrue(res_web["success"], res_web)
                self.assertFalse((incoming_dir / staged_temp.name).exists())
                self.assertFalse(staged_temp.exists())

            try:
                asyncio.run(_run())
            finally:
                if staged_temp.exists():
                    staged_temp.unlink()

    def test_web_app_js_monotonic_progress_and_picker_timeout(self) -> None:
        app_js = (REPO_ROOT / "src" / "snow" / "web" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("Staging on PC", app_js)
        self.assertIn("Delivering to", app_js)
        self.assertIn("120000", app_js)
        self.assertIn("pc-share-quality-pills", app_js)

    def test_pc_clipboard_canonical_sha256_and_exclude_self_device(self) -> None:
        from snow.network.ws_server import SnowWebSocketServer

        src_broadcast = inspect.getsource(SnowWebSocketServer._broadcast_clipboard_update_locked)
        self.assertIn('source_device_id="desktop_windows"', src_broadcast)
        self.assertIn("exclude_device_id=", src_broadcast)
        self.assertIn("canonical_sha256", src_broadcast)
        self.assertIn("_record_snow_clipboard_write", src_broadcast)

        ws = SnowWebSocketServer.__new__(SnowWebSocketServer)
        ws._last_processed_clipboard_hash = ""
        ws._last_processed_canonical_hash = ""
        ws._last_processed_clipboard_at = 0.0
        ws._last_snow_write_hydrated = False
        ws.db_manager = None
        ws._record_snow_clipboard_write("raw123", "canon456")
        self.assertEqual(ws._last_processed_clipboard_hash, "raw123")
        self.assertEqual(ws._last_processed_canonical_hash, "canon456")


class TestM47CMcp68ToolsMutexAndVersion(unittest.TestCase):
    """Verify 70 MCP tools, power approval gate, URL guard, tray mutex, and v7.1.0 parity."""

    def test_all_68_mcp_tools_registered_and_validated(self) -> None:
        from snow.mcp.registry import CAPABILITY_REGISTRY, validate_registry
        from snow.mcp.tools import ALL_TOOL_NAMES
        from snow.mcp.server import create_snow_mcp_server
        from snow.capabilities.windows.system import WindowsSystemControls
        from snow.capabilities.engine import CapabilityEngine, CapabilityRequest, ExecutionContext, ExecutionPrincipal

        ok, errs = validate_registry()
        self.assertTrue(ok, errs)
        self.assertEqual(len(CAPABILITY_REGISTRY), 70)
        self.assertEqual(len(ALL_TOOL_NAMES), 70)
        srv = create_snow_mcp_server()
        srv_tools = asyncio.run(srv.list_tools())
        self.assertEqual(len(srv_tools), 70)
        for tool_name in (
            "snow_device_storage_summary",
            "snow_windows_network_info",
            "snow_android_open_url",
            "snow_windows_power_action",
            "snow_connection_diagnostics",
            "snow_workflow_manage",
            "snow_smart_files",
            "snow_clipboard_search",
        ):
            self.assertIn(tool_name, CAPABILITY_REGISTRY)

        pwr_meta = CAPABILITY_REGISTRY["snow_windows_power_action"]
        self.assertTrue(pwr_meta.requires_approval)
        self.assertTrue(pwr_meta.destructive_hint)

        ctl = WindowsSystemControls(power_action_fn=lambda a, d: {"success": True, "status": "SUCCESS", "action": a, "delay_seconds": d})
        bad_pwr = ctl.execute_power_action_sync("format_disk")
        self.assertFalse(bad_pwr["success"])

        good_pwr = ctl.execute_power_action_sync("sleep", delay_seconds=3)
        self.assertTrue(good_pwr["success"])
        self.assertEqual(good_pwr["action"], "sleep")

        engine = CapabilityEngine()

        async def _check_engine() -> None:
            ctx = ExecutionContext(principal=ExecutionPrincipal.AI_MCP)
            res = await engine.execute(CapabilityRequest(action="windows_power_action", params={"action": "sleep"}), ctx=ctx)
            self.assertFalse(res.success)

            bad_url = await engine.execute(
                CapabilityRequest(action="android_open_url", params={"url": "file:///etc/passwd"}),
                ctx=ExecutionContext(principal=ExecutionPrincipal.OWNER_MANUAL),
            )
            self.assertFalse(bad_url.success)

        asyncio.run(_check_engine())

    def test_tray_single_instance_mutex_exits_when_already_exists(self) -> None:
        from snow.tray.app import SnowTrayApp

        app = SnowTrayApp()
        fake_kernel32 = MagicMock()
        fake_kernel32.CreateMutexW.return_value = 99
        fake_kernel32.GetLastError.return_value = 183  # ERROR_ALREADY_EXISTS
        acquired = app._acquire_single_instance_mutex(kernel32_override=fake_kernel32)
        self.assertFalse(acquired)

    def test_v710_version_parity_across_python_android_and_packaging(self) -> None:
        import snow
        from snow.core.config import CoreConfig

        self.assertEqual(snow.__version__, "7.1.4")
        self.assertEqual(CoreConfig().version, "7.1.4")

        iss = (REPO_ROOT / "packaging" / "windows" / "snow_setup.iss").read_text(encoding="utf-8")
        self.assertIn("7.1.4", iss)
        self.assertIn("PrepareToInstall", iss)

        gradle = (REPO_ROOT / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8")
        self.assertTrue("versionCode = 10" in gradle or "versionCode = 9" in gradle)
        self.assertTrue('versionName = "7.1.4"' in gradle or 'versionName = "7.1.3"' in gradle)


class TestV710ClosureAuditFixesAndCompositeTools(unittest.TestCase):
    """Verify final v7.1.0 closure bugfixes and the 4 new composite productivity tools (65..68)."""

    def test_audit_fix_windows_network_info_usb_watcher_and_port_and_files_clean(self) -> None:
        from snow.capabilities.engine import CapabilityEngine, CapabilityRequest, ExecutionContext, ExecutionPrincipal

        files_src = (REPO_ROOT / "src" / "snow" / "capabilities" / "windows" / "files.py").read_text(encoding="utf-8")
        self.assertNotIn("except Exception:\n                pass\n                pass", files_src)

        fake_core = types.SimpleNamespace(
            config=types.SimpleNamespace(port=9875, transfer_port=9876, relay_url="https://hub.example/v1/tunnel", relay_enabled=True),
            usb_watcher=types.SimpleNamespace(get_status_snapshot=lambda: {"usb_ready": True, "adb_available": True}),
            relay_client=types.SimpleNamespace(_is_connected=True, group_id="pair_a_b", _tunnels={"phone-1": object()}),
            relay_enabled=True,
        )
        engine = CapabilityEngine(core_server=fake_core)

        async def _run() -> dict:
            res = await engine.execute(
                CapabilityRequest(action="windows_network_info", params={}),
                ctx=ExecutionContext(principal=ExecutionPrincipal.AI_MCP),
            )
            self.assertTrue(res.success, res.error)
            return res.data

        data = asyncio.run(_run())
        self.assertTrue(data["usb_active"])
        self.assertEqual(data["ports"]["wss"], 9875)
        self.assertEqual(data["ports"]["transfer_https"], 9876)

    def test_connection_diagnostics_secret_redacted_and_accurate(self) -> None:
        from snow.capabilities.engine import CapabilityEngine, CapabilityRequest, ExecutionContext, ExecutionPrincipal
        from snow.security.db import DatabaseManager

        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "diag.db")
            db.set_setting("local_snow_id", "SNW-WINP-AAAA")
            fake_node = types.SimpleNamespace(
                device_id="phone-1",
                device_name="Phone One",
                platform="android",
                is_online=True,
                transport="usb_adb",
                network_id="SNW-NET-12345678",
                relationship="member",
                to_summary_dict=lambda: {
                    "device_id": "phone-1",
                    "transport": "usb_adb",
                    "is_online": True,
                    "permission_profile": "full_control",
                    "auth_token": "raw-secret-should-redact",
                },
            )
            fake_reg = types.SimpleNamespace(
                local_identity=types.SimpleNamespace(device_id="win-pc", device_name="Laptop"),
                list_nodes=lambda **kw: [fake_node],
            )
            fake_core = types.SimpleNamespace(
                config=types.SimpleNamespace(device_id="win-pc", device_name="Laptop", port=8765, transfer_port=8766, ipc_port=8767, discovery_enabled=True),
                usb_watcher=types.SimpleNamespace(get_status_snapshot=lambda: {"usb_ready": True, "adb_available": True, "authorized_count": 1}),
                relay_enabled=True,
                relay_url="https://hub.example/v1/tunnel?secret=should_strip",
                relay_client=types.SimpleNamespace(_is_connected=True, group_id="net_1", network_ids=["SNW-NET-12345678"], _tunnels={"phone-1": object()}),
                discovery_service=types.SimpleNamespace(_running=True),
            )
            engine = CapabilityEngine(db_manager=db, node_registry=fake_reg, core_server=fake_core)
            res = asyncio.run(
                engine.execute(
                    CapabilityRequest(action="connection_diagnostics", params={}),
                    ctx=ExecutionContext(principal=ExecutionPrincipal.AI_MCP),
                )
            )
            self.assertTrue(res.success, res.error)
            raw_json = json.dumps(res.data)
            self.assertNotIn("raw-secret-should-redact", raw_json)
            self.assertNotIn("should_strip", raw_json)
            self.assertEqual(res.data["mcp"]["tool_count"], 70)
            self.assertTrue(res.data["usb_adb"]["usb_ready"])
            self.assertEqual(res.data["peers"][0]["recommended_route"], "usb_adb")
            self.assertGreaterEqual(len(res.data["recommendations"]), 1)

    def test_workflow_manage_crud_dry_run_checkpoints_pause_resume_and_cancel(self) -> None:
        from snow.capabilities.engine import CapabilityEngine, CapabilityRequest, ExecutionContext, ExecutionPrincipal
        from snow.capabilities.windows.system import WindowsSystemControls
        from snow.security.db import DatabaseManager, SCHEMA_VERSION

        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "wf.db")
            self.assertEqual(SCHEMA_VERSION, 11)
            conn = sqlite3.connect(db.db_path)
            try:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            finally:
                conn.close()
            self.assertIn("custom_workflows", tables)
            self.assertIn("workflow_runs", tables)

            lock_count = 0

            def fake_lock() -> dict:
                nonlocal lock_count
                lock_count += 1
                return {"success": True, "status": "SUCCESS", "locked": True}

            engine = CapabilityEngine(db_manager=db, system=WindowsSystemControls(lock_fn=fake_lock))
            ai_ctx = ExecutionContext(principal=ExecutionPrincipal.AI_MCP)

            async def _exercise() -> None:
                # 1. Validation checks: >15 steps, unregistered capability, preset modification
                too_many = [{"capability": "windows_system_info"} for _ in range(16)]
                r_16 = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "create", "name": "TooLong", "steps": too_many}),
                    ctx=ai_ctx,
                )
                self.assertFalse(r_16.success)
                self.assertEqual(r_16.status, "INVALID_PAYLOAD")

                r_bad_cap = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "create", "name": "BadCap", "steps": [{"capability": "arbitrary_shell_exec"}]}),
                    ctx=ai_ctx,
                )
                self.assertFalse(r_bad_cap.success)
                self.assertEqual(r_bad_cap.status, "INVALID_PAYLOAD")

                r_preset = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "delete", "workflow_id": "device_health_snapshot"}),
                    ctx=ai_ctx,
                )
                self.assertFalse(r_preset.success)
                self.assertEqual(r_preset.status, "READ_ONLY_PRESET")

                # 2. CRUD + dry-run
                created = await engine.execute(
                    CapabilityRequest(
                        "workflow_manage",
                        {
                            "action": "create",
                            "workflow_id": "wf_closure_check",
                            "name": "Closure Check Workflow",
                            "description": "Info then lock workstation",
                            "steps": [
                                {"capability": "windows_system_info", "name": "Step1 Info"},
                                {"capability": "windows_lock_screen", "name": "Step2 Lock"},
                            ],
                        },
                    ),
                    ctx=ai_ctx,
                )
                self.assertTrue(created.success, created.error)

                listed = await engine.execute(CapabilityRequest("workflow_manage", {"action": "list"}), ctx=ai_ctx)
                self.assertTrue(listed.success)
                self.assertTrue(any(w["workflow_id"] == "wf_closure_check" for w in listed.data["custom_workflows"]))
                self.assertGreaterEqual(len(listed.data["presets"]), 7)

                dry = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "run", "workflow_id": "wf_closure_check", "dry_run": True}),
                    ctx=ai_ctx,
                )
                self.assertTrue(dry.success)
                self.assertEqual(dry.status, "DRY_RUN")
                self.assertEqual(lock_count, 0)

                # 3. Live run executes step 1, checkpoints, and pauses on step 2 PENDING_APPROVAL
                paused = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "run", "workflow_id": "wf_closure_check"}),
                    ctx=ai_ctx,
                )
                self.assertEqual(paused.status, "PENDING_APPROVAL")
                self.assertEqual(lock_count, 0)
                run_id = paused.data["run_id"]
                req_id = paused.data["approval_request_id"]

                status_mid = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "status", "run_id": run_id}),
                    ctx=ai_ctx,
                )
                self.assertTrue(status_mid.success)
                self.assertEqual(status_mid.data["run"]["status"], "PENDING_APPROVAL")
                self.assertEqual(status_mid.data["run"]["step_results"][0]["status"], "SUCCESS")

                # 4. Approve and resume run_id cleanly to COMPLETED
                ok_appr, _ = engine.approval_engine.approve_request(req_id)
                self.assertTrue(ok_appr)
                resumed = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "run", "run_id": run_id, "approval_id": req_id}),
                    ctx=ai_ctx,
                )
                self.assertTrue(resumed.success, resumed.error)
                self.assertEqual(resumed.status, "COMPLETED")
                self.assertEqual(lock_count, 1)

                # 5. Start another run -> cancel while paused at PENDING_APPROVAL
                paused2 = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "run", "workflow_id": "wf_closure_check"}),
                    ctx=ai_ctx,
                )
                self.assertEqual(paused2.status, "PENDING_APPROVAL")
                cancelled = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "cancel", "run_id": paused2.data["run_id"]}),
                    ctx=ai_ctx,
                )
                self.assertTrue(cancelled.success)
                self.assertEqual(cancelled.data["run"]["status"], "CANCELLED")

                # 6. Update & Delete
                upd = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "update", "workflow_id": "wf_closure_check", "name": "Renamed"}),
                    ctx=ai_ctx,
                )
                self.assertTrue(upd.success)
                self.assertEqual(upd.data["workflow"]["name"], "Renamed")
                deleted = await engine.execute(
                    CapabilityRequest("workflow_manage", {"action": "delete", "workflow_id": "wf_closure_check"}),
                    ctx=ai_ctx,
                )
                self.assertTrue(deleted.success)

            asyncio.run(_exercise())

    def test_smart_files_duplicates_organize_zip_unzip_zipslip_and_search_all_devices(self) -> None:
        import zipfile
        from snow.capabilities.engine import CapabilityEngine, CapabilityRequest, ExecutionContext, ExecutionPrincipal

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "notes_alpha.txt").write_bytes(b"duplicate-payload-123")
            sub_dir = root / "sub"
            sub_dir.mkdir()
            (sub_dir / "notes_alpha_copy.txt").write_bytes(b"duplicate-payload-123")
            (root / "photo.png").write_bytes(b"\x89PNG\r\n\x1a\n1234")
            (root / "Images").mkdir()
            (root / "Images" / "photo.png").write_bytes(b"existing-do-not-overwrite")

            fake_peer_node = types.SimpleNamespace(
                device_id="phone-peer",
                platform="android",
                relationship="member",
            )
            fake_reg = types.SimpleNamespace(
                local_identity=types.SimpleNamespace(device_id="win-pc", device_name="PC"),
                list_nodes=lambda **kw: [fake_peer_node],
            )
            fake_router = types.SimpleNamespace(
                node_registry=fake_reg,
                route_request=AsyncMock(return_value={
                    "success": True,
                    "status": "SUCCESS",
                    "data": {"matches": [{"name": "notes_phone.txt", "path": "Docs/notes_phone.txt"}]},
                }),
            )
            engine = CapabilityEngine(
                allowed_roots=[root],
                node_registry=fake_reg,
                session_router=fake_router,
            )
            ai_ctx = ExecutionContext(principal=ExecutionPrincipal.AI_MCP)

            async def _exercise() -> None:
                # 1. search_all_devices combines Windows + Android peer results
                sr = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "search_all_devices", "query": "notes", "root_path": str(root)}),
                    ctx=ai_ctx,
                )
                self.assertTrue(sr.success, sr.error)
                self.assertGreaterEqual(len(sr.data["windows_matches"]), 1)
                self.assertEqual(len(sr.data["peer_results"]), 1)

                # 2. find_duplicates finds duplicate without deleting
                dups = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "find_duplicates", "root_path": str(root)}),
                    ctx=ai_ctx,
                )
                self.assertTrue(dups.success)
                self.assertEqual(dups.data["duplicate_group_count"], 1)
                self.assertFalse(dups.data["deleted"])
                self.assertTrue((root / "notes_alpha.txt").exists())

                # 3. organize_preview is non-mutating and flags existing destination conflicts
                prev = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "organize_preview", "root_path": str(root), "strategy": "by_type"}),
                    ctx=ai_ctx,
                )
                self.assertTrue(prev.success)
                self.assertTrue(prev.data["dry_run"])
                self.assertGreaterEqual(prev.data["conflict_count"], 1)
                self.assertGreaterEqual(prev.data["planned_count"], 1)

                # 4. organize_apply requires owner approval, moves non-conflicting files, never overwrites photo.png
                blocked_org = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "organize_apply", "root_path": str(root), "strategy": "by_type"}),
                    ctx=ai_ctx,
                )
                self.assertEqual(blocked_org.status, "APPROVAL_REQUIRED")
                org_req = blocked_org.data["request_id"]
                self.assertTrue(engine.approval_engine.approve_request(org_req)[0])
                applied_org = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "organize_apply", "root_path": str(root), "strategy": "by_type", "approval_id": org_req}),
                    ctx=ai_ctx,
                )
                self.assertTrue(applied_org.success)
                self.assertEqual((root / "Images" / "photo.png").read_bytes(), b"existing-do-not-overwrite")
                self.assertTrue((root / "Documents" / "notes_alpha.txt").exists())

                # 5. metadata returns SHA-256 & blocks outside permitted root
                meta = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "metadata", "path": str(root / "Documents" / "notes_alpha.txt")}),
                    ctx=ai_ctx,
                )
                self.assertTrue(meta.success)
                self.assertEqual(len(meta.data["sha256"]), 64)

                # 6. zip + approval-gated unzip + Zip-Slip traversal block
                arch_path = root / "bundle.zip"
                zipped = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "zip", "source_paths": [str(root / "Documents")], "archive_path": str(arch_path)}),
                    ctx=ai_ctx,
                )
                self.assertTrue(zipped.success)
                self.assertTrue(arch_path.exists())

                blocked_unzip = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "unzip", "archive_path": str(arch_path), "dest_dir": str(root / "extracted")}),
                    ctx=ai_ctx,
                )
                self.assertEqual(blocked_unzip.status, "APPROVAL_REQUIRED")
                uz_req = blocked_unzip.data["request_id"]
                self.assertTrue(engine.approval_engine.approve_request(uz_req)[0])
                ok_unzip = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "unzip", "archive_path": str(arch_path), "dest_dir": str(root / "extracted"), "approval_id": uz_req}),
                    ctx=ai_ctx,
                )
                self.assertTrue(ok_unzip.success)
                self.assertTrue((root / "extracted" / "Documents" / "notes_alpha.txt").exists())

                evil_zip = root / "evil.zip"
                with zipfile.ZipFile(evil_zip, "w") as zf:
                    zf.writestr("../../outside_evil.txt", "pwned")
                evil_blk = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "unzip", "archive_path": str(evil_zip), "dest_dir": str(root / "safe_out")}),
                    ctx=ai_ctx,
                )
                self.assertEqual(evil_blk.status, "APPROVAL_REQUIRED")
                ev_req = evil_blk.data["request_id"]
                self.assertTrue(engine.approval_engine.approve_request(ev_req)[0])
                evil_res = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "unzip", "archive_path": str(evil_zip), "dest_dir": str(root / "safe_out"), "approval_id": ev_req}),
                    ctx=ai_ctx,
                )
                self.assertFalse(evil_res.success)
                self.assertEqual(evil_res.status, "PERMISSION_DENIED")

            asyncio.run(_exercise())

    def test_clipboard_search_pin_and_approved_broadcast_echo_suppression(self) -> None:
        from snow.capabilities.engine import CapabilityEngine, CapabilityRequest, ExecutionContext, ExecutionPrincipal

        with tempfile.TemporaryDirectory() as tmp:
            from snow.capabilities.clipboard_buffer import ClipboardRingBuffer

            buf = ClipboardRingBuffer(storage_dir=Path(tmp))
            added = buf.add_text("alpha secret meeting notes", source_device_id="win-pc", source_device_name="PC")
            item_id = added["item"]["item_id"]

            fake_ws = types.SimpleNamespace(
                _record_snow_clipboard_write=MagicMock(),
                broadcast_clipboard_buffer_event=AsyncMock(),
            )
            peer_phone = types.SimpleNamespace(device_id="phone-1", platform="android")
            peer_self = types.SimpleNamespace(device_id="win-pc", platform="windows")
            fake_reg = types.SimpleNamespace(
                local_identity=types.SimpleNamespace(device_id="win-pc", device_name="PC"),
                list_nodes=lambda **kw: [peer_self, peer_phone],
            )
            fake_router = types.SimpleNamespace(
                node_registry=fake_reg,
                route_request=AsyncMock(return_value={"success": True, "status": "SUCCESS"}),
            )
            fake_core = types.SimpleNamespace(
                config=types.SimpleNamespace(device_id="win-pc", device_name="PC"),
                ws_server=fake_ws,
            )
            engine = CapabilityEngine(
                clipboard_buffer=buf,
                node_registry=fake_reg,
                session_router=fake_router,
                core_server=fake_core,
            )
            ai_ctx = ExecutionContext(principal=ExecutionPrincipal.AI_MCP)

            async def _exercise() -> None:
                found = await engine.execute(
                    CapabilityRequest("clipboard_search", {"action": "search", "query": "meeting"}),
                    ctx=ai_ctx,
                )
                self.assertTrue(found.success)
                self.assertEqual(found.data["count"], 1)

                pinned = await engine.execute(
                    CapabilityRequest("clipboard_search", {"action": "pin", "item_id": item_id}),
                    ctx=ai_ctx,
                )
                self.assertTrue(pinned.success)

                unpinned = await engine.execute(
                    CapabilityRequest("clipboard_search", {"action": "unpin", "item_id": item_id}),
                    ctx=ai_ctx,
                )
                self.assertTrue(unpinned.success)

                # broadcast gates on owner approval
                blocked = await engine.execute(
                    CapabilityRequest("clipboard_search", {"action": "broadcast", "text": "mesh clipboard sync payload"}),
                    ctx=ai_ctx,
                )
                self.assertEqual(blocked.status, "APPROVAL_REQUIRED")
                req_id = blocked.data["request_id"]
                self.assertTrue(engine.approval_engine.approve_request(req_id)[0])

                sent = await engine.execute(
                    CapabilityRequest(
                        "clipboard_search",
                        {"action": "broadcast", "text": "mesh clipboard sync payload", "approval_id": req_id},
                    ),
                    ctx=ai_ctx,
                )
                self.assertTrue(sent.success, sent.error)
                self.assertEqual(sent.data["origin_device_id"], "win-pc")
                self.assertEqual(sent.data["broadcast_count"], 1)
                self.assertEqual(sent.data["sent_peers"], ["phone-1"])
                fake_ws._record_snow_clipboard_write.assert_called_once()
                fake_router.route_request.assert_awaited_once()

            asyncio.run(_exercise())


class TestV710WholeCodebaseAndUnifiedParityPass(unittest.TestCase):
    """Verify final Track 1 bugfixes, 70 MCP tools, multi-PC routing, and 5-tier WSS/Relay gates."""

    def test_router_uuid_import_and_wire_action_translation_over_relay(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, MagicMock
        import snow.network.router as router_mod
        from snow.network.router import SessionRouter
        from snow.protocol.models import SnowMessage

        self.assertTrue(hasattr(router_mod, "uuid"))

        sent_msgs: list[SnowMessage] = []

        async def _send_message(dev_id: str, msg: SnowMessage) -> bool:
            sent_msgs.append(msg)
            return True

        async def _recv_message(dev_id: str, timeout: float = 10.0) -> SnowMessage:
            last = sent_msgs[-1]
            return SnowMessage.create_response(
                correlation_id=last.id,
                payload={"status": "success", "action": last.action},
            )

        relay_client = MagicMock()
        relay_client._is_connected = True
        relay_client.send_file_via_relay = AsyncMock()
        relay_client.send_message = AsyncMock(side_effect=_send_message)
        relay_client.receive_message = AsyncMock(side_effect=_recv_message)

        router = SessionRouter(
            node_registry=MagicMock(),
            ws_server=None,
            relay_client=relay_client,
            relay_enabled=True,
        )

        node = SimpleNamespace(
            device_id="phone-relay-1",
            platform="android",
            relationship="member",
        )

        async def _run() -> None:
            res_ring = await router._attempt_remote_relay_tunnel(
                node=node,
                action="android_ring",
                clean_data={"duration_seconds": 3},
                timeout=5.0,
                attempted_transports=[],
            )
            self.assertTrue(res_ring and res_ring["success"])
            self.assertEqual(sent_msgs[-1].action, "ring_phone")

            res_shot = await router._attempt_remote_relay_tunnel(
                node=node,
                action="android_screenshot",
                clean_data={},
                timeout=5.0,
                attempted_transports=[],
            )
            self.assertTrue(res_shot and res_shot["success"])
            self.assertEqual(sent_msgs[-1].action, "android_screenshot")
            self.assertTrue(str(sent_msgs[-1].payload.get("data", {}).get("transfer_id", "")).strip())

        asyncio.run(_run())

    def test_ws_server_five_tier_profile_new_actions_and_clipboard_buffer_add(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, MagicMock
        from snow.capabilities.engine import CapabilityEngine, CapabilityResponse
        from snow.core.config import CoreConfig
        from snow.network.ws_server import SessionRecord, SnowWebSocketServer
        from snow.protocol.models import SnowMessage
        from snow.security.db import DatabaseManager
        from snow.security.policy import PeerCapabilityPolicy

        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(Path(tmpdir) / "ws_parity.db")
            db.init_schema()
            db.insert_paired_device(
                device_id="peer-phone-1",
                device_name="Pixel Peer",
                auth_token_hash="hash-1",
                platform="android",
            )
            engine = MagicMock(spec=CapabilityEngine)
            engine.execute = AsyncMock(return_value=CapabilityResponse(success=True, status="SUCCESS", data={"ok": True}))
            buf = MagicMock()
            buf.add_text = MagicMock(return_value={"success": True, "item_id": "cb_123", "preview": "hello mesh"})
            engine.clipboard_buffer = buf
            server = SnowWebSocketServer(
                config=CoreConfig(),
                db_manager=db,
            )
            server.capability_engine = engine
            server.capability_policy = PeerCapabilityPolicy()

            sent_jsons: list[dict] = []

            class _FakeWs:
                async def send(self, raw: str) -> None:
                    sent_jsons.append(json.loads(raw))

            sess = SessionRecord(
                session_id="s1",
                device_id="peer-phone-1",
                connection_id="conn-1",
                created_at="2026-11-29T00:00:00Z",
                last_seen="2026-11-29T00:00:00Z",
                trust_tier="peer",
            )
            client = SimpleNamespace(
                websocket=_FakeWs(),
                device_id="peer-phone-1",
                connection_id="conn-1",
                remote_address=("192.168.1.50", 50000),
                session=sess,
            )

            async def _run() -> None:
                # 1. clipboard_buffer_add resolves source_device_id + source_device_name cleanly
                msg_cb = SnowMessage.create_request(
                    action="clipboard_buffer_add",
                    data={"text": "hello mesh", "is_pinned": True},
                )
                await server._handle_clipboard_buffer_add(client, msg_cb, msg_cb.payload.get("data", {}), sess)
                buf.add_text.assert_called_once_with(
                    text="hello mesh",
                    source_device_id="peer-phone-1",
                    source_device_name="Pixel Peer",
                    pin=True,
                )
                self.assertEqual(sent_jsons[-1]["payload"]["status"], "success")

                # 2. Default unset profile allows full_control & newly wired WSS desktop actions
                msg_sys = SnowMessage.create_request(action="windows_system_info", data={})
                await server._dispatch_authenticated_request(client, msg_sys, "windows_system_info", msg_sys.payload.get("data", {}), sess)
                self.assertEqual(sent_jsons[-1]["payload"]["status"], "success")

                # 3. clipboard_only rejects windows_file_list yet allows windows_clipboard_get
                db.set_setting("device_profile:peer-phone-1", "clipboard_only")
                msg_file = SnowMessage.create_request(action="windows_file_list", data={})
                await server._dispatch_authenticated_request(client, msg_file, "windows_file_list", msg_file.payload.get("data", {}), sess)
                self.assertEqual(sent_jsons[-1]["error"]["code"], "UNAUTHORIZED")

                msg_clip = SnowMessage.create_request(action="windows_clipboard_get", data={})
                await server._dispatch_authenticated_request(client, msg_clip, "windows_clipboard_get", msg_clip.payload.get("data", {}), sess)
                self.assertEqual(sent_jsons[-1]["payload"]["status"], "success")

                # 4. files_only allows windows_file_list yet rejects windows_clipboard_get
                db.set_setting("device_profile:peer-phone-1", "files_only")
                await server._dispatch_authenticated_request(client, msg_file, "windows_file_list", msg_file.payload.get("data", {}), sess)
                self.assertEqual(sent_jsons[-1]["payload"]["status"], "success")
                await server._dispatch_authenticated_request(client, msg_clip, "windows_clipboard_get", msg_clip.payload.get("data", {}), sess)
                self.assertEqual(sent_jsons[-1]["error"]["code"], "UNAUTHORIZED")

                # 5. not_allowed blocks windows_system_info yet keeps control-plane device_info exempt
                db.set_setting("device_profile:peer-phone-1", "not_allowed")
                await server._dispatch_authenticated_request(client, msg_sys, "windows_system_info", msg_sys.payload.get("data", {}), sess)
                self.assertEqual(sent_jsons[-1]["error"]["code"], "UNAUTHORIZED")

                msg_dev = SnowMessage.create_request(action="ping", data={})
                await server._dispatch_authenticated_request(client, msg_dev, "ping", msg_dev.payload.get("data", {}), sess)
                self.assertEqual(sent_jsons[-1]["payload"]["status"], "success")

            asyncio.run(_run())

    def test_engine_path_alias_multi_pc_routing_and_server_pause_resume_relay(self) -> None:
        from unittest.mock import AsyncMock, MagicMock, patch
        from snow.capabilities.engine import CapabilityEngine, CapabilityRequest
        from snow.core.server import SnowCoreServer
        from snow.security.approval import ApprovalPolicyEngine
        from snow.security.context import ExecutionContext, ExecutionPrincipal
        from snow.security.db import DatabaseManager

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            sample = root / "notes.txt"
            sample.write_text("hello path alias", encoding="utf-8")

            db = DatabaseManager(root / "eng.db")
            db.init_schema()
            approval = ApprovalPolicyEngine(db_manager=db)
            fake_router = MagicMock()
            fake_router.route_request = AsyncMock(
                return_value={"success": True, "status": "SUCCESS", "data": {"host": "WIN-PC-2"}}
            )
            fake_reg = MagicMock()
            win2_node = MagicMock(device_id="win-pc-2", device_name="Studio", snow_id="SNW-WIN2-0002", platform="windows")
            fake_reg.list_nodes = MagicMock(return_value=[win2_node])
            fake_reg.resolve_device = MagicMock(return_value=win2_node)
            fake_router.node_registry = fake_reg

            engine = CapabilityEngine(
                approval_engine=approval,
                allowed_roots=[str(root)],
                session_router=fake_router,
                node_registry=fake_reg,
            )

            async def _run() -> None:
                # 1. path alias in windows_file_read
                r_read = await engine.execute(
                    CapabilityRequest("windows_file_read", {"path": str(sample)}),
                    ctx=ExecutionContext(principal=ExecutionPrincipal.AI_MCP, origin="test"),
                )
                self.assertTrue(r_read.success, r_read.error)
                self.assertIn("hello path alias", str(r_read.data))

                # 2. LOCAL_WINDOWS forwards cleanly to another paired Windows PC stripping target fields
                with patch.object(engine, "_local_identity_pair", return_value=("win-pc-1", "Laptop-1")):
                    r_fwd = await engine.execute(
                        CapabilityRequest("windows_system_info", {"device_id": "win-pc-2"}),
                        ctx=ExecutionContext(principal=ExecutionPrincipal.AI_MCP, origin="test"),
                    )
                self.assertTrue(r_fwd.success, r_fwd.error)
                self.assertEqual(r_fwd.data["host"], "WIN-PC-2")
                fwd_call = fake_router.route_request.await_args
                self.assertEqual(fwd_call.kwargs["target"], "win-pc-2")
                self.assertNotIn("device_id", fwd_call.kwargs["data"])

            asyncio.run(_run())

        # 3. pause_system cancels relay supervisor task & resume_system re-enables relay
        srv = SnowCoreServer.__new__(SnowCoreServer)
        srv._is_paused = False
        srv._paused_state = {}
        srv.relay_enabled = True
        srv.usb_watcher = None
        srv.clipboard_sync = None
        srv.ws_server = None
        srv.relay_client = MagicMock()
        srv.relay_client._is_connected = True
        srv.relay_client.disconnect = AsyncMock()
        srv._cancel_relay_supervisor_task = AsyncMock()
        srv.configure_relay = AsyncMock(return_value={"success": True})

        async def _pause_resume() -> None:
            p = await srv.pause_system("test pause")
            self.assertEqual(p["status"], "PAUSED")
            srv._cancel_relay_supervisor_task.assert_called_once()
            self.assertTrue(srv._paused_state.get("relay"))
            r = await srv.resume_system()
            self.assertEqual(r["status"], "RESUMED")
            srv.configure_relay.assert_awaited_once_with(enabled=True)

        asyncio.run(_pause_resume())

    def test_70_mcp_tools_approval_device_id_parity_and_new_android_tools(self) -> None:
        from unittest.mock import AsyncMock, MagicMock
        from snow.capabilities.engine import CapabilityEngine, CapabilityRequest
        from snow.mcp.bridge import SnowMcpBridge
        from snow.mcp.registry import CAPABILITY_REGISTRY, validate_registry
        from snow.mcp.tools import ALL_TOOL_NAMES, register_all_tools
        from snow.security.approval import ApprovalPolicyEngine
        from snow.security.context import ExecutionContext, ExecutionPrincipal
        from snow.security.db import DatabaseManager

        self.assertEqual(validate_registry(), (True, []))
        self.assertEqual(len(CAPABILITY_REGISTRY), 70)
        self.assertEqual(len(ALL_TOOL_NAMES), 70)
        self.assertIn("snow_android_notify", ALL_TOOL_NAMES)
        self.assertIn("snow_android_device_controls", ALL_TOOL_NAMES)

        class _CaptureServer:
            def __init__(self) -> None:
                self.tools: dict[str, Any] = {}

            def tool(self, name: str, description: str = "", **kwargs):
                def _dec(fn):
                    self.tools[name] = fn
                    return fn
                return _dec

            def resource(self, uri: str, description: str = ""):
                return lambda fn: fn

        cap = _CaptureServer()
        register_all_tools(cap, MagicMock())
        self.assertEqual(len(cap.tools), 70)

        for tname in (
            "snow_android_file_send",
            "snow_transfer_file",
            "snow_android_send_message",
            "snow_android_whatsapp_send",
            "snow_android_notification_reply",
            "snow_windows_hotkey",
            "snow_cross_network_execute",
        ):
            self.assertIn("approval_id", inspect.signature(cap.tools[tname]).parameters, f"Missing approval_id on {tname}")

        for tname in (
            "snow_clipboard_search",
            "snow_windows_battery",
            "snow_windows_notify",
            "snow_windows_lock_screen",
            "snow_windows_system_info",
            "snow_windows_processes",
            "snow_windows_file_read",
            "snow_windows_file_write",
            "snow_windows_file_list",
            "snow_windows_file_search",
            "snow_windows_clipboard_get",
            "snow_windows_clipboard_set",
            "snow_windows_network_info",
            "snow_windows_power_action",
        ):
            self.assertIn("device_id", inspect.signature(cap.tools[tname]).parameters, f"Missing device_id on {tname}")

        # Engine gates android_device_controls(set_dnd/set_ringer_mode), auto-allows notify/status
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(Path(tmpdir) / "ctl.db")
            db.init_schema()
            approval = ApprovalPolicyEngine(db_manager=db)
            fake_router = MagicMock()
            fake_router.route_request = AsyncMock(
                return_value={"success": True, "status": "SUCCESS", "data": {"status": "success"}}
            )
            fake_reg = MagicMock()
            fake_node = MagicMock(device_id="phone-1", platform="android", is_connected=True, relationship="member")
            fake_reg.list_nodes = MagicMock(return_value=[fake_node])
            fake_reg.resolve_device = MagicMock(return_value=fake_node)
            engine = CapabilityEngine(
                approval_engine=approval,
                session_router=fake_router,
                node_registry=fake_reg,
            )
            ai_ctx = ExecutionContext(principal=ExecutionPrincipal.AI_MCP, origin="test")

            async def _run() -> None:
                bad_url = await engine.execute(
                    CapabilityRequest("android_notify", {"title": "Hi", "message": "Body", "url": "javascript:alert(1)"}),
                    ctx=ai_ctx,
                )
                self.assertFalse(bad_url.success)

                ok_notify = await engine.execute(
                    CapabilityRequest("android_notify", {"title": "SNOW", "message": "Sync ready", "url": "https://snow.local/status"}),
                    ctx=ai_ctx,
                )
                self.assertTrue(ok_notify.success, ok_notify.error)

                gated = await engine.execute(
                    CapabilityRequest("android_device_controls", {"action": "set_dnd", "enabled": True}),
                    ctx=ai_ctx,
                )
                self.assertEqual(gated.status, "APPROVAL_REQUIRED")
                req_id = gated.data["request_id"]
                self.assertTrue(approval.approve_request(req_id)[0])

                approved = await engine.execute(
                    CapabilityRequest("android_device_controls", {"action": "set_dnd", "enabled": True, "approval_id": req_id}),
                    ctx=ai_ctx,
                )
                self.assertTrue(approved.success, approved.error)

                # notification_reply supports both key/notification_key & text/reply_text in bridge
                bridge = SnowMcpBridge.__new__(SnowMcpBridge)
                bridge._execute_local_or_ipc = AsyncMock(return_value={"success": True, "status": "SUCCESS"})
                await bridge.android_notification_reply(
                    notification_key="nk_1",
                    reply_text="On my way",
                    approval_id="appr_xyz",
                )
                sent_call = bridge._execute_local_or_ipc.await_args
                self.assertEqual(sent_call.args[0], "android_notification_reply")
                self.assertEqual(sent_call.args[1]["key"], "nk_1")
                self.assertEqual(sent_call.args[1]["text"], "On my way")
                self.assertEqual(sent_call.args[1]["approval_id"], "appr_xyz")

            asyncio.run(_run())


class TestTrack1OptimizationAndHardening(unittest.TestCase):
    """Comprehensive tests for Track 1 bugfixes, security hardening, and runtime/MCP optimizations."""

    def test_01_wss_android_file_send_route_and_policy_default_alignment(self) -> None:
        from snow.capabilities.engine import CapabilityEngine, CapabilityResponse
        from snow.core.config import CoreConfig
        from snow.network.connection_manager import ClientConnection, ConnectionManager
        from snow.network.ws_server import SnowWebSocketServer
        from snow.protocol.models import SnowMessage
        from snow.security.db import DatabaseManager, hash_token
        from snow.security.identity import DeviceIdentity
        from snow.security.policy import (
            ACTION_TO_CAPABILITY,
            CAPABILITY_DESKTOP_EXEC,
            CAPABILITY_FILE_TRANSFER,
            DEFAULT_PAIRED_CAPABILITIES,
            PeerCapabilityPolicy,
        )

        for cap in (
            "media_control",
            "share_link",
            "workflow_manage",
            "android.notification.post",
            "android.system.dnd",
        ):
            self.assertIn(cap, DEFAULT_PAIRED_CAPABILITIES)
        self.assertNotIn(CAPABILITY_DESKTOP_EXEC, DEFAULT_PAIRED_CAPABILITIES)
        self.assertEqual(ACTION_TO_CAPABILITY["android_file_send"], CAPABILITY_FILE_TRANSFER)
        self.assertEqual(ACTION_TO_CAPABILITY["snow_android_file_send"], CAPABILITY_FILE_TRANSFER)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db = DatabaseManager(tmp / "ws_file_pull.db")
            db.insert_paired_device("phone-1", "Pixel", hash_token("tok123"), trust_tier="peer", platform="android")
            policy = PeerCapabilityPolicy(policy_file=tmp / "policy.json")
            self.assertTrue(policy.is_authorized("phone-1", CAPABILITY_FILE_TRANSFER))
            self.assertFalse(policy.is_authorized("phone-1", CAPABILITY_DESKTOP_EXEC))

            import uuid
            ident = DeviceIdentity(device_id=str(uuid.uuid4()), device_name="PC", created_at="2026-01-01T00:00:00Z")
            ws_srv = SnowWebSocketServer(
                config=CoreConfig(auth_required=True),
                connection_manager=ConnectionManager(),
                db_manager=db,
                device_identity=ident,
            )
            ws_srv.capability_policy = policy
            mock_engine = MagicMock(spec=CapabilityEngine)
            mock_engine.execute = AsyncMock(
                return_value=CapabilityResponse(
                    success=True,
                    status="SUCCESS",
                    data={"transfer_id": "tx_1", "file_name": "report.pdf"},
                )
            )
            ws_srv.capability_engine = mock_engine

            sent_frames: list[dict] = []

            class _FakeWs:
                async def send(self, raw: str) -> None:
                    sent_frames.append(json.loads(raw))

            client = ClientConnection(
                connection_id="c-1",
                websocket=_FakeWs(),
                remote_address="127.0.0.1:9000",
                connected_at=0.0,
                last_heartbeat_at=0.0,
            )
            sess = ws_srv.session_manager.create_session("phone-1", "c-1")

            async def _exercise() -> None:
                for act in ("android_file_send", "snow_android_file_send"):
                    req = SnowMessage.create_request(act, {"file_path": "C:/safe/report.pdf"})
                    await ws_srv._dispatch_authenticated_request(client, req, act, dict(req.payload["data"]), sess)
                    last = sent_frames[-1]
                    self.assertEqual(last["payload"]["status"], "success")
                    self.assertEqual(last["payload"]["action"], "android_file_send")
                    self.assertEqual(last["payload"]["data"]["transfer_id"], "tx_1")

            asyncio.run(_exercise())

    def test_02_http_screen_sender_mismatch_403_and_apk_sha256_cache(self) -> None:
        from aiohttp.test_utils import TestClient, TestServer
        from snow.core.config import CoreConfig
        from snow.security.db import DatabaseManager, hash_token
        from snow.transfer.http_server import SnowHttpTransferServer
        from snow.transfer.manager import TransferManager
        from snow.transfer.storage import TransferStorageManager

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db = DatabaseManager(tmp / "http_sec.db")
            db.insert_paired_device("dev-a", "Phone A", hash_token("tok-a"))
            db.insert_paired_device("dev-b", "Phone B", hash_token("tok-b"))
            sm = TransferStorageManager(root_dir=tmp / "transfers")
            srv = SnowHttpTransferServer(CoreConfig(auth_required=True), db, TransferManager(), sm)

            apk_path = tmp / "SNOW-Mobile-7.1.4.apk"
            apk_path.write_bytes(b"PK\x03\x04apk-v1")
            srv._get_staged_apk_path = lambda: apk_path  # type: ignore[method-assign]

            async def _run() -> None:
                async with TestClient(TestServer(srv.app)) as cli:
                    # Mismatched X-Snow-Sender-Id from authenticated device -> 403
                    bad_resp = await cli.post(
                        "/api/v1/screen/frame",
                        data=b"\xff\xd8\xff\xe0FRAME",
                        headers={
                            "Authorization": "Bearer tok-a",
                            "X-Snow-Device-Id": "dev-a",
                            "X-Snow-Sender-Id": "dev-b",
                            "Content-Type": "image/jpeg",
                        },
                    )
                    self.assertEqual(bad_resp.status, 403)
                    bad_json = await bad_resp.json()
                    self.assertIn("sender_id mismatch", bad_json["error"])

                    # Matching X-Snow-Sender-Id -> 200
                    ok_resp = await cli.post(
                        "/api/v1/screen/frame",
                        data=b"\xff\xd8\xff\xe0FRAME",
                        headers={
                            "Authorization": "Bearer tok-a",
                            "X-Snow-Device-Id": "dev-a",
                            "X-Snow-Sender-Id": "dev-a",
                            "Content-Type": "image/jpeg",
                        },
                    )
                    self.assertEqual(ok_resp.status, 200)

                    # APK SHA-256 cached across identical stat, recomputed via to_thread on miss/change
                    orig_to_thread = asyncio.to_thread
                    non_auth_thread_calls: list[Any] = []

                    async def _spy_to_thread(fn, *args, **kwargs):
                        if getattr(fn, "__name__", "") != "verify_device_token":
                            non_auth_thread_calls.append(fn)
                        return await orig_to_thread(fn, *args, **kwargs)

                    with patch("asyncio.to_thread", side_effect=_spy_to_thread):
                        r1 = await cli.get(
                            "/api/v1/app/update-info",
                            headers={"Authorization": "Bearer tok-a", "X-Snow-Device-Id": "dev-a"},
                        )
                        self.assertEqual(r1.status, 200)
                        d1 = await r1.json()
                        self.assertEqual(len(srv._apk_sha256_cache), 1)
                        self.assertEqual(len(non_auth_thread_calls), 1)

                        r2 = await cli.get(
                            "/api/v1/app/update-info",
                            headers={"Authorization": "Bearer tok-a", "X-Snow-Device-Id": "dev-a"},
                        )
                        self.assertEqual(r2.status, 200)
                        d2 = await r2.json()
                        self.assertEqual(d1["sha256"], d2["sha256"])
                        self.assertEqual(len(non_auth_thread_calls), 1)

                        # Changing APK bytes/size invalidates cache and recomputes off event loop
                        apk_path.write_bytes(b"PK\x03\x04apk-v2-longer")
                        r3 = await cli.get(
                            "/api/v1/app/update-info",
                            headers={"Authorization": "Bearer tok-a", "X-Snow-Device-Id": "dev-a"},
                        )
                        self.assertEqual(r3.status, 200)
                        d3 = await r3.json()
                        self.assertNotEqual(d3["sha256"], d1["sha256"])
                        self.assertEqual(len(non_auth_thread_calls), 2)

            asyncio.run(_run())

    def test_03_relay_malformed_base64_forwarder_semaphore_and_sweep_prune(self) -> None:
        import aiohttp
        from aiohttp.test_utils import TestClient, TestServer
        from snow.network.relay_client import RelayTunnelClient
        from snow.relay.config import RelayConfig
        from snow.relay.mcp_forwarder import RelayMcpForwarder
        from snow.relay.server import SnowRelayServer

        # 1. relay_client _read_loop ignores malformed base64 without dropping tunnel
        rc = RelayTunnelClient(
            relay_url="wss://localhost/v1/tunnel",
            device_id="dev-a",
            group_id="grp-1",
            ticket="t",
            cert_path=Path("nonexistent.pem"),
            key_path=Path("nonexistent.key"),
        )
        handled: list[tuple[str, bytes]] = []

        async def _capture_bytes(src: str, raw: bytes) -> None:
            handled.append((src, raw))

        rc._handle_incoming_relay_bytes = _capture_bytes  # type: ignore[method-assign]

        class _FakeRelayWs:
            def __init__(self, msgs: list[Any]) -> None:
                self._msgs = msgs

            def __aiter__(self):
                return self._gen()

            async def _gen(self):
                for m in self._msgs:
                    yield m

        rc._ws = _FakeRelayWs([
            types.SimpleNamespace(
                type=aiohttp.WSMsgType.TEXT,
                data=json.dumps({"type": "relay_frame", "source": "peer-1", "payload_b64": "!!!not-base64!!!"}),
            ),
            types.SimpleNamespace(
                type=aiohttp.WSMsgType.TEXT,
                data=json.dumps({"type": "relay_frame", "source": "peer-1", "payload_b64": "aGVsbG8="}),
            ),
        ])
        asyncio.run(rc._read_loop())
        self.assertEqual(handled, [("peer-1", b"hello")])

        # 2. mcp_forwarder semaphore(16) and HTTP 400 on malformed body_b64
        fwd = RelayMcpForwarder(relay_ws_url="ws://127.0.0.1:9999/v1/tunnel", snow_id="SNW-TEST-1")
        self.assertIsInstance(fwd._forward_semaphore, asyncio.Semaphore)
        self.assertEqual(fwd._forward_semaphore._value, 16)
        ws_sent: list[dict] = []
        fwd._ws = types.SimpleNamespace(closed=False, send_json=AsyncMock(side_effect=lambda p: ws_sent.append(p)))
        fwd._session = MagicMock()
        asyncio.run(fwd._forward_single_request({"request_id": "req-bad", "body_b64": "!!!invalid!!!"}))
        self.assertEqual(len(ws_sent), 1)
        self.assertEqual(ws_sent[0]["status"], 400)

        # 3. relay/server.py: handle_mcp_reverse_proxy -> 502 on malformed response body_b64,
        #    handle_tunnel_ws -> INVALID_FRAME on malformed relay_frame, _sweep_loop -> _prune_hub_stores_unlocked
        relay_srv = SnowRelayServer(RelayConfig(shared_secret="test-secret"))
        fake_route_ws = types.SimpleNamespace(closed=False, send_json=AsyncMock())

        async def _test_relay() -> None:
            # 3a. handle_mcp_reverse_proxy bad base64 -> 502
            relay_srv._resolve_mcp_target_route = lambda req: (  # type: ignore[method-assign]
                "SNW-TEST-1",
                {"ws": fake_route_ws, "device_id": "dev-pc"},
                "",
                200,
            )

            async def _send_bad_resp(msg: dict) -> None:
                rid = msg["request_id"]
                _, fut = relay_srv._pending_http_forwards[rid]
                fut.set_result({"status": 200, "headers": {}, "body_b64": "%%%bad%%%"})

            fake_route_ws.send_json = AsyncMock(side_effect=_send_bad_resp)
            app = relay_srv._build_app()
            async with TestClient(TestServer(app)) as cli:
                r502 = await cli.post("/mcp", data=b"{}")
                self.assertEqual(r502.status, 502)

            # 3b. handle_tunnel_ws bad base64 -> relay_error INVALID_FRAME
            from snow.relay.auth import create_relay_ticket
            ticket = create_relay_ticket("dev-ws-1", "grp-1", "test-secret")
            async with TestClient(TestServer(app)) as cli:
                async with cli.ws_connect("/v1/tunnel") as ws:
                    await ws.send_json({
                        "type": "hello",
                        "device_id": "dev-ws-1",
                        "group_id": "grp-1",
                        "ticket": ticket,
                    })
                    reg_ack = await ws.receive_json()
                    self.assertEqual(reg_ack["type"], "hello_ack")
                    await ws.send_json({
                        "type": "relay_frame",
                        "target": "dev-ws-2",
                        "payload_b64": "!!!bad-b64!!!",
                    })
                    err = await ws.receive_json()
                    self.assertEqual(err["type"], "relay_error")
                    self.assertEqual(err["error_code"], "INVALID_FRAME")

            # 3c. _sweep_loop acquires _hub_lock and calls _prune_hub_stores_unlocked
            relay_srv._is_running = True
            prune_calls = 0
            orig_prune = relay_srv._prune_hub_stores_unlocked

            def _counted_prune(*args, **kwargs):
                nonlocal prune_calls
                prune_calls += 1
                self.assertTrue(relay_srv._hub_lock.locked())
                relay_srv._is_running = False
                return orig_prune(*args, **kwargs)

            relay_srv._prune_hub_stores_unlocked = _counted_prune  # type: ignore[method-assign]
            relay_srv.registry.sweep_stale_sessions = lambda: []  # type: ignore[method-assign]
            relay_srv.sweep_expired_leases = AsyncMock(return_value=[])  # type: ignore[method-assign]
            with patch("asyncio.sleep", new=AsyncMock(return_value=None)):
                await relay_srv._sweep_loop()
            self.assertEqual(prune_calls, 1)

        asyncio.run(_test_relay())

    def test_04_screen_stream_skip_redundant_relay_encode_and_core_pooling(self) -> None:
        from snow.capabilities.windows.screen_stream import WindowsScreenStreamManager
        from snow.core.server import SnowCoreServer

        # High-res frame (>1280px) triggers second encode ONLY when relay targets exist or checker is None
        w, h = 1920, 1080
        raw_buf = bytes((10, 20, 30, 255)) * (w * h)
        encode_calls: list[int] = []

        def _fake_encode(raw, width, height, quality, max_long_edge, max_bytes):
            encode_calls.append(max_long_edge)
            return b"\xff\xd8\xff\xe0FAKEJPEG"

        # Checker returns False -> skip second encode
        mgr_no_relay = WindowsScreenStreamManager(
            sender_device_id="pc-1",
            raw_frame_provider=lambda: (raw_buf, w, h),
            has_relay_targets_checker=lambda: False,
        )
        mgr_no_relay._encode_bgra_to_jpeg = _fake_encode  # type: ignore[method-assign]

        # Checker is None -> preserve default behavior (second encode runs when max_long_edge > 1280)
        mgr_default = WindowsScreenStreamManager(
            sender_device_id="pc-1",
            raw_frame_provider=lambda: (raw_buf, w, h),
        )
        mgr_default._encode_bgra_to_jpeg = _fake_encode  # type: ignore[method-assign]

        async def _run() -> None:
            await mgr_no_relay.start(target_device_ids=["phone-1"], initial_viewers=["phone-1"], spawn_loop=False)
            r_no_relay = await mgr_no_relay.capture_and_publish_once()
            self.assertTrue(r_no_relay["sent"])
            self.assertEqual(len(encode_calls), 1)
            self.assertNotIn("relay_jpeg_bytes", r_no_relay)

            encode_calls.clear()
            await mgr_default.start(target_device_ids=["phone-1"], initial_viewers=["phone-1"], spawn_loop=False)
            r_def = await mgr_default.capture_and_publish_once()
            self.assertTrue(r_def["sent"])
            self.assertEqual(len(encode_calls), 2)
            self.assertIn("relay_jpeg_bytes", r_def)

            # SnowCoreServer in-flight guard, _ensure_screen_stream_manager wiring, & pooled HTTPS session cleanup
            srv = SnowCoreServer.__new__(SnowCoreServer)
            srv.config = types.SimpleNamespace(network_id=None)
            srv.ws_server = types.SimpleNamespace(
                db_manager=None,
                device_identity=types.SimpleNamespace(device_id="pc-1", device_name="PC"),
                session_manager=MagicMock(),
                connection_manager=MagicMock(),
            )
            srv.http_transfer_server = None
            srv.node_registry = None
            srv.screen_stream_manager = None
            srv.relay_enabled = True
            srv.relay_client = types.SimpleNamespace(
                _is_connected=True,
                _tunnels={"phone-1": types.SimpleNamespace(handshake_done=True)},
            )
            srv._screen_push_in_flight = set()
            srv._peer_https_session = None
            srv.peer_clients = {}
            srv._on_pc_screen_frame_ready = srv._on_pc_screen_frame_ready  # bound
            srv._on_pc_screen_state_change = AsyncMock()

            ensured = srv._ensure_screen_stream_manager()
            ensured.target_device_ids = ["phone-1"]
            # Active local WSS session -> no relay encode needed
            srv.ws_server.session_manager.get_session_by_device.return_value = types.SimpleNamespace(connection_id="c1")
            srv.ws_server.connection_manager.get.return_value = types.SimpleNamespace(is_active=True)
            self.assertFalse(ensured.has_relay_targets_checker())
            # No local WSS session + live relay tunnel -> relay encode needed
            srv.ws_server.session_manager.get_session_by_device.return_value = None
            self.assertTrue(ensured.has_relay_targets_checker())

            srv.relay_enabled = False
            srv.relay_client = None
            srv.peer_clients = {"peer-pc": types.SimpleNamespace(is_connected=True)}

            push_started = asyncio.Event()
            release_push = asyncio.Event()
            push_count = 0

            async def _slow_push(tid, pc, meta, jpg):
                nonlocal push_count
                push_count += 1
                push_started.set()
                await release_push.wait()

            srv._push_frame_to_peer_https = _slow_push  # type: ignore[method-assign]
            await SnowCoreServer._on_pc_screen_frame_ready(srv, {"target_device_ids": ["peer-pc"], "frame_seq": 1}, b"jpg1")
            await push_started.wait()
            # Second frame while in-flight drops cleanly instead of stacking
            await SnowCoreServer._on_pc_screen_frame_ready(srv, {"target_device_ids": ["peer-pc"], "frame_seq": 2}, b"jpg2")
            release_push.set()
            await asyncio.sleep(0.02)
            self.assertEqual(push_count, 1)
            self.assertNotIn("peer-pc", srv._screen_push_in_flight)

            # Pooled session closes cleanly in _close_peer_https_session
            fake_sess = types.SimpleNamespace(closed=False, close=AsyncMock())
            srv._peer_https_session = fake_sess
            await srv._close_peer_https_session()
            fake_sess.close.assert_awaited_once()
            self.assertIsNone(srv._peer_https_session)

        asyncio.run(_run())

    def test_05_parallel_fan_out_smart_files_and_clipboard_broadcast(self) -> None:
        from snow.capabilities.engine import CapabilityEngine, CapabilityRequest
        from snow.security.context import ExecutionContext, ExecutionPrincipal

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir).resolve()
            (root / "report.txt").write_text("hello", encoding="utf-8")

            p1 = types.SimpleNamespace(device_id="phone-1", platform="android", relationship="member")
            p2 = types.SimpleNamespace(device_id="phone-2", platform="android", relationship="member")
            reg = types.SimpleNamespace(
                local_identity=types.SimpleNamespace(device_id="win-1", device_name="PC"),
                list_nodes=lambda **kw: [p1, p2],
            )
            in_flight_calls = 0
            max_concurrent = 0

            async def _concurrent_route(action, target, data, ctx=None, timeout=5.0):
                nonlocal in_flight_calls, max_concurrent
                in_flight_calls += 1
                max_concurrent = max(max_concurrent, in_flight_calls)
                await asyncio.sleep(0.05)
                in_flight_calls -= 1
                if action == "android_file_search":
                    return {"success": True, "status": "SUCCESS", "data": {"matches": [{"name": f"{target}.txt"}]}}
                return {"success": True, "status": "SUCCESS", "data": {}}

            router = types.SimpleNamespace(node_registry=reg, route_request=_concurrent_route)
            engine = CapabilityEngine(allowed_roots=[root], node_registry=reg, session_router=router)
            owner_ctx = ExecutionContext(principal=ExecutionPrincipal.OWNER_MANUAL, origin="test")

            async def _run() -> None:
                res_files = await engine.execute(
                    CapabilityRequest("smart_files", {"action": "search_all_devices", "query": "report", "root_path": str(root)}),
                    ctx=owner_ctx,
                )
                self.assertTrue(res_files.success)
                self.assertEqual(max_concurrent, 2)
                self.assertEqual([r["device_id"] for r in res_files.data["peer_results"]], ["phone-1", "phone-2"])

                max_conc_search = max_concurrent
                self.assertEqual(max_conc_search, 2)
                res_bcast = await engine.execute(
                    CapabilityRequest("clipboard_search", {"action": "broadcast", "text": "sync me"}),
                    ctx=owner_ctx,
                )
                self.assertTrue(res_bcast.success)
                self.assertEqual(res_bcast.data["sent_peers"], ["phone-1", "phone-2"])
                self.assertEqual(max_concurrent, 2)

            asyncio.run(_run())

    def test_06_workflows_template_piping_and_continue_on_error_partial(self) -> None:
        from snow.capabilities.engine import CapabilityRequest, CapabilityResponse
        from snow.capabilities.workflows import WorkflowOrchestrator, _resolve_step_templates
        from snow.security.db import DatabaseManager

        # 1. Direct template resolver unit checks
        outputs = {
            "step_1": {"matches": [{"path": "C:/docs/a.txt", "size": 42}], "count": 1},
            "find_step": {"matches": [{"path": "C:/docs/a.txt", "size": 42}], "count": 1},
        }
        resolved = _resolve_step_templates(
            {
                "exact_int": "${step_1.matches.0.size}",
                "inline": "File=${find_step.matches.0.path} count=${step_1.count}",
            },
            outputs,
        )
        self.assertIs(type(resolved["exact_int"]), int)
        self.assertEqual(resolved["exact_int"], 42)
        self.assertEqual(resolved["inline"], "File=C:/docs/a.txt count=1")

        # 2. Orchestrator: piping + continue_on_error -> PARTIAL status + INVALID_TEMPLATE_REF error
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(Path(tmpdir) / "wf_pipe.db")
            seen_params: list[tuple[str, dict]] = []

            class _FakeEngine:
                db_manager = db
                approval_engine = None
                node_registry = None

                async def execute(self, req: CapabilityRequest, ctx=None) -> CapabilityResponse:
                    seen_params.append((req.action, dict(req.params)))
                    if req.action == "windows_file_search":
                        return CapabilityResponse(
                            success=True,
                            status="SUCCESS",
                            data={"matches": [{"path": "C:/safe/doc.txt", "size": 128}]},
                        )
                    if req.action == "windows_notify":
                        return CapabilityResponse(success=False, status="NOTIFY_FAIL", error="Toast failed")
                    if req.action == "windows_file_read":
                        return CapabilityResponse(success=True, status="SUCCESS", data={"content": "ok"})
                    return CapabilityResponse(success=True, status="SUCCESS", data={})

            orch = WorkflowOrchestrator(_FakeEngine())

            async def _run() -> None:
                c1 = await orch.manage_workflows(
                    "create",
                    {
                        "workflow_id": "wf_pipe_partial",
                        "name": "Pipe & Partial",
                        "steps": [
                            {"step_id": "find_step", "capability": "windows_file_search", "params": {"query": "doc"}},
                            {
                                "step_id": "notify_step",
                                "capability": "windows_notify",
                                "params": {"title": "Hi", "message": "Found ${find_step.matches.0.path}"},
                                "continue_on_error": True,
                            },
                            {
                                "step_id": "read_step",
                                "capability": "windows_file_read",
                                "params": {"file_path": "${step_1.matches.0.path}", "max_bytes": "${step_1.matches.0.size}"},
                            },
                        ],
                    },
                )
                self.assertTrue(c1["success"], c1)
                res = await orch.manage_workflows("run", {"workflow_id": "wf_pipe_partial"})
                self.assertEqual(res["status"], "PARTIAL")
                self.assertTrue(res["success"])
                self.assertEqual([s["status"] for s in res["step_results"]], ["SUCCESS", "FAILED", "SUCCESS"])
                self.assertEqual(seen_params[1][1]["message"], "Found C:/safe/doc.txt")
                self.assertEqual(seen_params[2][1]["file_path"], "C:/safe/doc.txt")
                self.assertEqual(seen_params[2][1]["max_bytes"], 128)

                # Missing ref returns clean INVALID_TEMPLATE_REF
                c2 = await orch.manage_workflows(
                    "create",
                    {
                        "workflow_id": "wf_bad_ref",
                        "name": "Bad Ref",
                        "steps": [
                            {"capability": "windows_file_read", "params": {"file_path": "${missing_step.matches.0.path}"}},
                        ],
                    },
                )
                self.assertTrue(c2["success"], c2)
                bad_res = await orch.manage_workflows("run", {"workflow_id": "wf_bad_ref"})
                self.assertFalse(bad_res["success"])
                self.assertEqual(bad_res["status"], "INVALID_TEMPLATE_REF")

            asyncio.run(_run())

    def test_07_approval_contract_256_cap_remote_gateway_bounds_resources_and_compact_json(self) -> None:
        from aiohttp.test_utils import TestClient, TestServer
        from snow.mcp.bridge import SnowMcpBridge
        from snow.mcp.registry import validate_registry
        from snow.mcp.remote_gateway import MAX_SESSIONS, RemoteMcpGateway
        from snow.mcp.tools import ALL_TOOL_NAMES, register_all_tools
        from snow.security.approval import MAX_APPROVAL_REQUESTS, ApprovalPolicyEngine
        from snow.security.context import ExecutionPrincipal
        from snow.security.db import DatabaseManager

        # 1. Registry 70/70 and compact JSON from tools
        self.assertEqual(validate_registry(), (True, []))
        self.assertEqual(len(ALL_TOOL_NAMES), 70)

        captured_tools: dict[str, Any] = {}

        class _CaptureServer:
            def tool(self, name: str, description: str = "", **kwargs):
                def _dec(fn):
                    captured_tools[name] = fn
                    return fn
                return _dec

            def resource(self, uri: str, description: str = ""):
                return lambda fn: fn

        fake_bridge = MagicMock(spec=SnowMcpBridge)
        fake_bridge.windows_battery = AsyncMock(return_value={"success": True, "data": {"level": 85, "charging": True}})
        register_all_tools(_CaptureServer(), fake_bridge)
        self.assertEqual(len(captured_tools), 70)
        compact_out = asyncio.run(captured_tools["snow_windows_battery"]())
        self.assertNotIn("\n", compact_out)
        self.assertNotIn(": ", compact_out)
        self.assertEqual(json.loads(compact_out), {"level": 85, "charging": True})

        # 2. ApprovalRequest contract & 256 cap
        pol = ApprovalPolicyEngine()
        first_req = pol.create_request(ExecutionPrincipal.AI_MCP, "windows_screenshot", "local", {})
        d = first_req.to_dict()
        self.assertEqual(d["request_id"], first_req.request_id)
        self.assertEqual(d["approval_request_id"], first_req.request_id)
        self.assertIn(f"approval_id='{first_req.request_id}'", d["next_action"])
        self.assertIn("Do not auto-retry.", d["next_action"])

        for i in range(MAX_APPROVAL_REQUESTS + 20):
            pol.create_request(ExecutionPrincipal.AI_MCP, "windows_screenshot", "local", {"i": i})
        self.assertLessEqual(len(pol._requests), MAX_APPROVAL_REQUESTS)
        self.assertNotIn(first_req.request_id, pol._requests)

        # 3. RemoteMcpGateway 256 session cap + 24h TTL + snow://clipboard/recent + snow://workflows/catalog + compact JSON
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(Path(tmpdir) / "gw.db")
            bridge = MagicMock(spec=SnowMcpBridge)
            bridge.capability_engine = MagicMock(db_manager=db)
            bridge._get_secret = MagicMock(return_value="gw-secret")
            bridge.windows_system_info = AsyncMock(return_value={"success": True, "data": {"os": "Windows"}})
            bridge.clipboard_buffer_list = AsyncMock(
                return_value={
                    "success": True,
                    "data": {
                        "items": [
                            {
                                "item_id": f"cb_{i}",
                                "preview_text": f"preview {i}",
                                "pinned": (i == 0),
                                "text_content": "SECRET_RAW_TEXT_SHOULD_BE_STRIPPED",
                                "secret": "LEAK",
                            }
                            for i in range(20)
                        ]
                    },
                }
            )
            bridge.workflow_manage = AsyncMock(
                return_value={
                    "success": True,
                    "data": {
                        "presets": [{"workflow_id": "device_health_snapshot", "name": "Health"}],
                        "custom_workflows": [{"workflow_id": "wf_1", "name": "Custom", "auth_token": "SECRET"}],
                    },
                }
            )
            gw = RemoteMcpGateway(host="127.0.0.1", port=8771, bridge=bridge)
            gw._verify_mcp_auth = lambda req: (True, "")  # type: ignore[method-assign]

            async def _run_gw() -> None:
                async with TestClient(TestServer(gw.app)) as cli:
                    # Seed an expired session (> 24h) and 260 fresh sessions
                    now_loop = asyncio.get_running_loop().time()
                    gw._active_sessions["expired-sess"] = {
                        "created_at": now_loop - 90000.0,
                        "last_seen": now_loop - 90000.0,
                    }
                    for i in range(MAX_SESSIONS + 5):
                        r = await cli.post(
                            "/mcp",
                            headers={"Mcp-Session-Id": f"sess-{i}"},
                            json={"jsonrpc": "2.0", "id": f"p-{i}", "method": "ping", "params": {}},
                        )
                        self.assertEqual(r.status, 200)
                    self.assertNotIn("expired-sess", gw._active_sessions)
                    self.assertLessEqual(len(gw._active_sessions), MAX_SESSIONS)
                    self.assertIn("last_seen", gw._active_sessions[f"sess-{MAX_SESSIONS + 4}"])

                    # resources/list includes all 3 resources
                    rl = await cli.post(
                        "/mcp",
                        json={"jsonrpc": "2.0", "id": "rl", "method": "resources/list", "params": {}},
                    )
                    rl_json = await rl.json()
                    uris = {r["uri"] for r in rl_json["result"]["resources"]}
                    self.assertEqual(
                        uris,
                        {"snow://mesh/topology", "snow://clipboard/recent", "snow://workflows/catalog"},
                    )

                    # resources/read snow://clipboard/recent caps at 15, redacts secrets/raw text, preserves pinned
                    rc = await cli.post(
                        "/mcp",
                        json={
                            "jsonrpc": "2.0",
                            "id": "rc",
                            "method": "resources/read",
                            "params": {"uri": "snow://clipboard/recent"},
                        },
                    )
                    rc_txt = (await rc.json())["result"]["contents"][0]["text"]
                    self.assertNotIn("SECRET_RAW_TEXT_SHOULD_BE_STRIPPED", rc_txt)
                    self.assertNotIn("LEAK", rc_txt)
                    rc_obj = json.loads(rc_txt)
                    self.assertEqual(len(rc_obj["data"]["items"]), 15)
                    self.assertTrue(rc_obj["data"]["items"][0]["pinned"])

                    # resources/read snow://workflows/catalog exposes presets & custom workflows, redacted
                    rw = await cli.post(
                        "/mcp",
                        json={
                            "jsonrpc": "2.0",
                            "id": "rw",
                            "method": "resources/read",
                            "params": {"uri": "snow://workflows/catalog"},
                        },
                    )
                    rw_txt = (await rw.json())["result"]["contents"][0]["text"]
                    self.assertNotIn("auth_token", rw_txt)
                    rw_obj = json.loads(rw_txt)
                    self.assertEqual(rw_obj["data"]["presets"][0]["workflow_id"], "device_health_snapshot")
                    self.assertEqual(rw_obj["data"]["custom_workflows"][0]["workflow_id"], "wf_1")

                    # tools/call dict serialization produces compact JSON without indent newlines
                    with patch.object(gw.fastmcp_server, "call_tool", new=AsyncMock(return_value={"success": True, "value": 42})):
                        tc = await cli.post(
                            "/mcp",
                            json={
                                "jsonrpc": "2.0",
                                "id": "tc-compact",
                                "method": "tools/call",
                                "params": {"name": "snow_windows_system_info", "arguments": {}},
                            },
                        )
                        self.assertEqual(tc.status, 200)
                        tc_txt = (await tc.json())["result"]["content"][0]["text"]
                        self.assertNotIn("\n", tc_txt)
                        self.assertEqual(tc_txt, '{"success":true,"value":42}')

            asyncio.run(_run_gw())


class TestV710FinalBugfixesAndPrototypes(unittest.TestCase):
    """Verify shell-chaining guard, 64-bit Win32 prototypes, file_write parity, and updater/tray polish."""

    def test_01_shell_chaining_blocked_in_terminal_and_approval(self) -> None:
        from snow.capabilities.windows.terminal import (
            SHELL_CHAIN_RE,
            TerminalSecurityTier,
            WindowsTerminalExecutor,
        )
        from snow.security.approval import ApprovalPolicyEngine
        from snow.security.context import ExecutionContext, ExecutionPrincipal

        executor = WindowsTerminalExecutor()
        approval = ApprovalPolicyEngine()
        ai_ctx = ExecutionContext(principal=ExecutionPrincipal.AI_MCP, origin="mcp")

        chained_payloads = [
            "echo hi && shutdown /s /t 0",
            "echo hi & calc.exe",
            "echo hi | findstr hi",
            "echo hi; calc.exe",
            "echo hi > out.txt",
            "echo hi < in.txt",
            "echo `whoami`",
            "echo $(whoami)",
            "echo hi\ncalc.exe",
            "echo hi\rcalc.exe",
        ]
        for cmd in chained_payloads:
            self.assertIsNotNone(SHELL_CHAIN_RE.search(cmd), f"Expected SHELL_CHAIN_RE match for {cmd!r}")
            tier = executor.classify_command(cmd, ctx=ai_ctx)
            self.assertNotEqual(tier, TerminalSecurityTier.READ_ONLY, f"Must not be READ_ONLY: {cmd!r}")

            for action in ("windows_terminal_exec", "snow_windows_terminal_exec", "desktop_exec"):
                req_app, reason, risk = approval.evaluate_policy(action, {"command": cmd}, ai_ctx)
                self.assertTrue(req_app, f"{action} must require approval for {cmd!r}")
                self.assertEqual(risk, "HIGH")
                self.assertIn("owner approval", reason or "")

        # Specifically verify dangerous chained shutdown falls back to OWNER_CONFIRMED
        self.assertEqual(
            executor.classify_command("echo hi && shutdown /s /t 0", ctx=ai_ctx),
            TerminalSecurityTier.OWNER_CONFIRMED,
        )

        # Plain single echo / Write-Output remains READ_ONLY and auto-allowed
        for safe_cmd in ("echo hello", "Write-Output hello"):
            self.assertIsNone(SHELL_CHAIN_RE.search(safe_cmd))
            self.assertEqual(executor.classify_command(safe_cmd, ctx=ai_ctx), TerminalSecurityTier.READ_ONLY)
            for action in ("windows_terminal_exec", "snow_windows_terminal_exec", "desktop_exec"):
                req_app, reason, risk = approval.evaluate_policy(action, {"command": safe_cmd}, ai_ctx)
                self.assertFalse(req_app)
                self.assertIsNone(reason)
                self.assertEqual(risk, "LOW")

    def test_02_windows_file_write_approval_id_and_mcp_error_data_parity(self) -> None:
        from snow.capabilities.engine import CapabilityResponse
        from snow.mcp.bridge import SnowMcpBridge
        from snow.mcp.tools import register_all_tools

        # 1. Verify SnowMcpBridge.windows_file_write forwards approval_id into CapabilityEngine params
        with tempfile.TemporaryDirectory() as tmpdir, \
             patch.dict(os.environ, {"SNOW_DATA_DIR": tmpdir}):
            bridge = SnowMcpBridge(
                secret_path=Path(tmpdir) / "ipc.secret",
                allowed_roots=[Path(tmpdir)],
                auto_start_core=False,
            )
            bridge.daemon_manager = MagicMock()
            bridge.daemon_manager.is_ipc_ready = AsyncMock(return_value=False)
            bridge.capability_engine = MagicMock()
            bridge.capability_engine.execute = AsyncMock(
                return_value=CapabilityResponse(success=True, status="SUCCESS", data={"written": True})
            )

            asyncio.run(
                bridge.windows_file_write(
                    file_path="note.txt",
                    content="hello",
                    device_id="peer-win",
                    approval_id="apr-999",
                )
            )
            req_passed = bridge.capability_engine.execute.call_args.args[0]
            self.assertEqual(req_passed.action, "windows_file_write")
            self.assertEqual(req_passed.params.get("approval_id"), "apr-999")
            self.assertEqual(req_passed.params.get("device_id"), "peer-win")

            # Empty approval_id is not injected
            asyncio.run(bridge.windows_file_write(file_path="note.txt", content="hello"))
            req_plain = bridge.capability_engine.execute.call_args.args[0]
            self.assertNotIn("approval_id", req_plain.params)

        # 2. Verify tools.py preserves approval_id forwarding and error data on APPROVAL_REQUIRED
        captured_tools: dict[str, Any] = {}

        class _CaptureServer:
            def tool(self, name: str, description: str = "", **kwargs):
                def _dec(fn):
                    captured_tools[name] = fn
                    return fn
                return _dec

            def resource(self, uri: str, description: str = ""):
                return lambda fn: fn

        approval_data = {
            "request_id": "req-abc",
            "approval_request_id": "req-abc",
            "next_action": "Ask owner, then retry with approval_id='req-abc'.",
        }
        approval_result = {
            "success": False,
            "status": "APPROVAL_REQUIRED",
            "error": approval_data["next_action"],
            "data": approval_data,
        }

        fake_bridge = MagicMock(spec=SnowMcpBridge)
        fake_bridge.windows_file_write = AsyncMock(return_value=approval_result)
        fake_bridge.android_launch_app = AsyncMock(return_value=approval_result)
        fake_bridge.android_notification_dismiss = AsyncMock(return_value=approval_result)
        register_all_tools(_CaptureServer(), fake_bridge)
        self.assertEqual(len(captured_tools), 70)

        for tool_name, kwargs in (
            ("snow_windows_file_write", {"file_path": "a.txt", "content": "hi", "approval_id": "req-abc"}),
            ("snow_android_launch_app", {"package_name": "org.snow"}),
            ("snow_android_notification_dismiss", {"key": "notif-1"}),
        ):
            raw_out = asyncio.run(captured_tools[tool_name](**kwargs))
            self.assertNotIn("\n", raw_out)
            self.assertNotIn(": ", raw_out)
            parsed = json.loads(raw_out)
            self.assertFalse(parsed["success"])
            self.assertEqual(parsed["status"], "APPROVAL_REQUIRED")
            self.assertEqual(parsed["data"]["request_id"], "req-abc")
            self.assertEqual(parsed["data"]["approval_request_id"], "req-abc")
            self.assertIn("approval_id='req-abc'", parsed["data"]["next_action"])

        fake_bridge.windows_file_write.assert_awaited_with(
            file_path="a.txt",
            content="hi",
            overwrite=False,
            max_bytes=262144,
            device_id="",
            approval_id="req-abc",
        )

        # When data is None, "data" key is omitted cleanly
        fake_bridge.android_launch_app = AsyncMock(
            return_value={"success": False, "status": "ERROR", "error": "boom", "data": None}
        )
        no_data_out = json.loads(asyncio.run(captured_tools["snow_android_launch_app"](package_name="org.snow")))
        self.assertNotIn("data", no_data_out)

    def test_03_updater_single_quote_escape_and_tray_icon_reuse(self) -> None:
        from snow.tray.app import SnowTrayApp
        from snow.updater import verify_authenticode_or_pe

        with tempfile.TemporaryDirectory() as tmpdir:
            installer = Path(tmpdir) / "O'Connor_snow_setup.exe"
            installer.write_bytes(b"MZ\x90\x00")
            fake_proc = MagicMock(stdout="Valid\n", returncode=0)
            with patch("sys.platform", "win32"), patch("subprocess.run", return_value=fake_proc) as mock_run:
                ok = verify_authenticode_or_pe(installer)
                self.assertTrue(ok)
                cmd_list = mock_run.call_args.args[0]
                ps_cmd = cmd_list[-1]
                self.assertIn("O''Connor_snow_setup.exe", ps_cmd)
                self.assertNotIn("O'Connor_snow_setup.exe", ps_cmd)

        if os.name == "nt":
            import ctypes
            app = SnowTrayApp(headless=False, auto_start_core=False)
            seen_nid_hicons: list[int] = []

            def _capture_notify(_msg, _nid_ptr):
                if app._nid is not None and not seen_nid_hicons:
                    seen_nid_hicons.append(int(app._nid.hIcon))
                return 1

            with patch.object(app, "_acquire_single_instance_mutex", return_value=True), \
                 patch.object(app, "refresh_status"), \
                 patch.object(app, "_resolve_snow_icon", return_value=424242) as mock_icon, \
                 patch.object(ctypes.windll.user32, "RegisterClassExW", return_value=1), \
                 patch.object(ctypes.windll.user32, "CreateWindowExW", return_value=12345), \
                 patch.object(ctypes.windll.user32, "LoadCursorW", return_value=100), \
                 patch("ctypes.windll.shell32.Shell_NotifyIconW", side_effect=_capture_notify), \
                 patch.object(ctypes.windll.user32, "GetMessageW", return_value=0), \
                 patch.object(ctypes.windll.user32, "PostMessageW", return_value=1):
                rc = app.run()
                self.assertEqual(rc, 0)
                mock_icon.assert_called_once()
                self.assertEqual(seen_nid_hicons, [424242])

    def test_04_win32_64bit_handle_prototypes(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows-only ctypes wintypes test.")

        import ctypes
        from ctypes import wintypes
        from snow.capabilities.windows import media, system

        # 1. Active window with 64-bit HWND (> 32-bit INT_MAX)
        fg_hwnd_64 = 0x00007FF812345678
        mock_user32 = MagicMock()
        mock_user32.GetForegroundWindow.return_value = fg_hwnd_64
        mock_user32.GetWindowTextLengthW.return_value = 0
        with patch("ctypes.windll.user32", mock_user32):
            res = system._default_active_window_win32()
            self.assertTrue(res["available"])
            self.assertEqual(res["hwnd"], fg_hwnd_64)
            self.assertEqual(mock_user32.GetForegroundWindow.restype, wintypes.HWND)
            self.assertEqual(mock_user32.GetWindowTextLengthW.argtypes, [wintypes.HWND])
            self.assertEqual(
                mock_user32.GetWindowTextW.argtypes,
                [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int],
            )
            self.assertEqual(
                mock_user32.GetWindowThreadProcessId.argtypes,
                [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)],
            )

        # 2. Notify Win32 prototypes
        mock_u32_n = MagicMock()
        mock_u32_n.CreateWindowExW.return_value = 0x100000001
        mock_u32_n.LoadIconW.return_value = 0x200000002
        mock_s32_n = MagicMock()
        mock_s32_n.Shell_NotifyIconW.return_value = 1
        mock_k32_n = MagicMock()
        mock_k32_n.GetModuleHandleW.return_value = 0x300000003
        with patch("ctypes.windll.user32", mock_u32_n), \
             patch("ctypes.windll.shell32", mock_s32_n), \
             patch("ctypes.windll.kernel32", mock_k32_n):
            nres = system._default_notify_win32("Title", "Body")
            self.assertTrue(nres["success"])
            self.assertEqual(mock_k32_n.GetModuleHandleW.restype, wintypes.HMODULE)
            self.assertEqual(mock_u32_n.CreateWindowExW.restype, wintypes.HWND)
            self.assertEqual(mock_u32_n.LoadIconW.restype, wintypes.HICON)
            self.assertEqual(mock_u32_n.DestroyWindow.argtypes, [wintypes.HWND])
            self.assertEqual(mock_s32_n.Shell_NotifyIconW.restype, wintypes.BOOL)

        # 3. List & Focus window Win32 prototypes
        mock_u32_lf = MagicMock()
        mock_u32_lf.GetForegroundWindow.return_value = fg_hwnd_64
        mock_u32_lf.IsWindow.return_value = 1
        mock_u32_lf.IsIconic.return_value = 0
        mock_u32_lf.SetForegroundWindow.return_value = 1
        with patch("ctypes.windll.user32", mock_u32_lf), \
             patch.object(system, "_default_list_windows_win32", return_value={
                 "success": True,
                 "windows": [{"hwnd": fg_hwnd_64, "window_title": "Test", "process_name": "app.exe", "process_id": 1}],
             }):
            fres = system._default_focus_window_win32(hwnd=fg_hwnd_64)
            self.assertTrue(fres["success"])
            self.assertEqual(mock_u32_lf.IsWindow.argtypes, [wintypes.HWND])
            self.assertEqual(mock_u32_lf.ShowWindow.argtypes, [wintypes.HWND, ctypes.c_int])
            self.assertEqual(mock_u32_lf.BringWindowToTop.argtypes, [wintypes.HWND])
            self.assertEqual(mock_u32_lf.SetForegroundWindow.argtypes, [wintypes.HWND])

        # 4. Hotkey SendInput prototypes
        mock_u32_hk = MagicMock()
        mock_u32_hk.SendInput.return_value = 4
        with patch("ctypes.windll.user32", mock_u32_hk):
            hres = system._default_send_hotkey_win32("win+d")
            self.assertTrue(hres["success"])
            self.assertEqual(
                mock_u32_hk.SendInput.argtypes,
                [wintypes.UINT, ctypes.POINTER(system._INPUT), ctypes.c_int],
            )
            self.assertEqual(mock_u32_hk.SendInput.restype, wintypes.UINT)

        # 5. Set brightness prototypes (MonitorFromWindow & dxva2 HMONITOR/HANDLE)
        mock_u32_br = MagicMock()
        mock_u32_br.GetForegroundWindow.return_value = fg_hwnd_64
        mock_u32_br.MonitorFromWindow.return_value = 0x00007FF8ABCDEF01
        mock_dxva2 = MagicMock()
        mock_dxva2.GetNumberOfPhysicalMonitorsFromHMONITOR.return_value = 0
        with patch("ctypes.windll.user32", mock_u32_br), patch("ctypes.windll.dxva2", mock_dxva2):
            bres = system._default_set_brightness_win32(50)
            self.assertFalse(bres["success"])
            self.assertEqual(mock_u32_br.GetDesktopWindow.restype, wintypes.HWND)
            self.assertEqual(mock_u32_br.MonitorFromWindow.argtypes, [wintypes.HWND, wintypes.DWORD])
            self.assertEqual(mock_u32_br.MonitorFromWindow.restype, wintypes.HMONITOR)
            self.assertEqual(
                mock_dxva2.GetNumberOfPhysicalMonitorsFromHMONITOR.argtypes,
                [wintypes.HMONITOR, ctypes.POINTER(wintypes.DWORD)],
            )
            self.assertEqual(
                mock_dxva2.SetMonitorBrightness.argtypes,
                [wintypes.HANDLE, wintypes.DWORD],
            )

        # 6. Media ole32 CoInitialize / CoCreateInstance prototypes
        mock_ole32 = MagicMock()
        mock_ole32.CoInitialize.return_value = 0
        mock_ole32.CoCreateInstance.return_value = -2147467259  # E_FAIL cleanly stops after checking prototypes
        with patch("ctypes.windll.ole32", mock_ole32):
            with self.assertRaises(OSError):
                media._with_endpoint_volume(lambda *_: None)
            self.assertEqual(mock_ole32.CoInitialize.argtypes, [wintypes.LPVOID])
            self.assertEqual(mock_ole32.CoInitialize.restype, ctypes.c_long)
            self.assertEqual(mock_ole32.CoCreateInstance.restype, ctypes.c_long)
            self.assertEqual(len(mock_ole32.CoCreateInstance.argtypes), 5)
            self.assertEqual(mock_ole32.CoUninitialize.restype, None)

        # 7. Real Win32 execution on Windows configures real _FuncPtr prototypes cleanly
        real_active = system._default_active_window_win32()
        self.assertIn("status", real_active)
        real_list = system._default_list_windows_win32(limit=3)
        self.assertTrue(real_list["success"])
        self.assertIs(ctypes.windll.user32.GetForegroundWindow.restype, wintypes.HWND)
        self.assertIs(ctypes.windll.user32.EnumWindows.restype, wintypes.BOOL)


if __name__ == "__main__":
    unittest.main()
