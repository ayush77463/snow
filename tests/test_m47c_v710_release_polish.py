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

        self.assertEqual(snow.__version__, "7.1.0")
        self.assertEqual(CoreConfig().version, "7.1.0")

        iss = (REPO_ROOT / "packaging" / "windows" / "snow_setup.iss").read_text(encoding="utf-8")
        self.assertIn("7.1.0", iss)
        self.assertIn("PrepareToInstall", iss)

        gradle = (REPO_ROOT / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("versionCode = 6", gradle)
        self.assertIn('versionName = "7.1.0"', gradle)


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
            self.assertEqual(SCHEMA_VERSION, 9)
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


if __name__ == "__main__":
    unittest.main()
