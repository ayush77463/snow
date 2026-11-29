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


class TestM47CMcp64ToolsMutexAndVersion(unittest.TestCase):
    """Verify 64 MCP tools, power approval gate, URL guard, tray mutex, and v7.1.0 parity."""

    def test_all_64_mcp_tools_registered_and_validated(self) -> None:
        from snow.mcp.registry import CAPABILITY_REGISTRY, validate_registry
        from snow.capabilities.windows.system import WindowsSystemControls
        from snow.capabilities.engine import CapabilityEngine, CapabilityRequest, ExecutionContext, ExecutionPrincipal

        self.assertEqual(len(CAPABILITY_REGISTRY), 64)
        validate_registry()
        for tool_name in (
            "snow_device_storage_summary",
            "snow_windows_network_info",
            "snow_android_open_url",
            "snow_windows_power_action",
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


if __name__ == "__main__":
    unittest.main()
