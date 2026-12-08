"""v7.1.4 Part 2 Track A behavioral test suite.

Verifies:
- Fix 0: Synchronous single-shot (<= 16 MiB) android_file_send completes cleanly in
  SnowHttpTransferServer without waiting for async file_transfer_update.
- Fix 3: Honest Web UI / bridge messaging for NOTIFICATION_TAP_REQUIRED / requires_user_tap.
- Fix 4: Unified Single-Head Active Network UI cleanup, Transfer Head sync & persistence,
  and non-Head rejection.
- Fix 5: Full bidirectional Windows PC<->PC capabilities (including reverse calls over
  outbound SnowPeerClient), remote Windows PC direct HTTPS & E2E relay file transfers,
  remote Windows apps list/launch, bridge media/share remote routing, unlocked Upload button
  in Web UI, and connect-peer stale LAN fallback to Render Hub rendezvous.
- Fix 6: v7.1.4 version parity across Track A Python, Web UI, and packaging targets.
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
import uuid

import aiohttp

import snow
from snow.core.config import CoreConfig
from snow.core.server import SnowCoreServer
from snow.mcp.bridge import SnowMcpBridge
from snow.network.node import build_android_manifest
from snow.network.peer_client import SnowPeerClient
from snow.relay.config import RelayConfig
from snow.relay.server import SnowRelayServer
from snow.security.db import DatabaseManager, hash_token
from snow.security.identity import DeviceIdentity, load_or_create_device_key_identity
from snow.security.tls import generate_self_signed_cert
from snow.transfer.http_server import SnowHttpTransferServer
from snow.transfer.manager import TransferManager, TransferState
from snow.transfer.storage import TransferStorageManager
from snow.updater import CURRENT_VERSION as UPDATER_VERSION
from snow.web.server import SnowWebServer


REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _make_identity(name: str, device_id: str | None = None) -> DeviceIdentity:
    did = device_id or str(uuid.uuid4())
    seed = hashlib.sha256(did.encode("utf-8")).hexdigest()[:8].upper()
    return DeviceIdentity(
        device_id=did,
        device_name=name,
        created_at="2026-01-01T00:00:00+00:00",
        snow_id=f"SNW-{seed[:4]}-{seed[4:8]}",
    )


async def _web_authed_session(
    web_srv: SnowWebServer,
    client: aiohttp.ClientSession,
) -> tuple[str, dict[str, str]]:
    base = f"http://127.0.0.1:{web_srv.port}"
    async with client.post(
        f"{base}/api/auth/session",
        json={"token": web_srv.bootstrap_token},
    ) as resp:
        assert resp.status == 200
        body = await resp.json()
        csrf = body["csrf_token"]
    return base, {"X-CSRF-Token": csrf}


def _create_isolated_core(
    root_dir: Path,
    name: str,
    *,
    relay_enabled: bool = False,
    relay_url: str = "",
) -> tuple[SnowCoreServer, DatabaseManager, Path]:
    root_dir.mkdir(parents=True, exist_ok=True)
    xfer_dir = root_dir / "transfers"
    xfer_dir.mkdir(parents=True, exist_ok=True)
    db_path = root_dir / "snow_devices.db"
    db = DatabaseManager(db_path)
    if not relay_enabled:
        db.set_setting("remote_relay_enabled", "false")
    else:
        db.set_setting("remote_relay_enabled", "true")
    cert_p = root_dir / "server.crt"
    key_p = root_dir / "server.key"
    generate_self_signed_cert(cert_p, key_p, common_name=name.lower().replace(" ", "-"))

    prev_data_dir = os.environ.get("SNOW_DATA_DIR")
    os.environ["SNOW_DATA_DIR"] = str(root_dir)
    try:
        key_ident = load_or_create_device_key_identity(data_dir=root_dir)
        ident = DeviceIdentity(
            device_id=str(uuid.uuid4()),
            device_name=name,
            created_at="2026-01-01T00:00:00+00:00",
            snow_id=key_ident.snow_id,
        )
        cfg = CoreConfig(
            app_name=f"SNOW Test {name}",
            port=_free_port(),
            transfer_port=_free_port(),
            ipc_port=_free_port(),
            discovery_port=0,
            discovery_enabled=False,
            transfer_root=str(xfer_dir),
            tls_cert_path=str(cert_p),
            tls_key_path=str(key_p),
            ipc_secret_path=str(root_dir / "ipc.secret"),
            relay_enabled=relay_enabled,
            relay_url=relay_url,
            auth_timeout=10.0,
        )
        core = SnowCoreServer(config=cfg, db_manager=db, device_identity=ident)
        core.capability_engine.files.add_allowed_root(xfer_dir)
        core.ws_server.windows_files = core.capability_engine.files
    finally:
        if prev_data_dir is None:
            os.environ.pop("SNOW_DATA_DIR", None)
        else:
            os.environ["SNOW_DATA_DIR"] = prev_data_dir
    return core, db, xfer_dir


class TestV714Fix0AndFix3(unittest.IsolatedAsyncioTestCase):
    """Fix 0 synchronous single-shot download & Fix 3 honest tap messaging."""

    async def test_01_fix0_sync_android_file_send_completes_without_update(self) -> None:
        with tempfile.TemporaryDirectory(prefix="snow_v714_fix0_") as tmp:
            root = Path(tmp) / "core"
            prev_env = os.environ.get("SNOW_DATA_DIR")
            os.environ["SNOW_DATA_DIR"] = str(root)
            core, db, xfer_dir = _create_isolated_core(root, "Fix0-PC")
            try:
                with patch("snow.core.server.UsbWatcher", side_effect=RuntimeError("skip usb watcher in test")):
                    core.usb_watcher = None
                await core.start()

                android_id = str(uuid.uuid4())
                raw_tok = "tok_fix0_" + uuid.uuid4().hex
                db.insert_paired_device(
                    device_id=android_id,
                    device_name="Test Phone",
                    auth_token_hash=hash_token(raw_tok),
                    trust_tier="owner",
                    platform="android",
                    capabilities_json=build_android_manifest().to_json(),
                )

                # Small payload (<= 16 MiB) defaults to synchronous single-shot download
                small_file = xfer_dir / "notes_small.txt"
                payload_bytes = b"SNOW_V714_FIX0_SYNC_SINGLE_SHOT_" * 64
                small_file.write_bytes(payload_bytes)

                async def _fake_route_offer(action: str, target: str = "", data: dict | None = None, **_kwargs):
                    return {"success": True, "status": "SUCCESS", "data": {"accepted": True, "transfer_id": (data or {}).get("transfer_id")}}

                core.session_router.route_request = AsyncMock(side_effect=_fake_route_offer)

                res_sync = await core.ipc_server._handle_android_file_send(
                    {"device_id": android_id, "file_path": str(small_file)}
                )
                self.assertTrue(res_sync.get("success"), res_sync)
                tid_sync = res_sync["data"]["transfer_id"]
                rec_sync = core.transfer_manager.get_transfer(tid_sync)
                self.assertIsNotNone(rec_sync)
                self.assertFalse(rec_sync.awaiting_receiver_ack)

                # Downloading via HTTP transfer server completes transfer immediately
                http_port = core.http_transfer_server.bound_port
                ssl_ctx = ssl.create_default_context()
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
                connector = aiohttp.TCPConnector(ssl=ssl_ctx)
                async with aiohttp.ClientSession(connector=connector) as client:
                    async with client.get(
                        f"https://127.0.0.1:{http_port}/api/v1/transfers/download/{tid_sync}",
                        headers={"Authorization": f"Bearer {raw_tok}", "X-Snow-Device-Id": android_id},
                    ) as resp:
                        self.assertEqual(resp.status, 200)
                        downloaded = await resp.read()
                self.assertEqual(downloaded, payload_bytes)
                self.assertEqual(rec_sync.status, TransferState.COMPLETED)

                # Explicit async_transfer=True (distinct file) MUST wait for file_transfer_update receiver ack
                async_file = xfer_dir / "notes_async.txt"
                async_file.write_bytes(b"SNOW_V714_FIX0_ASYNC_ACK_" * 64)
                res_async = await core.ipc_server._handle_android_file_send(
                    {"device_id": android_id, "file_path": str(async_file), "async_transfer": True}
                )
                self.assertTrue(res_async.get("success"), res_async)
                tid_async = res_async.get("transfer_id") or (res_async.get("data") or {}).get("transfer_id")
                self.assertTrue(tid_async, res_async)
                rec_async = core.transfer_manager.get_transfer(tid_async)
                self.assertIsNotNone(rec_async)
                self.assertTrue(rec_async.awaiting_receiver_ack)
                async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ssl_ctx)) as client:
                    async with client.get(
                        f"https://127.0.0.1:{http_port}/api/v1/transfers/download/{tid_async}",
                        headers={"Authorization": f"Bearer {raw_tok}", "X-Snow-Device-Id": android_id},
                    ) as resp:
                        self.assertEqual(resp.status, 200)
                        _ = await resp.read()
                self.assertNotEqual(rec_async.status, TransferState.COMPLETED)
            finally:
                await core.stop()
                if prev_env is None:
                    os.environ.pop("SNOW_DATA_DIR", None)
                else:
                    os.environ["SNOW_DATA_DIR"] = prev_env

    async def test_02_fix3_honest_background_app_launch_messaging(self) -> None:
        with tempfile.TemporaryDirectory(prefix="snow_v714_fix3_") as tmp:
            prev_env = os.environ.get("SNOW_DATA_DIR")
            os.environ["SNOW_DATA_DIR"] = tmp
            try:
                bridge = SnowMcpBridge(auto_start_core=False, is_owner_channel=True)
                bridge.call = AsyncMock(
                    return_value={
                        "success": True,
                        "status": "OK",
                        "data": {
                            "app_name": "Spotify",
                            "package_name": "com.spotify.music",
                            "delivery_mode": "NOTIFICATION_TAP_REQUIRED",
                            "requires_user_tap": True,
                        },
                    }
                )
                bridge_res = await bridge.android_launch_app("com.spotify.music", device_id="phone-1")
                self.assertTrue(bridge_res.get("success"))
                self.assertEqual(bridge_res.get("delivery_mode"), "NOTIFICATION_TAP_REQUIRED")
                self.assertTrue(bridge_res.get("requires_user_tap"))

                web_srv = SnowWebServer(host="127.0.0.1", port=_free_port(), bridge=bridge, auto_open_browser=False)
                await web_srv.start()
                try:
                    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as client:
                        base, headers = await _web_authed_session(web_srv, client)
                        async with client.post(
                            f"{base}/api/apps/android/launch",
                            json={"package_name": "com.spotify.music", "device_id": "phone-1"},
                            headers=headers,
                        ) as resp:
                            self.assertEqual(resp.status, 200)
                            payload = await resp.json()
                            self.assertTrue(payload.get("success"))
                            self.assertEqual(payload.get("delivery_mode"), "NOTIFICATION_TAP_REQUIRED")
                            self.assertTrue(payload.get("requires_user_tap"))
                finally:
                    await web_srv.stop()
            finally:
                if prev_env is None:
                    os.environ.pop("SNOW_DATA_DIR", None)
                else:
                    os.environ["SNOW_DATA_DIR"] = prev_env

        app_js = (REPO_ROOT / "src" / "snow" / "web" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("NOTIFICATION_TAP_REQUIRED", app_js)
        self.assertIn("Tap notification on phone to open", app_js)


class TestV714Fix4UnifiedActiveNetwork(unittest.IsolatedAsyncioTestCase):
    """Fix 4 Unified Single-Head Active Network UI & live Transfer Head sync."""

    def test_03_fix4_web_ui_single_head_cleanup(self) -> None:
        html = (REPO_ROOT / "src" / "snow" / "web" / "static" / "index.html").read_text(encoding="utf-8")
        js = (REPO_ROOT / "src" / "snow" / "web" / "static" / "app.js").read_text(encoding="utf-8")

        self.assertIn('id="active-network-card"', html)
        self.assertIn('id="devices-network-info-card"', html)
        self.assertIn("ai-settings", html)
        self.assertNotIn("SNW-NET-XXXXXXXX", html)
        self.assertNotIn("SNW-NET-XXXXXXXX", js)
        self.assertNotIn('id="network-merge-card"', html)
        self.assertNotIn("Network Merge Decisions", html)
        self.assertNotIn("Owner Consent", html)
        self.assertNotIn("Owner Consent", js)
        self.assertNotIn("net-policy-select", js)
        self.assertNotIn("Net Policy", js)
        self.assertIn("Transfer Head", js)
        self.assertIn("renderActiveNetworkCard", js)

    async def test_04_fix4_live_transfer_head_sync_and_reconnect_persistence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="snow_v714_fix4_") as tmp:
            dir_a = Path(tmp) / "core_a"
            dir_b = Path(tmp) / "core_b"
            prev_env = os.environ.get("SNOW_DATA_DIR")

            core_a, db_a, _ = _create_isolated_core(dir_a, "PC-Alpha")
            core_b, db_b, _ = _create_isolated_core(dir_b, "PC-Beta")

            os.environ["SNOW_DATA_DIR"] = str(dir_a)
            web_srv = None
            try:
                await core_a.start()
                await core_b.start()

                pin = core_a.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
                pair_res = await core_b.connect_peer(
                    host="127.0.0.1",
                    port=core_a.ws_server.bound_port,
                    pin=pin,
                )
                self.assertTrue(pair_res.get("success"), pair_res)

                id_a = core_a.device_identity.device_id
                id_b = core_b.device_identity.device_id
                net_id = core_a._get_local_network_head_meta()["network_id"]

                # Core A is initially Network Head on both sides
                self.assertEqual((db_a.get_active_network() or {}).get("head_device_id"), id_a)
                # Give async roster sync a brief tick if queued
                for _ in range(15):
                    if (db_b.get_active_network() or {}).get("head_device_id") == id_a:
                        break
                    await asyncio.sleep(0.05)
                self.assertEqual((db_b.get_active_network() or {}).get("head_device_id"), id_a)

                # Non-Head Core B attempting to transfer head must be rejected
                with self.assertRaises(PermissionError):
                    await core_b.transfer_network_head(net_id, id_b)
                self.assertEqual((db_a.get_active_network() or {}).get("head_device_id"), id_a)

                # Wire Web Dashboard onto Core A's IPC
                bridge_a = SnowMcpBridge(
                    host="127.0.0.1",
                    port=core_a.ipc_server.bound_port,
                    secret=core_a.ipc_server._secret,
                    auto_start_core=False,
                    is_owner_channel=True,
                )
                web_srv = SnowWebServer(host="127.0.0.1", port=_free_port(), bridge=bridge_a, auto_open_browser=False)
                web_srv.core_server = core_a
                await web_srv.start()

                async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as client:
                    base, headers = await _web_authed_session(web_srv, client)

                    async with client.post(
                        f"{base}/api/networks/transfer-head",
                        json={"network_id": net_id, "new_head_device_id": id_b},
                        headers=headers,
                    ) as resp:
                        self.assertEqual(resp.status, 200)
                        body = await resp.json()
                        self.assertTrue(body.get("success"), body)
                        net_obj = body.get("network") or {}
                        self.assertEqual(net_obj.get("head_device_id"), id_b)

                    # Core A & Core B both immediately know Core B is the new Network Head
                    self.assertEqual((db_a.get_active_network() or {}).get("head_device_id"), id_b)
                    for _ in range(25):
                        if (db_b.get_active_network() or {}).get("head_device_id") == id_b:
                            break
                        await asyncio.sleep(0.05)
                    self.assertEqual((db_b.get_active_network() or {}).get("head_device_id"), id_b)

                    # Core A (no longer Head) attempting another transfer must fail
                    async with client.post(
                        f"{base}/api/networks/transfer-head",
                        json={"network_id": net_id, "new_head_device_id": id_a},
                        headers=headers,
                    ) as resp_reject:
                        self.assertEqual(resp_reject.status, 403)
                        rej = await resp_reject.json()
                        self.assertFalse(rej.get("success"))

                    async with client.get(f"{base}/api/networks") as resp_list:
                        self.assertEqual(resp_list.status, 200)
                        list_data = await resp_list.json()
                        self.assertTrue(list_data.get("success"))
                        matched = [n for n in list_data.get("networks", []) if n.get("network_id") == net_id]
                        self.assertTrue(matched)
                        self.assertEqual(matched[0].get("head_device_id"), id_b)
                        self.assertFalse(matched[0].get("is_local_head"))

                # Reconnect Core B -> Core A via stored auth_token (Tier 2 route_request + SnowPeerClient auth_request);
                # Head must remain Core B (never revert to Core A).
                peer_tok_b_to_a = core_b.session_router.get_peer_token(id_a)
                await core_b.disconnect_peer(id_a)
                await asyncio.sleep(0.1)
                reconn = await core_b.session_router.route_request("desktop_status", id_a, {})
                self.assertTrue(reconn.get("success"), reconn)
                if peer_tok_b_to_a:
                    reconn_client = SnowPeerClient(
                        host="127.0.0.1",
                        port=core_a.ws_server.bound_port,
                        identity=core_b.device_identity,
                        use_tls=True,
                        request_handler=core_b._handle_incoming_peer_request,
                    )
                    auth_res = await reconn_client.connect(auth_token=peer_tok_b_to_a, timeout=10.0)
                    try:
                        self.assertTrue(auth_res.success, auth_res)
                        if auth_res.head_device_id:
                            self.assertEqual(auth_res.head_device_id, id_b)
                    finally:
                        await reconn_client.close()
                self.assertEqual((db_a.get_active_network() or {}).get("head_device_id"), id_b)
                self.assertEqual((db_b.get_active_network() or {}).get("head_device_id"), id_b)
            finally:
                if web_srv is not None:
                    await web_srv.stop()
                await core_b.stop()
                await core_a.stop()
                if prev_env is None:
                    os.environ.pop("SNOW_DATA_DIR", None)
                else:
                    os.environ["SNOW_DATA_DIR"] = prev_env


class TestV714Fix5BidirectionalPc2PcAndRelay(unittest.IsolatedAsyncioTestCase):
    """Fix 5 Full bidirectional PC<->PC capabilities, files, apps, bridge & rendezvous."""

    async def test_05_fix5_bidirectional_pc2pc_capabilities_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="snow_v714_fix5_cap_") as tmp:
            dir_a = Path(tmp) / "core_a"
            dir_b = Path(tmp) / "core_b"
            prev_env = os.environ.get("SNOW_DATA_DIR")

            core_a, db_a, _ = _create_isolated_core(dir_a, "PC-One")
            core_b, db_b, _ = _create_isolated_core(dir_b, "PC-Two")
            try:
                await core_a.start()
                await core_b.start()

                pin = core_b.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
                # Core A dials outbound to Core B
                pair_res = await core_a.connect_peer(
                    host="127.0.0.1",
                    port=core_b.ws_server.bound_port,
                    pin=pin,
                )
                self.assertTrue(pair_res.get("success"), pair_res)

                id_a = core_a.device_identity.device_id
                id_b = core_b.device_identity.device_id

                # Direction A -> B over outbound SnowPeerClient
                res_ab = await core_a.session_router.route_request("apps_windows", id_b, {})
                self.assertTrue(res_ab.get("success"), res_ab)
                inner_ab = res_ab.get("data", {})
                if isinstance(inner_ab.get("data"), dict):
                    inner_ab = inner_ab["data"]
                self.assertIsInstance(inner_ab.get("apps"), list)
                self.assertIn("notepad", inner_ab["apps"])

                # Direction B -> A over Core A's outbound SnowPeerClient.request_handler!
                res_ba = await core_b.session_router.route_request("apps_windows", id_a, {})
                self.assertTrue(res_ba.get("success"), res_ba)
                inner_ba = res_ba.get("data", {})
                if isinstance(inner_ba.get("data"), dict):
                    inner_ba = inner_ba["data"]
                self.assertIsInstance(inner_ba.get("apps"), list)
                self.assertIn("notepad", inner_ba["apps"])

                # Enforce 5-tier permission on Core A when Core B calls into Core A
                core_a.node_registry.set_permission_profile(id_b, "files_only")
                denied = await core_b.session_router.route_request(
                    "desktop_app_launch", id_a, {"app_name": "notepad"}
                )
                self.assertFalse(denied.get("success"), denied)
                self.assertEqual(denied.get("status"), "PERMISSION_DENIED")

                allowed_ro = await core_b.session_router.route_request("desktop_status", id_a, {})
                self.assertTrue(allowed_ro.get("success"), allowed_ro)
            finally:
                await core_a.stop()
                await core_b.stop()
                if prev_env is None:
                    os.environ.pop("SNOW_DATA_DIR", None)
                else:
                    os.environ["SNOW_DATA_DIR"] = prev_env

    async def test_06_fix5_remote_windows_files_direct_https_and_web_api(self) -> None:
        app_js = (REPO_ROOT / "src" / "snow" / "web" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("uploadBtn.disabled = isLocalTarget || !isTargetOnline;", app_js)

        with tempfile.TemporaryDirectory(prefix="snow_v714_fix5_files_") as tmp:
            dir_a = Path(tmp) / "core_a"
            dir_b = Path(tmp) / "core_b"
            prev_env = os.environ.get("SNOW_DATA_DIR")

            core_a, db_a, xfer_a = _create_isolated_core(dir_a, "Sender-PC")
            core_b, db_b, xfer_b = _create_isolated_core(dir_b, "Receiver-PC")
            os.environ["SNOW_DATA_DIR"] = str(dir_a)
            web_srv = None
            try:
                await core_a.start()
                await core_b.start()

                pin = core_b.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
                pair_res = await core_a.connect_peer(
                    host="127.0.0.1",
                    port=core_b.ws_server.bound_port,
                    pin=pin,
                )
                self.assertTrue(pair_res.get("success"), pair_res)
                id_b = core_b.device_identity.device_id

                bridge_a = SnowMcpBridge(
                    host="127.0.0.1",
                    port=core_a.ipc_server.bound_port,
                    secret=core_a.ipc_server._secret,
                    auto_start_core=False,
                    is_owner_channel=True,
                )
                web_srv = SnowWebServer(host="127.0.0.1", port=_free_port(), bridge=bridge_a, auto_open_browser=False)
                web_srv.core_server = core_a
                await web_srv.start()

                async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as client:
                    base, headers = await _web_authed_session(web_srv, client)

                    # Upload from Core A Web Dashboard -> Core B (Direct HTTPS :8766)
                    upload_content = b"PC2PC_DIRECT_UPLOAD_BYTES_" * 128
                    form = aiohttp.FormData()
                    form.add_field("device_id", id_b)
                    form.add_field("device_type", "windows")
                    form.add_field("file", upload_content, filename="hello_pc2pc.txt", content_type="text/plain")
                    async with client.post(f"{base}/api/files/upload", data=form, headers=headers) as resp:
                        self.assertEqual(resp.status, 200)
                        up_json = await resp.json()
                        self.assertTrue(up_json.get("success"), up_json)

                    received = xfer_b / "hello_pc2pc.txt"
                    self.assertTrue(received.is_file(), f"Missing uploaded file on Core B at {received}")
                    self.assertEqual(received.read_bytes(), upload_content)

                    # Download from Core B -> Core A via Web Dashboard (Direct HTTPS :8766)
                    remote_src = xfer_b / "from_b_to_a.bin"
                    dl_content = b"PC2PC_DIRECT_DOWNLOAD_BYTES_" * 96
                    remote_src.write_bytes(dl_content)

                    async with client.post(
                        f"{base}/api/files/download",
                        json={
                            "device_id": id_b,
                            "device_type": "windows",
                            "file_name": "from_b_to_a.bin",
                            "file_path": str(remote_src),
                        },
                        headers=headers,
                    ) as resp_dl:
                        self.assertEqual(resp_dl.status, 200)
                        dl_json = await resp_dl.json()
                        self.assertTrue(dl_json.get("success"), dl_json)

                    # Verify downloaded file landed cleanly on Core A
                    dl_path = Path(
                        (dl_json.get("data") or {}).get("destination_path")
                        or (xfer_a / "from_b_to_a.bin")
                    )
                    self.assertTrue(dl_path.is_file(), f"Missing downloaded file on Core A at {dl_path}")
                    self.assertEqual(dl_path.read_bytes(), dl_content)
            finally:
                if web_srv is not None:
                    await web_srv.stop()
                await core_a.stop()
                await core_b.stop()
                if prev_env is None:
                    os.environ.pop("SNOW_DATA_DIR", None)
                else:
                    os.environ["SNOW_DATA_DIR"] = prev_env

    async def test_07_fix5_remote_windows_files_e2e_relay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="snow_v714_fix5_relay_") as tmp:
            dir_a = Path(tmp) / "core_a"
            dir_b = Path(tmp) / "core_b"
            prev_env = os.environ.get("SNOW_DATA_DIR")
            prev_dev_hub = os.environ.get("SNOW_ALLOW_DEV_HUB_HTTP")
            os.environ["SNOW_ALLOW_DEV_HUB_HTTP"] = "1"

            relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, shared_secret="v714-relay-secret", enabled=True))
            await relay.start()
            relay_port = int(relay._site._server.sockets[0].getsockname()[1])
            hub_base = f"http://127.0.0.1:{relay_port}"

            core_a, db_a, xfer_a = _create_isolated_core(dir_a, "Relay-PC-A", relay_enabled=True, relay_url=hub_base)
            core_b, db_b, xfer_b = _create_isolated_core(dir_b, "Relay-PC-B", relay_enabled=True, relay_url=hub_base)
            try:
                await core_a.start()
                await core_b.start()

                with patch("snow.core.config.resolve_default_hub_url", return_value=hub_base):
                    os.environ["SNOW_DATA_DIR"] = str(dir_b)
                    await core_b.configure_relay(enabled=True, relay_url=f"ws://127.0.0.1:{relay_port}/v1/tunnel")
                    pin = core_b.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
                    rdv_id = await core_b.open_rendezvous_for_pairing(pin=pin, ttl_seconds=60, await_sync=True)
                    self.assertTrue(rdv_id)

                    os.environ["SNOW_DATA_DIR"] = str(dir_a)
                    await core_a.configure_relay(enabled=True, relay_url=f"ws://127.0.0.1:{relay_port}/v1/tunnel")
                    pair_res = await core_a.connect_peer(
                        snow_id=core_b.device_identity.snow_id,
                        pin=pin,
                        use_rendezvous=True,
                    )
                    self.assertTrue(pair_res.get("success"), pair_res)

                    id_b = core_b.device_identity.device_id
                    # Ensure direct routes are disabled so E2E relay is forced
                    await core_a.disconnect_peer(id_b)
                    # Re-establish relay tunnel cleanly if needed
                    if not (core_a.relay_client and getattr(core_a.relay_client, "_is_connected", False)):
                        await core_a.configure_relay(enabled=True, relay_url=f"ws://127.0.0.1:{relay_port}/v1/tunnel")
                    db_a.update_device_endpoint(id_b, "127.0.0.1", _free_port())
                    core_a.session_router.mark_route_unavailable(id_b, "lan", "simulated NAT offline")

                    # Force relay tunnel connect if not yet handshaked after disconnect
                    tun = getattr(core_a.relay_client, "_tunnels", {}).get(id_b)
                    if tun is None or not getattr(tun, "handshake_done", False):
                        await core_a.relay_client.initiate_e2e_tunnel(id_b)

                    # Send file Core A -> Core B over E2E Relay
                    src_file = xfer_a / "relay_up.txt"
                    up_bytes = b"E2E_RELAY_PC2PC_UPLOAD_" * 64
                    src_file.write_bytes(up_bytes)
                    send_res = await core_a.peer_file_send(id_b, str(src_file))
                    self.assertTrue(send_res.get("success"), send_res)
                    self.assertEqual((xfer_b / "relay_up.txt").read_bytes(), up_bytes)

                    # Pull file Core B -> Core A over E2E Relay
                    remote_file = xfer_b / "relay_down.txt"
                    down_bytes = b"E2E_RELAY_PC2PC_DOWNLOAD_" * 64
                    remote_file.write_bytes(down_bytes)
                    recv_res = await core_a.peer_file_receive(
                        id_b,
                        file_name="relay_down.txt",
                        file_path=str(remote_file),
                    )
                    self.assertTrue(recv_res.get("success"), recv_res)
                    dl_dest = Path(recv_res["data"]["destination_path"])
                    self.assertEqual(dl_dest.read_bytes(), down_bytes)
            finally:
                await core_a.stop()
                await core_b.stop()
                await relay.stop()
                if prev_env is None:
                    os.environ.pop("SNOW_DATA_DIR", None)
                else:
                    os.environ["SNOW_DATA_DIR"] = prev_env
                if prev_dev_hub is None:
                    os.environ.pop("SNOW_ALLOW_DEV_HUB_HTTP", None)
                else:
                    os.environ["SNOW_ALLOW_DEV_HUB_HTTP"] = prev_dev_hub

    async def test_08_fix5_remote_windows_apps_and_bridge_routing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="snow_v714_fix5_apps_") as tmp:
            dir_a = Path(tmp) / "core_a"
            dir_b = Path(tmp) / "core_b"
            prev_env = os.environ.get("SNOW_DATA_DIR")

            core_a, db_a, _ = _create_isolated_core(dir_a, "Web-Host-PC")
            core_b, db_b, _ = _create_isolated_core(dir_b, "Remote-Apps-PC")
            os.environ["SNOW_DATA_DIR"] = str(dir_a)
            web_srv = None
            try:
                await core_a.start()
                await core_b.start()

                pin = core_b.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
                pair_res = await core_a.connect_peer(
                    host="127.0.0.1",
                    port=core_b.ws_server.bound_port,
                    pin=pin,
                )
                self.assertTrue(pair_res.get("success"), pair_res)
                id_b = core_b.device_identity.device_id

                local_launch_spy = AsyncMock(return_value={"success": True})
                remote_launch_spy = AsyncMock(return_value={"success": True, "app_name": "calc", "pid": 9999, "status": "LAUNCHED"})
                core_a.ws_server.windows_apps.launch_app = local_launch_spy
                core_b.ws_server.windows_apps.launch_app = remote_launch_spy

                bridge_a = SnowMcpBridge(
                    host="127.0.0.1",
                    port=core_a.ipc_server.bound_port,
                    secret=core_a.ipc_server._secret,
                    auto_start_core=False,
                    is_owner_channel=True,
                )
                web_srv = SnowWebServer(host="127.0.0.1", port=_free_port(), bridge=bridge_a, auto_open_browser=False)
                web_srv.core_server = core_a
                await web_srv.start()

                async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as client:
                    base, headers = await _web_authed_session(web_srv, client)
                    async with client.get(f"{base}/api/apps/windows?device_id={id_b}") as resp:
                        self.assertEqual(resp.status, 200)
                        apps_json = await resp.json()
                        self.assertTrue(apps_json.get("success"), apps_json)
                        self.assertEqual(apps_json.get("device_id"), id_b)
                        self.assertIn("calc", apps_json.get("apps", []))

                    async with client.post(
                        f"{base}/api/apps/windows/launch",
                        json={"app_name": "calc", "device_id": id_b},
                        headers=headers,
                    ) as resp_launch:
                        self.assertEqual(resp_launch.status, 200)
                        launch_json = await resp_launch.json()
                        self.assertTrue(launch_json.get("success"), launch_json)

                remote_launch_spy.assert_called_once()
                local_launch_spy.assert_not_called()

                # Verify bridge.media_control & bridge.share_link route to remote Windows peer via send_device_request
                bridge_spy = SnowMcpBridge(auto_start_core=False, is_owner_channel=True)
                bridge_spy.list_devices = AsyncMock(
                    return_value={
                        "success": True,
                        "data": {
                            "devices": [
                                {"device_id": core_a.device_identity.device_id, "device_name": "Local PC", "is_local": True, "platform": "windows"},
                                {"device_id": id_b, "device_name": "Remote-Apps-PC", "is_local": False, "platform": "windows", "online": True},
                            ]
                        },
                    }
                )
                bridge_spy.send_device_request = AsyncMock(return_value={"success": True, "status": "OK"})
                bridge_spy._execute_local_or_ipc = AsyncMock(return_value={"success": True})

                await bridge_spy.media_control("play_pause", target="windows", device_id=id_b)
                bridge_spy.send_device_request.assert_awaited_once()
                mc_kw = bridge_spy.send_device_request.await_args.kwargs
                self.assertEqual(mc_kw["device_id"], id_b)
                self.assertEqual(mc_kw["action"], "media_control")
                self.assertEqual(mc_kw["data"], {"action": "play_pause"})
                bridge_spy._execute_local_or_ipc.assert_not_awaited()

                bridge_spy.send_device_request.reset_mock()
                await bridge_spy.share_link("https://example.org", text="hello", target="windows", device_id=id_b)
                bridge_spy.send_device_request.assert_awaited_once()
                sl_kw = bridge_spy.send_device_request.await_args.kwargs
                self.assertEqual(sl_kw["device_id"], id_b)
                self.assertEqual(sl_kw["action"], "share_link")
                self.assertEqual(sl_kw["data"], {"url": "https://example.org", "text": "hello"})
                bridge_spy._execute_local_or_ipc.assert_not_awaited()
            finally:
                if web_srv is not None:
                    await web_srv.stop()
                await core_a.stop()
                await core_b.stop()
                if prev_env is None:
                    os.environ.pop("SNOW_DATA_DIR", None)
                else:
                    os.environ["SNOW_DATA_DIR"] = prev_env

    async def test_09_fix5_connect_peer_stale_lan_fallback_to_rendezvous(self) -> None:
        with tempfile.TemporaryDirectory(prefix="snow_v714_fix5_rdv_") as tmp:
            prev_env = os.environ.get("SNOW_DATA_DIR")
            os.environ["SNOW_DATA_DIR"] = tmp
            try:
                bridge = SnowMcpBridge(auto_start_core=False, is_owner_channel=True)
                calls: list[dict] = []

                async def _mock_mesh_connect(**kwargs):
                    calls.append(dict(kwargs))
                    if not kwargs.get("use_rendezvous"):
                        return {
                            "success": False,
                            "status": "CONNECTION_FAILED",
                            "error": "Timed out dialing stale LAN endpoint",
                        }
                    return {
                        "success": True,
                        "status": "CONNECTED",
                        "device_id": str(uuid.uuid4()),
                    }

                bridge.mesh_connect_peer = AsyncMock(side_effect=_mock_mesh_connect)
                web_srv = SnowWebServer(host="127.0.0.1", port=_free_port(), bridge=bridge, auto_open_browser=False)
                web_srv._resolve_snow_id_directory = AsyncMock(
                    return_value={
                        "found": True,
                        "snow_id": "SNW-ABCD-EF12",
                        "host": "192.0.2.55",
                        "port": 8765,
                        "device_name": "Remote-PC",
                    }
                )
                await web_srv.start()
                try:
                    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as client:
                        base, headers = await _web_authed_session(web_srv, client)
                        # Case A: Pre-probe detects unreachable stale LAN IP -> goes straight to use_rendezvous=True
                        async with client.post(
                            f"{base}/api/devices/connect-peer",
                            json={"snow_id": "SNW-ABCD-EF12", "pin": "123456"},
                            headers=headers,
                        ) as resp:
                            self.assertEqual(resp.status, 200)
                            body = await resp.json()
                            self.assertTrue(body.get("success"), body)
                        self.assertTrue(calls[-1].get("use_rendezvous"))

                        # Case B: Probe sees open port, but handshake returns CONNECTION_FAILED -> auto-fallback to use_rendezvous=True
                        calls.clear()
                        with patch.object(web_srv, "_probe_tcp_reachable", AsyncMock(return_value=True)):
                            async with client.post(
                                f"{base}/api/devices/connect-peer",
                                json={"snow_id": "SNW-ABCD-EF12", "pin": "123456"},
                                headers=headers,
                            ) as resp2:
                                self.assertEqual(resp2.status, 200)
                                body2 = await resp2.json()
                                self.assertTrue(body2.get("success"), body2)
                        self.assertGreaterEqual(len(calls), 2)
                        self.assertFalse(calls[0].get("use_rendezvous"))
                        self.assertTrue(calls[-1].get("use_rendezvous"))
                finally:
                    await web_srv.stop()
            finally:
                if prev_env is None:
                    os.environ.pop("SNOW_DATA_DIR", None)
                else:
                    os.environ["SNOW_DATA_DIR"] = prev_env


class TestV714Fix6VersionParity(unittest.TestCase):
    """Fix 6 Version 7.1.4 consistency across Track A Python, Web UI, and packaging."""

    def test_10_fix6_version_714_consistency(self) -> None:
        self.assertEqual(snow.__version__, "7.1.4")
        self.assertEqual(CoreConfig.version, "7.1.4")
        self.assertEqual(UPDATER_VERSION, "7.1.4")

        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "7.1.4"', pyproject)

        iss_text = (REPO_ROOT / "packaging" / "windows" / "snow_setup.iss").read_text(encoding="utf-8")
        self.assertIn('#define MyAppVersion "7.1.4"', iss_text)

        build_rel = (REPO_ROOT / "packaging" / "windows" / "build_release.py").read_text(encoding="utf-8")
        self.assertIn("7.1.4", build_rel)

        index_html = (REPO_ROOT / "src" / "snow" / "web" / "static" / "index.html").read_text(encoding="utf-8")
        app_js = (REPO_ROOT / "src" / "snow" / "web" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("SNOW v7.1.4", index_html)
        self.assertIn('"7.1.4"', app_js)

        with tempfile.TemporaryDirectory(prefix="snow_v714_apk_") as tmp:
            fake_apk = Path(tmp) / "SNOW-Mobile-7.1.4.apk"
            fake_apk.write_bytes(b"PK\x03\x04FAKE_APK_714")
            cfg = CoreConfig(
                port=_free_port(),
                transfer_port=_free_port(),
                ipc_port=_free_port(),
                discovery_enabled=False,
                transfer_root=tmp,
                staged_apk_path=str(fake_apk),
            )
            http_srv = SnowHttpTransferServer(
                config=cfg,
                db_manager=DatabaseManager(Path(tmp) / "test_apk.db"),
                transfer_manager=TransferManager(),
                storage_manager=TransferStorageManager(root_dir=tmp),
            )
            resp = asyncio.run(http_srv.handle_app_update_info(MagicMock()))
            meta = json.loads(resp.body.decode("utf-8"))
        self.assertTrue(meta.get("available"))
        self.assertEqual(meta.get("version_name"), "7.1.4")
        self.assertEqual(int(meta.get("version_code", 0)), 10)
        self.assertEqual(meta.get("apk_name"), "SNOW-Mobile-7.1.4.apk")


if __name__ == "__main__":
    unittest.main()
