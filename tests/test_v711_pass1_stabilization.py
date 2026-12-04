"""Comprehensive Track A regression tests for SNOW v7.1.1 Pass 1 stabilization."""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict
import hashlib
import io
import json
from pathlib import Path
import tempfile
import time
import types
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
import urllib.parse
import uuid

import aiohttp
from aiohttp.test_utils import TestClient, TestServer

from snow.capabilities.clipboard_buffer import ClipboardRingBuffer
from snow.core.config import CoreConfig
from snow.core.server import SnowCoreServer
from snow.core.usb import UsbWatcher
from snow.mcp.bridge import SnowMcpBridge
from snow.mcp.oauth import OAuthServer, normalize_oauth_scope, validate_redirect_uri
from snow.mcp.remote_gateway import RemoteMcpGateway
from snow.network.connection_manager import ConnectionManager
from snow.network.relay_client import RelayTunnelClient
from snow.network.ws_server import SessionManager, SnowWebSocketServer
from snow.protocol.models import SnowMessage
from snow.relay.auth import create_relay_ticket, pair_group_id_for_snow_ids
from snow.relay.config import RelayConfig
from snow.relay.server import SnowRelayServer
from snow.security.db import DatabaseManager, hash_token
from snow.security.identity import DeviceIdentity, load_or_create_device_key_identity
from snow.security.pairing import PairingManager
from snow.security.policy import CAPABILITY_DESKTOP_CLIPBOARD_WRITE
from snow.security.session import SessionRecord
from snow.security.tls import generate_self_signed_cert
from snow.transfer.http_server import SnowHttpTransferServer
from snow.transfer.manager import TransferManager
from snow.transfer.storage import TransferStorageManager


async def _register_hub_device(
    session: aiohttp.ClientSession,
    hub_base: str,
    dev_key,
    device_id: str,
    network_ids: list[str] | None = None,
    peer_snow_ids: list[str] | None = None,
) -> tuple[int, dict]:
    nets = list(network_ids or [])
    peers = list(peer_snow_ids or [])
    primary_net = nets[0] if nets else ""
    ch_req = {
        "auth_kind": "device",
        "snow_id": dev_key.snow_id,
        "public_key": dev_key.public_key_b64,
        "device_id": device_id,
        "network_id": primary_net,
    }
    if nets:
        ch_req["network_ids"] = nets
    if peers:
        ch_req["peer_snow_ids"] = peers

    async with session.post(f"{hub_base}/v1/hub/challenge", json=ch_req) as ch_resp:
        ch_data = await ch_resp.json(content_type=None)
        if ch_resp.status != 200:
            return ch_resp.status, ch_data

    sig = dev_key.sign_device_hub_challenge(
        ch_data,
        device_id=device_id,
        network_id=primary_net,
        network_ids=nets if nets else None,
        peer_snow_ids=peers if peers else None,
    )
    sess_req = {
        "challenge_id": ch_data["challenge_id"],
        "snow_id": dev_key.snow_id,
        "public_key": dev_key.public_key_b64,
        "signature": sig,
        "device_id": device_id,
        "network_id": primary_net,
    }
    if nets:
        sess_req["network_ids"] = nets
    if peers:
        sess_req["peer_snow_ids"] = peers
    async with session.post(f"{hub_base}/v1/hub/session", json=sess_req) as sess_resp:
        return sess_resp.status, await sess_resp.json(content_type=None)


class TestFix1ClipboardPushParityAndLoopPrevention(unittest.IsolatedAsyncioTestCase):
    """FIX 1: clipboard_push canonical alias, 5-tier policy, origin suppression, LRU & SHA-256 dedup."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="snow_v711_fix1_")
        self.root = Path(self.tmp.name)
        self.db = DatabaseManager(self.root / "fix1.db")
        self.host_id = str(uuid.uuid4())
        self.peer_id = "peer-phone-1"
        self.db.insert_paired_device(self.peer_id, "PhoneOne", hash_token("tok-p1"), trust_tier="peer")
        self.ident = DeviceIdentity(
            device_id=self.host_id,
            device_name="WinHost",
            created_at="2026-01-01T00:00:00Z",
            snow_id="SNW-HOST-1111",
        )
        self.cfg = CoreConfig(transfer_root=str(self.root / "transfers"))
        self.ws = SnowWebSocketServer(config=self.cfg, db_manager=self.db, device_identity=self.ident)
        self.cb_buf = ClipboardRingBuffer(storage_dir=self.root / "cb", db_manager=self.db)
        self.ws.clipboard_buffer = self.cb_buf
        self.ws.capability_engine.clipboard_buffer = self.cb_buf
        self.set_clip_mock = MagicMock(return_value={"success": True, "status": "COPIED", "length": 5})
        self.ws.capability_engine.clipboard.set_clipboard_sync = self.set_clip_mock
        self.ws.broadcast_clipboard_buffer_event = AsyncMock()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    async def test_wss_and_relay_clipboard_push_alias_security_and_dedup(self) -> None:
        sent: list[dict] = []
        ws_sink = MagicMock()
        ws_sink.state = 1
        ws_sink.send = AsyncMock(side_effect=lambda raw: sent.append(json.loads(raw)))
        cli = MagicMock(connection_id="c-p1", remote_address=("127.0.0.1", 50000), websocket=ws_sink)
        sess = SessionRecord(
            session_id="s-p1",
            device_id=self.peer_id,
            connection_id="c-p1",
            created_at="2026-01-01T00:00:00Z",
            last_seen="2026-01-01T00:00:00Z",
            trust_tier="peer",
        )

        # 1. Valid clipboard_push via WSS applies text & records buffer
        msg1 = SnowMessage.create_request(
            action="clipboard_push",
            data={"type": "text", "text": "alpha text", "event_id": "evt-1", "origin_device_id": self.peer_id},
        )
        await self.ws._dispatch_authenticated_request(cli, msg1, "clipboard_push", msg1.payload["data"], sess)
        self.assertEqual(sent[-1]["payload"]["status"], "success")
        self.assertEqual(sent[-1]["payload"]["action"], "clipboard_push")
        self.set_clip_mock.assert_called_once_with("alpha text")

        # 2. Same content SHA-256 without user_initiated -> deduplicated (OS write skipped)
        self.set_clip_mock.reset_mock()
        msg_dup_sha = SnowMessage.create_request(
            action="clipboard_push",
            data={"type": "text", "text": "alpha text", "event_id": "evt-2", "origin_device_id": self.peer_id},
        )
        await self.ws._dispatch_authenticated_request(cli, msg_dup_sha, "clipboard_push", msg_dup_sha.payload["data"], sess)
        self.assertTrue(sent[-1]["payload"]["data"]["deduplicated"])
        self.set_clip_mock.assert_not_called()

        # 3. Same event_id ("evt-1") even with different text -> suppressed within 120s TTL
        msg_dup_evt = SnowMessage.create_request(
            action="desktop_clipboard_set",
            data={"type": "text", "text": "different text", "event_id": "evt-1", "origin_device_id": self.peer_id},
        )
        await self.ws._dispatch_authenticated_request(cli, msg_dup_evt, "desktop_clipboard_set", msg_dup_evt.payload["data"], sess)
        self.assertTrue(sent[-1]["payload"]["data"]["deduplicated"])
        self.set_clip_mock.assert_not_called()

        # 4. origin_device_id matching local host -> self-echo suppressed
        msg_origin = SnowMessage.create_request(
            action="clipboard_push",
            data={"type": "text", "text": "from local", "event_id": "evt-3", "origin_device_id": self.host_id},
        )
        await self.ws._dispatch_authenticated_request(cli, msg_origin, "clipboard_push", msg_origin.payload["data"], sess)
        self.assertEqual(sent[-1]["payload"]["data"]["suppressed_reason"], "origin_self_echo")
        self.set_clip_mock.assert_not_called()

        # 5. E2E Relay path (_handle_incoming_relay_request -> dispatch_relay_request) supports clipboard_push
        core = SnowCoreServer.__new__(SnowCoreServer)
        core.ws_server = self.ws
        core.relay_client = None
        core.capability_engine = self.ws.capability_engine
        rel_req = SnowMessage.create_request(
            action="clipboard_push",
            data={"type": "text", "text": "beta relay", "event_id": "evt-relay-1", "origin_device_id": self.peer_id},
        )
        rel_resp = await core._handle_incoming_relay_request(self.peer_id, rel_req)
        self.assertIsNotNone(rel_resp)
        self.assertEqual(rel_resp.payload["status"], "success")
        self.assertEqual(rel_resp.payload["action"], "clipboard_push")
        self.set_clip_mock.assert_called_once_with("beta relay")

        # 6. 5-tier device_profile: files_only blocks BOTH desktop_clipboard_set and clipboard_push on WSS & Relay
        self.set_clip_mock.reset_mock()
        self.db.set_setting(f"device_profile:{self.peer_id}", "files_only")
        blocked_wss = SnowMessage.create_request(
            action="clipboard_push",
            data={"type": "text", "text": "blocked text", "event_id": "evt-blocked-1"},
        )
        await self.ws._dispatch_authenticated_request(cli, blocked_wss, "clipboard_push", blocked_wss.payload["data"], sess)
        self.assertEqual(sent[-1]["type"], "error")
        self.assertEqual(sent[-1]["error"]["code"], "UNAUTHORIZED")

        blocked_rel = await core._handle_incoming_relay_request(
            self.peer_id,
            SnowMessage.create_request(action="clipboard_push", data={"type": "text", "text": "blocked rel"}),
        )
        self.assertEqual(str(blocked_rel.type), "error")
        self.assertEqual(blocked_rel.error["code"], "PERMISSION_DENIED")
        self.set_clip_mock.assert_not_called()

        # 7. PeerCapabilityPolicy revocation also blocks clipboard_push
        self.db.set_setting(f"device_profile:{self.peer_id}", "full_control")
        self.ws.capability_policy.revoke_capability(self.peer_id, CAPABILITY_DESKTOP_CLIPBOARD_WRITE)
        revoked_rel = await self.ws.dispatch_relay_request(
            self.peer_id,
            SnowMessage.create_request(action="clipboard_push", data={"type": "text", "text": "revoked"}),
        )
        self.assertEqual(str(revoked_rel.type), "error")
        self.assertEqual(revoked_rel.error["code"], "UNAUTHORIZED")
        self.set_clip_mock.assert_not_called()

    def test_event_id_lru_eviction_max_256_and_ttl_120s(self) -> None:
        ws = self.ws
        fake_now = [1000.0]
        with patch("snow.network.ws_server.time.monotonic", side_effect=lambda: fake_now[0]):
            for i in range(256):
                ws._record_clipboard_event_id(f"id-{i}")
            self.assertTrue(ws._is_seen_clipboard_event_id("id-0"))  # touches id-0 -> moves to MRU
            ws._record_clipboard_event_id("id-256")  # should evict id-1 (LRU), NOT id-0
            self.assertTrue(ws._is_seen_clipboard_event_id("id-0"))
            self.assertFalse(ws._is_seen_clipboard_event_id("id-1"))
            self.assertEqual(len(ws._clipboard_event_dedup), 256)

            # Advance past 120s TTL -> expires cleanly
            fake_now[0] += 121.0
            self.assertFalse(ws._is_seen_clipboard_event_id("id-0"))
            self.assertFalse(ws._is_seen_clipboard_event_id("id-256"))


class TestFix2RenderHubRoutingPresenceAndRendezvous(unittest.IsolatedAsyncioTestCase):
    """FIX 2: update_routing, mcp_ws guard, presence auth, single-session rendezvous & relay pairing."""

    async def test_inband_update_routing_mcp_ws_guard_and_presence_auth(self) -> None:
        relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, shared_secret="fix2-admin-secret"))
        await relay.start()
        port = int(relay._site._server.sockets[0].getsockname()[1])
        base = f"http://127.0.0.1:{port}"
        ws_url = f"ws://127.0.0.1:{port}/v1/tunnel"

        with tempfile.TemporaryDirectory(prefix="snow_v711_fix2_") as tmp:
            root = Path(tmp)
            k_pc = load_or_create_device_key_identity(data_dir=root / "kpc")
            k_phone = load_or_create_device_key_identity(data_dir=root / "kph")
            k_other = load_or_create_device_key_identity(data_dir=root / "koth")

            async with aiohttp.ClientSession() as session:
                # 1. Presence endpoint rejects unauthenticated & bad bearer -> 401
                r_unauth = await session.get(f"{base}/v1/presence?device_id=pc-1")
                self.assertEqual(401, r_unauth.status)
                r_bad = await session.get(
                    f"{base}/v1/presence?device_id=pc-1",
                    headers={"Authorization": "Bearer wrong-secret"},
                )
                self.assertEqual(401, r_bad.status)

                # Register PC (standalone) and Phone (standalone), plus Other
                _, res_pc = await _register_hub_device(session, base, k_pc, "pc-1")
                _, res_ph = await _register_hub_device(session, base, k_phone, "phone-1")
                _, res_oth = await _register_hub_device(session, base, k_other, "other-1")

                # Connect PC mcp_tunnel=True ONLY first -> _lookup_relay_target_ws MUST NOT return mcp_ws
                ws_pc_mcp = await session.ws_connect(ws_url)
                await ws_pc_mcp.send_json({
                    "type": "hello",
                    "hub_token": res_pc["token"],
                    "snow_id": k_pc.snow_id,
                    "device_id": "pc-1",
                    "mcp_tunnel": True,
                })
                self.assertTrue((await ws_pc_mcp.receive_json(timeout=2.0))["success"])

                ws_ph = await session.ws_connect(ws_url)
                await ws_ph.send_json({
                    "type": "hello",
                    "hub_token": res_ph["token"],
                    "snow_id": k_phone.snow_id,
                    "device_id": "phone-1",
                    "mcp_tunnel": False,
                })
                self.assertTrue((await ws_ph.receive_json(timeout=2.0))["success"])

                # Presence succeeds with both Hub token and Control secret
                r_pres_hub = await session.get(
                    f"{base}/v1/presence?device_id=pc-1",
                    headers={"Authorization": f"Bearer {res_pc['token']}"},
                )
                self.assertEqual(200, r_pres_hub.status)
                r_pres_adm = await session.get(
                    f"{base}/v1/presence?device_id=phone-1",
                    headers={"Authorization": "Bearer fix2-admin-secret"},
                )
                self.assertEqual(200, r_pres_adm.status)

                # Connect PC data socket (dual socket) -> 4009 fence still protects competing data socket
                _, res_pc_data = await _register_hub_device(session, base, k_pc, "pc-1")
                ws_pc_data = await session.ws_connect(ws_url)
                await ws_pc_data.send_json({
                    "type": "hello",
                    "hub_token": res_pc_data["token"],
                    "snow_id": k_pc.snow_id,
                    "device_id": "pc-1",
                    "mcp_tunnel": False,
                })
                self.assertTrue((await ws_pc_data.receive_json(timeout=2.0))["success"])

                # Competing duplicate data socket without recovery_takeover -> 4009 IDENTITY_CONFLICT_FENCED
                _, res_pc_dup = await _register_hub_device(session, base, k_pc, "pc-1")
                ws_pc_dup = await session.ws_connect(ws_url)
                await ws_pc_dup.send_json({
                    "type": "hello",
                    "hub_token": res_pc_dup["token"],
                    "snow_id": k_pc.snow_id,
                    "device_id": "pc-1",
                    "mcp_tunnel": False,
                })
                close_msg = await ws_pc_dup.receive(timeout=2.0)
                self.assertEqual(4009, ws_pc_dup.close_code or close_msg.data)
                await ws_pc_dup.close()

                # Before update_routing: standalone PC and Phone cannot relay to each other
                await ws_ph.send_json({"type": "relay_frame", "target": "pc-1", "payload_b64": "SEVMTE8="})
                err_before = await ws_ph.receive_json(timeout=2.0)
                self.assertEqual("relay_error", err_before["type"])

                # In-band update_routing fails closed if hub_token belongs to another device/key!
                await ws_pc_data.send_json({
                    "type": "update_routing",
                    "hub_token": res_oth["token"],
                    "network_ids": [],
                    "peer_snow_ids": [k_phone.snow_id],
                })
                bad_upd = await ws_pc_data.receive_json(timeout=2.0)
                self.assertEqual("routing_updated", bad_upd["type"])
                self.assertFalse(bad_upd["success"])

                # Valid in-band update_routing for PC and Phone with pair_<min>_<max>
                _, res_pc_new = await _register_hub_device(
                    session, base, k_pc, "pc-1", network_ids=[], peer_snow_ids=[k_phone.snow_id]
                )
                _, res_ph_new = await _register_hub_device(
                    session, base, k_phone, "phone-1", network_ids=[], peer_snow_ids=[k_pc.snow_id]
                )
                await ws_pc_data.send_json({
                    "type": "update_routing",
                    "hub_token": res_pc_new["token"],
                    "network_ids": [],
                    "peer_snow_ids": [k_phone.snow_id],
                })
                ack_upd_pc = await ws_pc_data.receive_json(timeout=2.0)
                self.assertTrue(ack_upd_pc["success"])
                expected_pair = pair_group_id_for_snow_ids(k_pc.snow_id, k_phone.snow_id)
                self.assertIn(expected_pair, ack_upd_pc["group_ids"])
                self.assertIn(expected_pair, relay._snow_routes[k_pc.snow_id]["group_ids"])

                await ws_ph.send_json({
                    "type": "update_routing",
                    "hub_token": res_ph_new["token"],
                    "network_ids": [],
                    "peer_snow_ids": [k_pc.snow_id],
                })
                ack_upd_ph = await ws_ph.receive_json(timeout=2.0)
                self.assertTrue(ack_upd_ph["success"])

                # Now relay_frame succeeds directly to PC data socket (NOT mcp_ws)!
                await ws_ph.send_json({"type": "relay_frame", "target": "pc-1", "payload_b64": "SEVMTE8="})
                fwd_pc = await ws_pc_data.receive_json(timeout=2.0)
                self.assertEqual("relay_frame", fwd_pc["type"])
                self.assertEqual("phone-1", fwd_pc["source"])

                # Close PC data_ws leaving ONLY mcp_ws open -> _lookup_relay_target_ws NEVER returns mcp_ws!
                await ws_pc_data.close()
                await asyncio.sleep(0.05)
                tgt_ws, tgt_err = relay._lookup_relay_target_ws("phone-1", "pc-1")
                self.assertIsNone(tgt_ws)
                self.assertTrue(tgt_err)
                await ws_ph.send_json({"type": "relay_frame", "target": "pc-1", "payload_b64": "SEVMTE8="})
                err_mcp_only = await ws_ph.receive_json(timeout=2.0)
                self.assertEqual("DEVICE_UNREACHABLE", err_mcp_only.get("error_code"))

                await ws_ph.close()
                await ws_pc_mcp.close()
        await relay.stop()

    async def test_open_rendezvous_single_session_and_503_retry(self) -> None:
        from aiohttp import web

        with tempfile.TemporaryDirectory(prefix="snow_v711_rdv_") as tmp:
            old_dir = patch.dict("os.environ", {"SNOW_DATA_DIR": tmp})
            old_dir.start()
            try:
                db = DatabaseManager(Path(tmp) / "rdv.db")
                load_or_create_device_key_identity(data_dir=Path(tmp))
                core = SnowCoreServer(
                    config=CoreConfig(port=19765, transfer_port=19766, ipc_port=19767),
                    db_manager=db,
                )
                calls = {"challenge": 0, "session": 0, "open": 0}
                rdv_attempts = {"count": 0}

                async def _ch(req):
                    calls["challenge"] += 1
                    body = await req.json()
                    return web.json_response({
                        "success": True,
                        "challenge_id": "ch-1",
                        "nonce": "nonce-1",
                        "expires_at": int(time.time() + 60),
                    })

                async def _sess(req):
                    calls["session"] += 1
                    return web.json_response({"success": True, "token": "shs1_tok"})

                async def _open(req):
                    calls["open"] += 1
                    rdv_attempts["count"] += 1
                    if rdv_attempts["count"] == 1:
                        return web.json_response({"success": False, "error": "restarting"}, status=503)
                    return web.json_response({
                        "success": True,
                        "rendezvous_id": "rdv-retry-ok",
                        "expires_at": time.time() + 60,
                    })

                app = web.Application()
                app.router.add_post("/v1/hub/challenge", _ch)
                app.router.add_post("/v1/hub/session", _sess)
                app.router.add_post("/v1/rendezvous/open", _open)

                created_sessions: list[aiohttp.ClientSession] = []
                orig_cls = aiohttp.ClientSession

                def _counting_session(*args, **kwargs):
                    s = orig_cls(*args, **kwargs)
                    created_sessions.append(s)
                    return s

                async with TestServer(app) as srv:
                    hub_url = str(srv.make_url("")).rstrip("/")
                    with patch("snow.core.config.resolve_default_hub_url", return_value=hub_url), \
                         patch("aiohttp.ClientSession", side_effect=_counting_session):
                        rdv_id = await core.open_rendezvous_for_pairing(
                            pin="123456",
                            ttl_seconds=60.0,
                            await_sync=True,
                        )
                self.assertEqual("rdv-retry-ok", rdv_id)
                self.assertEqual(1, len(created_sessions))
                self.assertEqual(2, calls["open"])
            finally:
                old_dir.stop()

    async def test_incoming_relay_pairing_persists_snow_id_pins_cert_and_resyncs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="snow_v711_relpair_") as tmp:
            root = Path(tmp)
            db = DatabaseManager(root / "relpair.db")
            host_id = str(uuid.uuid4())
            phone_id = str(uuid.uuid4())
            phone_key = load_or_create_device_key_identity(data_dir=root / "phone_k")
            pm = PairingManager()
            pin = pm.generate_pin()
            ws_srv = SnowWebSocketServer(
                config=CoreConfig(transfer_root=str(root)),
                pairing_manager=pm,
                device_identity=DeviceIdentity(host_id, "Host", "2026-01-01T00:00:00Z", snow_id="SNW-HOST-2222"),
                db_manager=db,
                session_manager=SessionManager(),
            )
            core = SnowCoreServer.__new__(SnowCoreServer)
            core.ws_server = ws_srv
            core.relay_enabled = True
            core._trigger_relay_resync_safe = AsyncMock()
            fake_fp = "AA" * 32
            core.relay_client = MagicMock(
                _tunnels={phone_id: types.SimpleNamespace(peer_fingerprint=fake_fp)},
                set_peer_pinned_fingerprint=MagicMock(),
            )
            ws_srv.core_server = core

            req = SnowMessage.create_request(
                action="pair_request",
                data={
                    "device_id": phone_id,
                    "device_name": "Phone",
                    "platform": "android",
                    "pin": pin,
                    "snow_id": phone_key.snow_id,
                },
            )
            resp = await core._handle_incoming_relay_request(phone_id, req)
            self.assertIsNotNone(resp)
            self.assertEqual("success", resp.payload["status"])
            self.assertEqual(phone_key.snow_id, db.get_setting(f"device_snow_id:{phone_id}"))
            core.relay_client.set_peer_pinned_fingerprint.assert_any_call(phone_id, fake_fp)
            core._trigger_relay_resync_safe.assert_awaited()

    async def test_core_resync_uses_inband_update_routing_without_dropping_socket(self) -> None:
        relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, shared_secret="fix2-inband-sec"))
        await relay.start()
        port = int(relay._site._server.sockets[0].getsockname()[1])
        hub_http = f"http://127.0.0.1:{port}"
        ws_url = f"ws://127.0.0.1:{port}/v1/tunnel"

        with tempfile.TemporaryDirectory(prefix="snow_v711_inband_") as tmp:
            root = Path(tmp)
            with patch.dict("os.environ", {"SNOW_DATA_DIR": str(root)}):
                db = DatabaseManager(root / "inband.db")
                pc_key = load_or_create_device_key_identity(data_dir=root)
                phone_key = load_or_create_device_key_identity(data_dir=root / "phone_k")
                pc_cert = root / "pc.crt"
                pc_key_p = root / "pc.key"
                generate_self_signed_cert(pc_cert, pc_key_p, common_name="pc-host")
                pc_ident = DeviceIdentity(str(uuid.uuid4()), "WinPC", "2026-01-01T00:00:00Z", snow_id=pc_key.snow_id)
                core = SnowCoreServer(
                    config=CoreConfig(
                        port=19865,
                        transfer_port=19866,
                        ipc_port=19867,
                        relay_enabled=True,
                        relay_url=ws_url,
                        tls_cert_path=str(pc_cert),
                        tls_key_path=str(pc_key_p),
                    ),
                    db_manager=db,
                    device_identity=pc_ident,
                )
                await core.configure_relay(enabled=True, relay_url=ws_url)
                self.assertIsNotNone(core.relay_client)
                orig_ws = core.relay_client._ws

                # Pair a phone -> resync_relay_group_membership refreshes pair group IN-BAND on same WS!
                phone_id = str(uuid.uuid4())
                db.insert_paired_device(phone_id, "Phone", hash_token("t-ph"), trust_tier="peer")
                db.set_setting(f"device_snow_id:{phone_id}", phone_key.snow_id)
                await core.resync_relay_group_membership()

                self.assertIs(core.relay_client._ws, orig_ws)
                self.assertFalse(orig_ws.closed)
                expected_pair = pair_group_id_for_snow_ids(pc_key.snow_id, phone_key.snow_id)
                self.assertIn(expected_pair, relay._snow_routes[pc_key.snow_id]["group_ids"])
                await core.relay_client.disconnect()
        await relay.stop()


class TestFix3UsbWatcherTrackDevices(unittest.IsolatedAsyncioTestCase):
    """FIX 3: UsbWatcher adb track-devices sub-300ms trigger, polling fallback, clean stop."""

    async def test_track_devices_fast_trigger_and_clean_reap(self) -> None:
        attached: list[str] = []
        poll_times: list[float] = []
        frame_emitted_at: list[float] = []

        stdout_reader = asyncio.StreamReader()
        stderr_reader = asyncio.StreamReader()

        fake_proc = MagicMock()
        fake_proc.stdout = stdout_reader
        fake_proc.stderr = stderr_reader
        fake_proc.returncode = None

        async def _fake_wait() -> int:
            fake_proc.returncode = 0
            return 0

        def _fake_terminate() -> None:
            fake_proc.returncode = 0
            stdout_reader.feed_eof()

        fake_proc.wait = AsyncMock(side_effect=_fake_wait)
        fake_proc.terminate = MagicMock(side_effect=_fake_terminate)
        fake_proc.kill = MagicMock(side_effect=_fake_terminate)

        watcher = UsbWatcher(
            port=8765,
            poll_interval=1.5,
            adb_bin=Path("C:/mock/adb.exe"),
            on_usb_attached=lambda serial, snap: attached.append(serial),
        )
        self.assertEqual(UsbWatcher.MIN_POLL_INTERVAL, 1.5)
        self.assertEqual(UsbWatcher.MAX_POLL_INTERVAL, 3.0)

        devices_state = [[]]

        def _fake_devices(_bin):
            poll_times.append(time.monotonic())
            return list(devices_state[0])

        with patch("snow.core.usb.asyncio.create_subprocess_exec", AsyncMock(return_value=fake_proc)), \
             patch("snow.core.usb.get_connected_adb_devices", side_effect=_fake_devices), \
             patch("snow.core.usb.get_usb_status", return_value={"reverse_active": True}), \
             patch("snow.core.usb.setup_usb_forward", return_value=(True, "ok", ["tcp:8769"])), \
             patch("snow.core.usb.remove_usb_forward", return_value=(True, "ok")):
            await watcher.start()
            stdout_reader.feed_data(b"0000")
            await asyncio.sleep(0.05)
            initial_polls = len(poll_times)

            # Simulate USB device attach emitted by adb track-devices
            devices_state[0] = [{"serial": "PIXEL9", "status": "device", "model": "Pixel_9"}]
            line = b"PIXEL9\tdevice\n"
            pkt = f"{len(line):04x}".encode("ascii") + line
            frame_emitted_at.append(time.monotonic())
            stdout_reader.feed_data(pkt)
            await asyncio.sleep(0.25)

            self.assertGreater(len(poll_times), initial_polls)
            latency = poll_times[-1] - frame_emitted_at[0]
            self.assertLess(latency, 0.30)
            self.assertIn("PIXEL9", attached)

            # pause() terminates track subprocess cleanly; resume() restarts
            watcher.pause()
            await asyncio.sleep(0.05)
            fake_proc.terminate.assert_called()
            watcher.resume()
            await asyncio.sleep(0.05)

            await watcher.stop()
            self.assertIsNone(watcher._task)
            self.assertIsNone(watcher._track_proc)

    async def test_track_devices_exits_falls_back_to_fast_polling(self) -> None:
        watcher = UsbWatcher(port=8765, poll_interval=0.05, adb_bin=Path("/nonexistent/adb"))
        with patch("snow.core.usb.asyncio.create_subprocess_exec", side_effect=FileNotFoundError("no adb")), \
             patch.object(watcher, "_poll_once", new_callable=AsyncMock, return_value=False) as mock_poll:
            await watcher.start()
            await asyncio.sleep(0.15)
            self.assertGreaterEqual(mock_poll.call_count, 2)
            await watcher.stop()


class TestFix4ClaudeMobileOAuthAndStreamableHttp(unittest.IsolatedAsyncioTestCase):
    """FIX 4: Basic auth, DCR confidential methods, forwarded issuer/421, GET /mcp 405, OIDC scopes & RFC 8252 URIs."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="snow_v711_fix4_")
        self.db = DatabaseManager(Path(self.tmp.name) / "oauth_fix4.db")
        self.mock_bridge = MagicMock(spec=SnowMcpBridge)
        self.mock_bridge.capability_engine = MagicMock(db_manager=self.db)
        self.mock_bridge._get_secret = MagicMock(return_value="owner-sec-fix4")
        self.gateway = RemoteMcpGateway(
            host="127.0.0.1",
            port=8771,
            bridge=self.mock_bridge,
            public_url=None,
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_redirect_uri_and_scope_validation(self) -> None:
        # RFC 8252 native custom schemes & loopback allowed
        for ok_uri in (
            "claude://callback",
            "com.anthropic.claude://oauth/callback",
            "https://claude.ai/api/mcp/auth_callback",
            "http://127.0.0.1:8080/cb",
            "http://localhost/cb",
            "urn:ietf:wg:oauth:2.0:oob",
        ):
            ok, err = validate_redirect_uri(ok_uri)
            self.assertTrue(ok, msg=f"{ok_uri} failed: {err}")

        # Dangerous schemes, non-loopback http, fragments, wildcards, userinfo blocked
        for bad_uri in (
            "javascript:alert(1)",
            "data:text/html,<script>",
            "file:///etc/passwd",
            "intent://scan/#Intent;end",
            "content://com.example/a",
            "vbscript:msgbox(1)",
            "blob:https://example.com/uuid",
            "about:blank",
            "http://evil.example.com/cb",
            "https://claude.ai/cb#frag",
            "https://*.claude.ai/cb",
            "https://user:pass@claude.ai/cb",
        ):
            ok, _ = validate_redirect_uri(bad_uri)
            self.assertFalse(ok, msg=f"Expected rejection for {bad_uri}")

        # Benign OIDC scopes normalized safely; bogus scopes rejected
        self.assertEqual((True, "snow:mcp"), normalize_oauth_scope("openid profile email"))
        self.assertEqual((True, "snow:mcp offline_access"), normalize_oauth_scope("snow:mcp openid offline_access profile"))
        self.assertFalse(normalize_oauth_scope("openid admin:root")[0])

    async def test_gateway_claude_mobile_flow_basic_auth_forwarded_issuer_and_get_405(self) -> None:
        hub_headers = {
            "Host": "127.0.0.1:8771",
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "snow-relay.onrender.com",
            "X-Forwarded-Prefix": "/u/SNW-AB12-CD34",
        }
        async with TestClient(TestServer(self.gateway.app)) as cli:
            # 1. Forwarded discovery never returns 421 and never leaks http://127.0.0.1:8771
            r_prm = await cli.get("/.well-known/oauth-protected-resource", headers=hub_headers)
            self.assertEqual(200, r_prm.status)
            prm = await r_prm.json()
            self.assertEqual("https://snow-relay.onrender.com/u/SNW-AB12-CD34/mcp", prm["resource"])
            self.assertEqual(["https://snow-relay.onrender.com/u/SNW-AB12-CD34"], prm["authorization_servers"])

            r_asm = await cli.get("/.well-known/oauth-authorization-server", headers=hub_headers)
            self.assertEqual(200, r_asm.status)
            asm = await r_asm.json()
            self.assertEqual("https://snow-relay.onrender.com/u/SNW-AB12-CD34", asm["issuer"])
            self.assertEqual("https://snow-relay.onrender.com/u/SNW-AB12-CD34/oauth/token", asm["token_endpoint"])

            # 2. 401 WWW-Authenticate reflects forwarded issuer/resource
            r_401 = await cli.post("/mcp", headers=hub_headers, json={"jsonrpc": "2.0", "id": "1", "method": "ping"})
            self.assertEqual(401, r_401.status)
            self.assertIn(
                'resource_metadata="https://snow-relay.onrender.com/u/SNW-AB12-CD34/.well-known/oauth-protected-resource"',
                r_401.headers.get("WWW-Authenticate", ""),
            )

            # 3. GET /mcp over /u/... returns 405 Method Not Allowed with Allow + CORS immediately (no 504 hang)
            r_get_mcp = await cli.get("/mcp", headers=hub_headers)
            self.assertEqual(405, r_get_mcp.status)
            self.assertEqual("POST, DELETE, OPTIONS", r_get_mcp.headers.get("Allow"))
            self.assertEqual("*", r_get_mcp.headers.get("Access-Control-Allow-Origin"))

            # 4. Malicious Host / X-Forwarded-Host still rejected with 421
            r_421 = await cli.get(
                "/.well-known/oauth-authorization-server",
                headers={"Host": "127.0.0.1:8771", "X-Forwarded-Host": "evil.attacker.com"},
            )
            self.assertEqual(421, r_421.status)

            # 5. DCR with client_secret_basic + RFC 8252 custom scheme + OIDC scopes
            r_reg = await cli.post(
                "/oauth/register",
                headers=hub_headers,
                json={
                    "client_name": "Claude Mobile",
                    "redirect_uris": ["com.anthropic.claude://oauth/callback"],
                    "token_endpoint_auth_method": "client_secret_basic",
                    "scope": "openid profile email",
                },
            )
            self.assertEqual(201, r_reg.status)
            reg_data = await r_reg.json()
            self.assertEqual("client_secret_basic", reg_data["token_endpoint_auth_method"])
            self.assertTrue(reg_data.get("client_secret"))
            cid = reg_data["client_id"]
            csec = reg_data["client_secret"]

            # Also verify client_secret_post confidential registration preserves method
            r_reg_post = await cli.post(
                "/oauth/register",
                headers=hub_headers,
                json={
                    "client_name": "Claude Post",
                    "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                    "token_endpoint_auth_method": "client_secret_post",
                },
            )
            self.assertEqual(201, r_reg_post.status)
            reg_post_data = await r_reg_post.json()
            self.assertEqual("client_secret_post", reg_post_data["token_endpoint_auth_method"])
            self.assertTrue(reg_post_data.get("client_secret"))

            # Invalid redirect_uri blocked on DCR
            r_reg_bad = await cli.post(
                "/oauth/register",
                headers=hub_headers,
                json={"client_name": "Bad", "redirect_uris": ["javascript:alert(1)"]},
            )
            self.assertEqual(400, r_reg_bad.status)

            # 6. Authorize with "openid profile email" + custom redirect_uri
            verifier = "claude_mobile_pkce_verifier_12345678901234567890"
            challenge = base64.urlsafe_b64encode(
                hashlib.sha256(verifier.encode("ascii")).digest()
            ).decode("ascii").rstrip("=")
            r_auth = await cli.post(
                "/oauth/authorize",
                headers=hub_headers,
                json={
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": "com.anthropic.claude://oauth/callback",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "openid profile email",
                    "state": "st-mob",
                    "decision": "approve",
                    "ipc_secret": "owner-sec-fix4",
                },
                allow_redirects=False,
            )
            self.assertEqual(302, r_auth.status)
            loc = r_auth.headers["Location"]
            self.assertTrue(loc.startswith("com.anthropic.claude://oauth/callback"))
            code = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]

            # 7. Token exchange using Authorization: Basic (without client_id in form body!)
            basic_raw = f"{urllib.parse.quote_plus(cid)}:{urllib.parse.quote_plus(csec)}"
            basic_b64 = base64.b64encode(basic_raw.encode("utf-8")).decode("ascii")
            r_tok = await cli.post(
                "/oauth/token",
                headers={**hub_headers, "Authorization": f"Basic {basic_b64}"},
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": "com.anthropic.claude://oauth/callback",
                    "code_verifier": verifier,
                },
            )
            self.assertEqual(200, r_tok.status)
            tok_data = await r_tok.json()
            self.assertEqual("snow:mcp", tok_data["scope"])
            self.assertTrue(tok_data["access_token"])
            self.assertTrue(tok_data["refresh_token"])

            # 8. Refresh token exchange using Authorization: Basic also works cleanly
            r_ref = await cli.post(
                "/oauth/token",
                headers={**hub_headers, "Authorization": f"Basic {basic_b64}"},
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": tok_data["refresh_token"],
                },
            )
            self.assertEqual(200, r_ref.status)
            ref_data = await r_ref.json()
            self.assertTrue(ref_data["access_token"])
            self.assertNotEqual(tok_data["access_token"], ref_data["access_token"])

            # 9. Custom Render Hub URL configured via SNOW_DEFAULT_HUB_URL is allowed without 421
            custom_hub_hdr = {
                "Host": "127.0.0.1:8771",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "custom-render-hub.onrender.com",
                "X-Forwarded-Prefix": "/u/SNW-NET-1234ABCD",
            }
            with patch.dict("os.environ", {"SNOW_DEFAULT_HUB_URL": "https://custom-render-hub.onrender.com"}):
                r_custom = await cli.get("/.well-known/oauth-protected-resource", headers=custom_hub_hdr)
                self.assertEqual(200, r_custom.status)
                j_custom = await r_custom.json()
                self.assertEqual("https://custom-render-hub.onrender.com/u/SNW-NET-1234ABCD/mcp", j_custom["resource"])

    async def test_live_render_hub_forwarder_to_gateway_e2e_no_127_leak_and_get_405(self) -> None:
        from snow.relay.mcp_forwarder import RelayMcpForwarder

        relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, shared_secret="fix4-e2e-sec"))
        await relay.start()
        relay_port = int(relay._site._server.sockets[0].getsockname()[1])
        hub_http = f"http://127.0.0.1:{relay_port}"
        hub_ws = f"ws://127.0.0.1:{relay_port}/v1/tunnel"

        with tempfile.TemporaryDirectory(prefix="snow_v711_e2e_mcp_") as tmp:
            root = Path(tmp)
            db = DatabaseManager(root / "gw_e2e.db")
            dev_key = load_or_create_device_key_identity(data_dir=root / "k")
            mock_bridge = MagicMock(spec=SnowMcpBridge)
            mock_bridge.capability_engine = MagicMock(db_manager=db)
            mock_bridge._get_secret = MagicMock(return_value="sec-e2e")
            gateway = RemoteMcpGateway(host="127.0.0.1", port=0, bridge=mock_bridge, public_url=None)

            async with TestServer(gateway.app) as gw_srv:
                gw_port = gw_srv.port
                fwd = RelayMcpForwarder(
                    relay_ws_url=hub_ws,
                    snow_id=dev_key.snow_id,
                    local_gateway_url=f"http://127.0.0.1:{gw_port}",
                    device_key_identity=dev_key,
                    hub_http_url=hub_http,
                    device_id="pc-e2e-1",
                )
                with patch("snow.core.config.resolve_default_hub_url", return_value=hub_http):
                    ok, err = await fwd.start(timeout=5.0)
                    self.assertTrue(ok, msg=err)
                    try:
                        async with aiohttp.ClientSession() as cli:
                            # 1. Path-inserted discovery over live Render Hub -> reflects hub host & /u/<SNOW_ID>, NO 127.0.0.1:{gw_port} leak
                            r_prm = await cli.get(f"{hub_http}/.well-known/oauth-protected-resource/u/{dev_key.snow_id}/mcp")
                            self.assertEqual(200, r_prm.status)
                            prm = await r_prm.json()
                            self.assertEqual(f"http://127.0.0.1:{relay_port}/u/{dev_key.snow_id}/mcp", prm["resource"])
                            self.assertEqual([f"http://127.0.0.1:{relay_port}/u/{dev_key.snow_id}"], prm["authorization_servers"])

                            # 2. GET /u/<SNOW_ID>/mcp returns immediate 405 Method Not Allowed (never 504 hang!)
                            r_get = await cli.get(f"{hub_http}/u/{dev_key.snow_id}/mcp")
                            self.assertEqual(405, r_get.status)
                            self.assertEqual("POST, DELETE, OPTIONS", r_get.headers.get("Allow"))
                            self.assertEqual("*", r_get.headers.get("Access-Control-Allow-Origin"))

                            # 3. POST /u/<SNOW_ID>/mcp unauthenticated returns 401 WWW-Authenticate pointing to hub URL
                            r_post = await cli.post(
                                f"{hub_http}/u/{dev_key.snow_id}/mcp",
                                json={"jsonrpc": "2.0", "id": "1", "method": "ping"},
                            )
                            self.assertEqual(401, r_post.status)
                            self.assertIn(
                                f"http://127.0.0.1:{relay_port}/u/{dev_key.snow_id}/.well-known/oauth-protected-resource",
                                r_post.headers.get("WWW-Authenticate", ""),
                            )
                    finally:
                        await fwd.stop()
        await relay.stop()


class TestFix6ScreenShareReliability(unittest.IsolatedAsyncioTestCase):
    """FIX 6: Relay JPEG downscaling <= 524288 bytes and HTTP handle_screen_frame STREAM_AVAILABLE emission."""

    async def test_pc_screen_frame_downscales_oversized_relay_jpeg(self) -> None:
        from PIL import Image
        import random

        # Generate noisy high-res image > 524288 bytes at high JPEG quality
        rng = random.Random(42)
        w, h = 1600, 900
        raw_pixels = bytes(rng.getrandbits(8) for _ in range(w * h * 3))
        img = Image.frombytes("RGB", (w, h), raw_pixels)
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=98)
        oversized_jpeg = buf.getvalue()
        self.assertGreater(len(oversized_jpeg), 524288)

        srv = SnowCoreServer.__new__(SnowCoreServer)
        srv.relay_enabled = True
        srv._last_relay_screen_sent_at = {}
        srv._screen_push_in_flight = set()
        srv._screen_relay_push_in_flight = set()
        srv.ws_server = None
        srv.session_router = None
        srv.peer_clients = {}

        delivered: list[bytes] = []

        async def _fake_send(tid: str, meta: dict, payload: bytes) -> bool:
            delivered.append(payload)
            return True

        srv.relay_client = MagicMock(
            _is_connected=True,
            _tunnels={"phone-rel": MagicMock(handshake_done=True)},
            send_screen_frame=AsyncMock(side_effect=_fake_send),
        )
        await srv._on_pc_screen_frame_ready(
            {"target_device_ids": ["phone-rel"], "fps": 5.0},
            oversized_jpeg,
        )
        await asyncio.sleep(0.1)
        self.assertEqual(1, len(delivered))
        self.assertLessEqual(len(delivered[0]), 524288)
        self.assertTrue(delivered[0].startswith(b"\xff\xd8\xff"))

        # Graceful fallback when Pillow is unavailable -> skips safely without raising
        import builtins
        orig_import = builtins.__import__

        def _no_pil(name, *args, **kwargs):
            if name == "PIL" or name.startswith("PIL."):
                raise ImportError("Pillow missing")
            return orig_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=_no_pil):
            self.assertIsNone(SnowCoreServer._fit_relay_jpeg_bytes(oversized_jpeg, 524288))

    async def test_http_handle_screen_frame_emits_stream_available_for_new_session(self) -> None:
        with tempfile.TemporaryDirectory(prefix="snow_v711_fix6_") as tmp:
            root = Path(tmp)
            db = DatabaseManager(root / "screen.db")
            db.insert_paired_device("phone-sender", "PhoneSender", hash_token("tok-scr"))
            emitted: list[tuple[str, dict]] = []

            async def _on_ev(ev_type: str, meta: dict) -> None:
                emitted.append((ev_type, meta))

            http_srv = SnowHttpTransferServer(
                CoreConfig(auth_required=True),
                db,
                TransferManager(),
                TransferStorageManager(root / "tx"),
                on_screen_event=_on_ev,
            )
            SnowHttpTransferServer._screen_sessions.pop("phone-sender", None)
            async with TestClient(TestServer(http_srv.app)) as cli:
                hdrs = {
                    "Authorization": "Bearer tok-scr",
                    "X-Snow-Device-Id": "phone-sender",
                    "X-Snow-Session-Id": "sess-1",
                    "X-Snow-Frame-Seq": "1",
                    "Content-Type": "image/jpeg",
                }
                r1 = await cli.post("/api/v1/screen/frame", headers=hdrs, data=b"\xff\xd8\xff\xe0FRAME1")
                self.assertEqual(200, r1.status)
                self.assertEqual(1, len(emitted))
                self.assertEqual("STREAM_AVAILABLE", emitted[0][0])
                self.assertEqual("sess-1", emitted[0][1]["session_id"])

                # Second frame in same session does NOT re-emit STREAM_AVAILABLE
                r2 = await cli.post(
                    "/api/v1/screen/frame",
                    headers={**hdrs, "X-Snow-Frame-Seq": "2"},
                    data=b"\xff\xd8\xff\xe0FRAME2",
                )
                self.assertEqual(200, r2.status)
                self.assertEqual(1, len(emitted))

                # New session_id emits STREAM_AVAILABLE again
                r3 = await cli.post(
                    "/api/v1/screen/frame",
                    headers={**hdrs, "X-Snow-Session-Id": "sess-2", "X-Snow-Frame-Seq": "1"},
                    data=b"\xff\xd8\xff\xe0FRAME3",
                )
                self.assertEqual(200, r3.status)
                self.assertEqual(2, len(emitted))
                self.assertEqual("sess-2", emitted[1][1]["session_id"])
            SnowHttpTransferServer._screen_sessions.pop("phone-sender", None)


if __name__ == "__main__":
    unittest.main()
