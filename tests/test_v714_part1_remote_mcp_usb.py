"""Real behavioral tests for SNOW v7.1.4 Part 1 (Track A):
- FIX 1: Render Hub handle_tunnel_ws safe finally cleanup, relayed re-pairing for existing paired_devices,
  open_rendezvous_for_pairing data_ws connection ensure, and authenticated WSS networks_list / network_proposals_list.
- FIX 2: Render Hub handle_mcp_reverse_proxy <= 3.0s reconnect grace for SNW-XXXX-XXXX & SNW-NET-XXXXXXXX.
- FIX 3: Async PC -> Android file transfer lifecycle (TRANSFERRING on accepted, no premature COMPLETED/unlink,
  GET /api/v1/transfers/download/{id} 200 OK, COMPLETED + unlink only on file_transfer_update, 2h cleanup, web polling).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
import uuid

import aiohttp
from aiohttp import FormData
from aiohttp.test_utils import TestClient, TestServer
from websockets.asyncio.client import connect as ws_connect

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from snow.core.config import CoreConfig
from snow.core.ipc import SnowIpcServer
from snow.core.server import SnowCoreServer
from snow.network.relay_client import RelayTunnelClient
from snow.network.ws_server import SnowWebSocketServer
from snow.protocol.constants import ErrorCode, MessageType
from snow.protocol.models import SnowMessage
from snow.relay.config import RelayConfig
from snow.relay.server import SnowRelayServer
from snow.security.db import DatabaseManager, hash_token
from snow.security.identity import DeviceIdentity, load_or_create_device_key_identity
from snow.security.tls import ensure_tls_certificate
from snow.transfer.http_server import SnowHttpTransferServer
from snow.transfer.manager import TransferDirection, TransferManager, TransferState
from snow.transfer.storage import TransferStorageManager
from snow.web.server import SnowWebServer


REPO_ROOT = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def _issue_device_hub_token(
    http: aiohttp.ClientSession,
    hub_http: str,
    dev_key,
    device_id: str,
    *,
    network_id: str = "",
    network_ids: list[str] | None = None,
    peer_snow_ids: list[str] | None = None,
) -> dict:
    ch_req: dict = {
        "auth_kind": "device",
        "snow_id": dev_key.snow_id,
        "public_key": dev_key.public_key_b64,
        "device_id": device_id,
        "audience": "render-hub-tunnel",
    }
    if network_id:
        ch_req["network_id"] = network_id
    if network_ids is not None:
        ch_req["network_ids"] = network_ids
    if peer_snow_ids is not None:
        ch_req["peer_snow_ids"] = peer_snow_ids
    r_ch = await http.post(f"{hub_http}/v1/hub/challenge", json=ch_req)
    assert r_ch.status == 200, await r_ch.text()
    ch_data = await r_ch.json()
    sig_b64 = dev_key.sign_device_hub_challenge(
        ch_data,
        device_id=device_id,
        network_id=network_id,
        network_ids=network_ids,
        peer_snow_ids=peer_snow_ids,
    )
    sess_req = {
        "challenge_id": ch_data["challenge_id"],
        "snow_id": dev_key.snow_id,
        "public_key": dev_key.public_key_b64,
        "signature": sig_b64,
        "device_id": device_id,
    }
    if network_id:
        sess_req["network_id"] = network_id
    if network_ids is not None:
        sess_req["network_ids"] = network_ids
    if peer_snow_ids is not None:
        sess_req["peer_snow_ids"] = peer_snow_ids
    r_s = await http.post(f"{hub_http}/v1/hub/session", json=sess_req)
    assert r_s.status == 200, await r_s.text()
    return await r_s.json()


class TestV714Part1RelayAndPairing(unittest.IsolatedAsyncioTestCase):
    """FIX 1 + FIX 2: Relay safe finally, MCP reconnect grace, rendezvous data_ws, re-pairing."""

    async def asyncSetUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="snow_v714_p1_"))
        self.port = _free_port()
        self.cfg = RelayConfig(
            host="127.0.0.1",
            port=self.port,
            shared_secret="v714-part1-secret",
            enabled=True,
        )
        self.relay = SnowRelayServer(self.cfg)
        await self.relay.start()
        self.hub_http = f"http://127.0.0.1:{self.port}"
        self.relay_ws = f"ws://127.0.0.1:{self.port}/v1/tunnel"

    async def asyncTearDown(self) -> None:
        await self.relay.stop()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    async def test_01_handle_tunnel_ws_early_disconnect_invalid_json_and_hello_timeout(self) -> None:
        """Early WS exit, malformed JSON, non-text frame, and hello timeout never raise UnboundLocalError."""
        handler_errors: list[str] = []

        class _ErrCapture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                if record.levelno >= logging.ERROR:
                    handler_errors.append(self.format(record))

        cap = _ErrCapture()
        aio_logger = logging.getLogger("aiohttp.server")
        relay_logger = logging.getLogger("snow.relay.server")
        aio_logger.addHandler(cap)
        relay_logger.addHandler(cap)
        try:
            async with aiohttp.ClientSession() as http:
                # 1) Immediate disconnect before hello
                ws1 = await http.ws_connect(self.relay_ws)
                await ws1.close()

                # 2) Non-TEXT frame -> 4002 close
                ws2 = await http.ws_connect(self.relay_ws)
                await ws2.send_bytes(b"\x01\x02\x03")
                msg2 = await ws2.receive(timeout=3.0)
                self.assertEqual(msg2.type, aiohttp.WSMsgType.CLOSE)
                self.assertEqual(msg2.data, 4002)
                await ws2.close()

                # 3) Malformed JSON -> 4002 close
                ws3 = await http.ws_connect(self.relay_ws)
                await ws3.send_str("{broken-json")
                msg3 = await ws3.receive(timeout=3.0)
                self.assertEqual(msg3.type, aiohttp.WSMsgType.CLOSE)
                self.assertEqual(msg3.data, 4002)
                await ws3.close()

                # 4) Non-dict JSON & wrong frame type -> 4002 close
                ws4 = await http.ws_connect(self.relay_ws)
                await ws4.send_str("[1, 2, 3]")
                msg4 = await ws4.receive(timeout=3.0)
                self.assertEqual(msg4.type, aiohttp.WSMsgType.CLOSE)
                self.assertEqual(msg4.data, 4002)
                await ws4.close()

                # 5) Hello timeout (fast simulated wait_for TimeoutError) -> 4001 close
                real_wait_for = asyncio.wait_for

                async def _fast_timeout(coro, timeout=None):
                    return await real_wait_for(coro, timeout=0.05)

                with patch("snow.relay.server.asyncio.wait_for", side_effect=_fast_timeout):
                    ws5 = await http.ws_connect(self.relay_ws)
                    msg5 = await ws5.receive(timeout=3.0)
                    self.assertEqual(msg5.type, aiohttp.WSMsgType.CLOSE)
                    self.assertEqual(msg5.data, 4001)
                    await ws5.close()

                await asyncio.sleep(0.05)
        finally:
            aio_logger.removeHandler(cap)
            relay_logger.removeHandler(cap)

        self.assertEqual(
            [e for e in handler_errors if "UnboundLocalError" in e or "Error handling request" in e],
            [],
            f"Unexpected server errors: {handler_errors}",
        )

    async def test_02_handle_mcp_reverse_proxy_waits_for_reconnecting_mcp_ws(self) -> None:
        """handle_mcp_reverse_proxy waits up to 3.0s for SNW-XXXX-XXXX and SNW-NET-XXXXXXXX mcp_ws reconnect."""
        dev_key = load_or_create_device_key_identity(self.tmp_dir / "mcp_host.key.json")
        dev_id = str(uuid.uuid4())
        net_id = "SNW-NET-1234ABCD"

        async with aiohttp.ClientSession() as http:
            tok_snow = await _issue_device_hub_token(
                http,
                self.hub_http,
                dev_key,
                dev_id,
                network_id=net_id,
                network_ids=[net_id],
            )

            async def _connect_and_answer_one(token_obj: dict, *, register_coord: bool) -> None:
                await asyncio.sleep(0.35)
                ws = await http.ws_connect(self.relay_ws)
                try:
                    await ws.send_json({
                        "type": "hello",
                        "hub_token": token_obj["token"],
                        "snow_id": dev_key.snow_id,
                        "device_id": dev_id,
                        "network_id": net_id,
                        "network_ids": [net_id],
                        "register_network_coordinator": register_coord,
                        "mcp_tunnel": True,
                    })
                    ack = await ws.receive_json()
                    self.assertTrue(ack["success"], ack)
                    while True:
                        fwd = await ws.receive_json(timeout=4.0)
                        if fwd.get("type") == "coordinator_update":
                            continue
                        break
                    self.assertEqual(fwd["type"], "mcp_http_request")
                    body_out = json.dumps({"ok": True, "route": "reconnected"}).encode("utf-8")
                    await ws.send_json({
                        "type": "mcp_http_response",
                        "request_id": fwd["request_id"],
                        "status": 200,
                        "headers": {"Content-Type": "application/json"},
                        "body_b64": base64.b64encode(body_out).decode("ascii"),
                    })
                    await asyncio.sleep(0.05)
                finally:
                    await ws.close()

            # 1) SNW-XXXX-XXXX reconnects within grace window (0.35s < 3.0s) -> 200 OK
            t_snow = asyncio.create_task(_connect_and_answer_one(tok_snow, register_coord=False))
            r1 = await http.post(f"{self.hub_http}/u/{dev_key.snow_id}/mcp", json={"jsonrpc": "2.0", "id": 1})
            await t_snow
            self.assertEqual(r1.status, 200, await r1.text())
            self.assertEqual((await r1.json())["route"], "reconnected")

            # 2) SNW-NET-XXXXXXXX reconnects within grace window (0.35s < 3.0s) -> 200 OK
            tok_net = await _issue_device_hub_token(
                http,
                self.hub_http,
                dev_key,
                dev_id,
                network_id=net_id,
                network_ids=[net_id],
            )
            t_net = asyncio.create_task(_connect_and_answer_one(tok_net, register_coord=True))
            r2 = await http.post(f"{self.hub_http}/u/{net_id}/mcp", json={"jsonrpc": "2.0", "id": 2})
            await t_net
            self.assertEqual(r2.status, 200, await r2.text())
            self.assertEqual((await r2.json())["route"], "reconnected")

            # 3) Invalid target fails immediately with 400 (no 3s grace stall)
            t0 = time.monotonic()
            r_bad = await http.post(f"{self.hub_http}/u/NOT-VALID/mcp", json={})
            self.assertEqual(r_bad.status, 400)
            self.assertLess(time.monotonic() - t0, 1.0)

            # 4) Offline valid target eventually returns 503 after bounded <= 3.0s grace wait
            t_grace = time.monotonic()
            r_503 = await http.post(f"{self.hub_http}/u/{dev_key.snow_id}/mcp", json={})
            elapsed_grace = time.monotonic() - t_grace
            self.assertEqual(r_503.status, 503)
            self.assertGreaterEqual(elapsed_grace, 2.7)
            self.assertLessEqual(elapsed_grace, 4.5)

    async def test_03_open_rendezvous_for_pairing_connects_data_ws_when_disconnected(self) -> None:
        """open_rendezvous_for_pairing initiates/awaits outbound data_ws (<= 4.0s) before opening slot."""
        host_dir = self.tmp_dir / "rdv_host"
        (host_dir / "tls").mkdir(parents=True, exist_ok=True)
        host_tls = ensure_tls_certificate(host_dir / "tls" / "server.crt", host_dir / "tls" / "server.key")
        host_key = load_or_create_device_key_identity(host_dir / "device_key.json")
        host_db = DatabaseManager(host_dir / "host.db")
        host_id = str(uuid.uuid4())
        host_cfg = CoreConfig(
            bind_host="127.0.0.1",
            port=_free_port(),
            ipc_port=_free_port(),
            transfer_port=_free_port(),
            transfer_root=str(host_dir / "transfers"),
            tls_enabled=True,
            tls_cert_path=str(host_tls.cert_path),
            tls_key_path=str(host_tls.key_path),
            discovery_enabled=False,
            relay_enabled=True,
            relay_url=self.relay_ws,
        )
        core = SnowCoreServer(
            config=host_cfg,
            db_manager=host_db,
            device_identity=DeviceIdentity(host_id, "Host-RDV", "2026-01-01T00:00:00Z", snow_id=host_key.snow_id),
        )
        try:
            self.assertIsNone(core.relay_client)
            pin = core.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
            with patch.object(core, "_load_instance_device_key", return_value=host_key), \
                 patch.dict(os.environ, {"SNOW_DEFAULT_HUB_URL": self.hub_http, "SNOW_ALLOW_DEV_HUB_HTTP": "1"}):
                rdv_id = await core.open_rendezvous_for_pairing(pin=pin, await_sync=True)
            self.assertTrue(rdv_id)
            self.assertIsNotNone(core.relay_client)
            self.assertTrue(core.relay_client._is_connected)
            route = self.relay._snow_routes.get(host_key.snow_id)
            self.assertIsNotNone(route)
            self.assertIsNotNone(route.get("data_ws"))
            self.assertFalse(route["data_ws"].closed)

            # When explicitly disabled in DB, open_rendezvous_for_pairing must NOT reconnect a disconnected client
            await core.configure_relay(enabled=False)
            self.assertIsNone(core.relay_client)
            with patch.object(core, "_load_instance_device_key", return_value=host_key), \
                 patch.dict(os.environ, {"SNOW_DEFAULT_HUB_URL": self.hub_http, "SNOW_ALLOW_DEV_HUB_HTTP": "1"}):
                rdv_id2 = await core.open_rendezvous_for_pairing(pin=pin, await_sync=True)
            self.assertTrue(rdv_id2)
            self.assertIsNone(core.relay_client)
        finally:
            await core.stop()

    async def test_04_relayed_repair_for_already_paired_device_enforces_pin_lockout_and_fingerprint(self) -> None:
        """Relayed pair_request works for already-recorded device_id ONLY with valid PIN/token & cert fp."""
        host_dir = self.tmp_dir / "repair_host"
        peer_dir = self.tmp_dir / "repair_peer"
        host_tls = ensure_tls_certificate(host_dir / "server.crt", host_dir / "server.key")
        peer_tls = ensure_tls_certificate(peer_dir / "server.crt", peer_dir / "server.key")
        host_key = load_or_create_device_key_identity(host_dir / "device_key.json")
        peer_key = load_or_create_device_key_identity(peer_dir / "device_key.json")

        host_id = f"00000000-{str(uuid.uuid4())[9:]}"
        peer_id = f"ffffffff-{str(uuid.uuid4())[9:]}"
        host_db = DatabaseManager(host_dir / "host.db")
        # Pre-existing stale paired row for peer_id!
        host_db.insert_paired_device(
            device_id=peer_id,
            device_name="Old Pixel",
            auth_token_hash=hash_token("stale-token-value"),
            trust_tier="peer",
            platform="android",
            cert_fingerprint=peer_tls.fingerprint_sha256,
        )

        host_cfg = CoreConfig(
            bind_host="127.0.0.1",
            port=_free_port(),
            ipc_port=_free_port(),
            transfer_port=_free_port(),
            transfer_root=str(host_dir / "transfers"),
            tls_enabled=True,
            tls_cert_path=str(host_tls.cert_path),
            tls_key_path=str(host_tls.key_path),
            discovery_enabled=False,
        )
        host_core = SnowCoreServer(
            config=host_cfg,
            db_manager=host_db,
            device_identity=DeviceIdentity(host_id, "Host-PC", "2026-01-01T00:00:00Z", snow_id=host_key.snow_id),
        )
        host_core.ws_server.certificate_info = host_tls
        host_core.relay_enabled = True
        host_core.relay_url = self.relay_ws

        async with aiohttp.ClientSession() as http:
            host_tok = await _issue_device_hub_token(
                http, self.hub_http, host_key, host_id, peer_snow_ids=[peer_key.snow_id]
            )
            peer_tok = await _issue_device_hub_token(
                http, self.hub_http, peer_key, peer_id, peer_snow_ids=[host_key.snow_id]
            )

            host_rc = RelayTunnelClient(
                relay_url=self.relay_ws,
                device_id=host_id,
                group_id=f"dev_{host_key.snow_id}",
                ticket="",
                cert_path=str(host_tls.cert_path),
                key_path=str(host_tls.key_path),
                hub_token=host_tok["token"],
                snow_id=host_key.snow_id,
                peer_snow_ids=[peer_key.snow_id],
            )
            host_rc.set_peer_pinned_fingerprint(peer_id, peer_tls.fingerprint_sha256)
            host_rc.request_dispatcher = host_core._handle_incoming_relay_request
            host_core.relay_client = host_rc

            peer_rc = RelayTunnelClient(
                relay_url=self.relay_ws,
                device_id=peer_id,
                group_id=f"dev_{peer_key.snow_id}",
                ticket="",
                cert_path=str(peer_tls.cert_path),
                key_path=str(peer_tls.key_path),
                hub_token=peer_tok["token"],
                snow_id=peer_key.snow_id,
                peer_snow_ids=[host_key.snow_id],
            )
            peer_rc.set_peer_pinned_fingerprint(host_id, host_tls.fingerprint_sha256)

            try:
                self.assertTrue(await host_rc.connect())
                self.assertTrue(await peer_rc.connect())
                self.assertTrue(await peer_rc.initiate_e2e_tunnel(host_id, timeout=5.0))

                with patch.object(host_core, "_load_instance_device_key", return_value=host_key), \
                     patch.object(host_core, "_trigger_relay_resync_safe", new_callable=AsyncMock):
                    pin = host_core.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
                    wrong_pin = "000000" if pin != "000000" else "999999"

                    # 1) Spoofed cert_fingerprint mismatch -> rejected UNAUTHORIZED (NOT Unsupported capability action)
                    await peer_rc.send_message(
                        host_id,
                        SnowMessage.create_request(
                            "pair_request",
                            {
                                "device_id": peer_id,
                                "pin": pin,
                                "cert_fingerprint": "FF" * 32,
                            },
                        ),
                    )
                    bad_fp_resp = await peer_rc.receive_message(host_id, timeout=4.0)
                    self.assertIsNotNone(bad_fp_resp)
                    self.assertEqual(bad_fp_resp.type, MessageType.ERROR)
                    self.assertEqual(bad_fp_resp.error["code"], ErrorCode.UNAUTHORIZED)

                    # 2) Wrong PIN x3 -> INVALID_PIN twice, then PAIRING_LOCKED on 3rd attempt
                    for attempt_idx in range(3):
                        await peer_rc.send_message(
                            host_id,
                            SnowMessage.create_request(
                                "pair_request",
                                {"device_id": peer_id, "pin": wrong_pin, "device_name": "Re-paired Pixel"},
                            ),
                        )
                        err_resp = await peer_rc.receive_message(host_id, timeout=4.0)
                        self.assertIsNotNone(err_resp)
                        self.assertEqual(err_resp.type, MessageType.ERROR)
                        expected_code = ErrorCode.PAIRING_LOCKED if attempt_idx == 2 else ErrorCode.INVALID_PIN
                        self.assertEqual(err_resp.error["code"], expected_code)

                    # Locked out even with real PIN until new PIN generated
                    await peer_rc.send_message(
                        host_id,
                        SnowMessage.create_request("pair_request", {"device_id": peer_id, "pin": pin}),
                    )
                    locked_resp = await peer_rc.receive_message(host_id, timeout=4.0)
                    self.assertEqual(locked_resp.type, MessageType.ERROR)
                    self.assertEqual(locked_resp.error["code"], ErrorCode.PAIRING_LOCKED)

                    # 3) Fresh valid PIN succeeds for re-pairing existing device_id!
                    pin2 = host_core.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
                    await peer_rc.send_message(
                        host_id,
                        SnowMessage.create_request(
                            "pair_request",
                            {
                                "device_id": peer_id,
                                "device_name": "Pixel 9 Re-paired",
                                "pin": pin2,
                                "snow_id": peer_key.snow_id,
                                "cert_fingerprint": peer_tls.fingerprint_sha256,
                            },
                        ),
                    )
                    ok_resp = await peer_rc.receive_message(host_id, timeout=4.0)
                    self.assertIsNotNone(ok_resp)
                    self.assertEqual(ok_resp.type, MessageType.RESPONSE)
                    self.assertEqual(ok_resp.payload["status"], "success")
                    new_token = ok_resp.payload["data"]["auth_token"]
                    self.assertTrue(new_token)

                    # Verify DB row updated with new token hash & fresh trust
                    updated = host_db.get_paired_device(peer_id)
                    self.assertIsNotNone(updated)
                    self.assertEqual(updated.auth_token_hash, hash_token(new_token))
                    self.assertEqual(updated.device_name, "Pixel 9 Re-paired")

                    # 4) Re-establish E2E tunnel & test single-use handshake_token re-pair + replay rejection
                    await asyncio.sleep(0.05)
                    await peer_rc.close_tunnel(host_id, preserve_pin=True)
                    self.assertTrue(await peer_rc.initiate_e2e_tunnel(host_id, timeout=5.0))
                    htok = host_core.pairing_manager.issue_handshake_token(
                        host_device_id=host_id,
                        network_id="",
                        trust_tier="owner",
                        ttl_seconds=60.0,
                    )
                    await peer_rc.send_message(
                        host_id,
                        SnowMessage.create_request(
                            "pair_request",
                            {
                                "device_id": peer_id,
                                "device_name": "Pixel 9 QR Re-paired",
                                "handshake_token": htok,
                                "snow_id": peer_key.snow_id,
                                "cert_fingerprint": peer_tls.fingerprint_sha256,
                            },
                        ),
                    )
                    qr_ok = await peer_rc.receive_message(host_id, timeout=4.0)
                    self.assertEqual(qr_ok.type, MessageType.RESPONSE)
                    self.assertEqual(qr_ok.payload["status"], "success")

                    # Replay of same single-use handshake_token MUST fail
                    await asyncio.sleep(0.05)
                    await peer_rc.close_tunnel(host_id, preserve_pin=True)
                    self.assertTrue(await peer_rc.initiate_e2e_tunnel(host_id, timeout=5.0))
                    await peer_rc.send_message(
                        host_id,
                        SnowMessage.create_request(
                            "pair_request",
                            {"device_id": peer_id, "handshake_token": htok},
                        ),
                    )
                    replay_err = await peer_rc.receive_message(host_id, timeout=4.0)
                    self.assertEqual(replay_err.type, MessageType.ERROR)
                    self.assertEqual(replay_err.error["code"], ErrorCode.INVALID_PIN)
            finally:
                await peer_rc.disconnect()
                await host_rc.disconnect()
                await host_core.stop()


class TestV714Part1AsyncTransferAndWssNetworks(unittest.IsolatedAsyncioTestCase):
    """FIX 3 (USB/Local Async File Transfer Lifecycle & Web Polling) + FIX 1D (WSS networks_list)."""

    async def asyncSetUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="snow_v714_tx_"))
        self.db = DatabaseManager(self.tmp_dir / "snow.db")
        self.cfg = CoreConfig(
            bind_host="127.0.0.1",
            port=_free_port(),
            ipc_port=0,
            transfer_port=0,
            auth_required=True,
            tls_enabled=False,
            discovery_enabled=False,
            transfer_root=str(self.tmp_dir / "transfers"),
            ipc_secret_path=str(self.tmp_dir / "ipc.secret"),
        )
        self.host_ident = DeviceIdentity(
            device_id=str(uuid.uuid4()),
            device_name="Desktop-Host",
            created_at="2026-01-01T00:00:00Z",
            snow_id="SNW-HOST-7140",
        )
        self.phone_id = str(uuid.uuid4())
        self.phone_token = "phone-secret-token-714"
        self.db.insert_paired_device(
            device_id=self.phone_id,
            device_name="Pixel USB",
            auth_token_hash=hash_token(self.phone_token),
            trust_tier="owner",
            platform="android",
        )
        self.sm = TransferStorageManager(root_dir=self.tmp_dir / "transfers")
        self.tm = TransferManager()
        self.ws_srv = SnowWebSocketServer(
            config=self.cfg,
            device_identity=self.host_ident,
            db_manager=self.db,
            transfer_manager=self.tm,
            storage_manager=self.sm,
        )
        self.http_srv = SnowHttpTransferServer(
            config=self.cfg,
            db_manager=self.db,
            transfer_manager=self.tm,
            storage_manager=self.sm,
        )
        self.ws_srv.http_transfer_server = self.http_srv
        await self.ws_srv.start()
        await self.http_srv.start()
        self.ws_port = int(self.ws_srv.bound_port)
        self.http_port = int(self.http_srv.bound_port)

    async def asyncTearDown(self) -> None:
        await self.http_srv.stop()
        await self.ws_srv.stop()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    async def test_05_async_pc_to_android_transfer_lifecycle_download_update_and_2h_cleanup(self) -> None:
        """accepted -> TRANSFERRING + staged file preserved -> HTTP 200 download -> COMPLETED on update."""
        core_mock = SimpleNamespace(
            db_manager=self.db,
            config=self.cfg,
            transfer_manager=self.tm,
            storage_manager=self.sm,
            http_transfer_server=self.http_srv,
            ws_server=self.ws_srv,
            session_manager=self.ws_srv.session_manager,
            connection_manager=self.ws_srv.connection_manager,
            windows_files=SimpleNamespace(resolve_safe_path=lambda p, must_exist=True: (Path(p).resolve(), None)),
        )
        ipc = SnowIpcServer(core_mock, self.cfg)
        core_mock.ipc_server = ipc
        self.ws_srv.core_server = core_mock

        class _AcceptingUsbRouter:
            def __init__(self) -> None:
                self.pinned: dict[str, dict] = {}
                self.cleared: list[str] = []

            def get_device_transport_state(self, device_id: str) -> dict:
                return {
                    "active_transport": "usb_adb",
                    "routes": [{"transport": "usb_adb", "host": "127.0.0.1"}],
                }

            def pin_transfer_route(self, tid: str, dev_id: str, tr: str, host: str = "", port: int = 0) -> None:
                self.pinned[tid] = {"device_id": dev_id, "transport": tr, "host": host, "port": port}

            def clear_pinned_transfer_route(self, tid: str) -> None:
                self.cleared.append(tid)

            async def route_request(self, action: str, target: str, data: dict, timeout: float = 30.0) -> dict:
                # Simulates SessionRouter._dispatch_over_inbound_wss wrapping Android's "accepted" response
                return {
                    "success": True,
                    "status": "SUCCESS",
                    "transport": "usb_adb",
                    "transport_badge": "USB • Zero Data",
                    "data": {
                        "status": "success",
                        "action": action,
                        "data": {"status": "accepted", "accepted": True, "transfer_id": data["transfer_id"]},
                    },
                }

        router = _AcceptingUsbRouter()
        ipc.session_router = router

        # Bridge wired directly to SnowIpcServer so SnowWebServer tests real /api/files/upload -> /status
        class _RealIpcBridge:
            def __init__(self) -> None:
                self.capability_engine = SimpleNamespace(db_manager=self.db_mgr())

            def db_mgr(self):
                return core_mock.db_manager

            def is_core_connected(self) -> bool:
                return True

            async def android_file_send_async(self, **kwargs):
                return await ipc._handle_android_file_send({**kwargs, "async_transfer": True})

            async def transfer_status(self, transfer_id: str, device_id: str = ""):
                return await ipc._handle_transfer_status({"transfer_id": transfer_id, "device_id": device_id})

        web_srv = SnowWebServer(host="127.0.0.1", port=0, bridge=_RealIpcBridge(), auto_open_browser=False)
        web_client = TestClient(TestServer(web_srv._build_app()))
        await web_client.start_server()
        try:
            web_srv.port = int(web_client.port)
            auth_resp = await web_client.post("/api/auth/session", json={"token": web_srv.bootstrap_token})
            self.assertEqual(auth_resp.status, 200)
            csrf = (await auth_resp.json())["csrf_token"]

            payload = b"SNOW-USB-ASYNC-BINARY-" * 16384  # ~360 KiB (> 256 KiB chunk size)
            expected_sha = hashlib.sha256(payload).hexdigest()

            form = FormData()
            form.add_field("device_id", self.phone_id)
            form.add_field("async_transfer", "true")
            form.add_field("file", payload, filename="usb_movie.bin", content_type="application/octet-stream")
            up_resp = await web_client.post("/api/files/upload?async=1", data=form, headers={"X-CSRF-Token": csrf})
            self.assertEqual(up_resp.status, 202, await up_resp.text())
            up_body = await up_resp.json()
            self.assertTrue(up_body["accepted"])
            tid = up_body["transfer_id"]

            # Wait for background dispatch task to process Android's "accepted" ack
            bg_task = ipc._async_transfer_tasks.get(tid)
            if bg_task:
                await bg_task

            rec = self.tm.get_transfer(tid)
            self.assertIsNotNone(rec)
            self.assertEqual(rec.status, TransferState.TRANSFERRING)
            self.assertNotEqual(rec.status, TransferState.COMPLETED)
            staged_path = Path(rec.file_path)
            self.assertTrue(staged_path.is_file(), "Staged file MUST stay intact after 'accepted'!")
            self.assertNotIn(tid, router.cleared)

            # Web status route (/api/files/transfers/{id}/status) must report TRANSFERRING (not COMPLETED)
            st1 = await web_client.get(f"/api/files/transfers/{tid}/status")
            self.assertEqual(st1.status, 200)
            st1_body = await st1.json()
            self.assertEqual(st1_body["data"]["state"], "TRANSFERRING")

            # Phone downloads via GET /api/v1/transfers/download/{tid} -> 200 OK exact bytes + SHA-256
            dl_headers = {
                "Authorization": f"Bearer {self.phone_token}",
                "X-Snow-Device-Id": self.phone_id,
            }
            async with aiohttp.ClientSession() as http:
                async with http.get(
                    f"http://127.0.0.1:{self.http_port}/api/v1/transfers/download/{tid}",
                    headers=dl_headers,
                ) as dl_resp:
                    self.assertEqual(dl_resp.status, 200)
                    got_bytes = await dl_resp.read()

            self.assertEqual(len(got_bytes), len(payload))
            self.assertEqual(hashlib.sha256(got_bytes).hexdigest(), expected_sha)
            # Still TRANSFERRING and staged file STILL present until Android sends file_transfer_update(COMPLETED)!
            self.assertEqual(rec.current_offset, len(payload))
            self.assertEqual(rec.status, TransferState.TRANSFERRING)
            self.assertTrue(staged_path.is_file())

            # Phone authenticates over WSS and sends file_transfer_update(COMPLETED)
            async with ws_connect(f"ws://127.0.0.1:{self.ws_port}") as ws:
                await ws.send(
                    SnowMessage.create_request(
                        "auth_request",
                        {"device_id": self.phone_id, "auth_token": self.phone_token},
                    ).to_json()
                )
                auth_msg = SnowMessage.from_json(await ws.recv())
                self.assertEqual(auth_msg.payload["status"], "success")

                await ws.send(
                    SnowMessage.create_request(
                        "file_transfer_update",
                        {
                            "transfer_id": tid,
                            "status": "COMPLETED",
                            "sha256": expected_sha,
                        },
                    ).to_json()
                )
                upd_msg = SnowMessage.from_json(await ws.recv())
                self.assertEqual(upd_msg.payload["status"], "success")
                self.assertEqual(upd_msg.payload["data"]["status"], "COMPLETED")

            self.assertEqual(rec.status, TransferState.COMPLETED)
            self.assertFalse(staged_path.exists(), "Staged file must be unlinked ONLY after COMPLETED!")

            # Failure path: second upload -> file_transfer_update(FAILED) unlinks staged file & exposes error
            form2 = FormData()
            form2.add_field("device_id", self.phone_id)
            form2.add_field("async_transfer", "true")
            form2.add_field("file", b"FAIL-PATH-BYTES-" * 128, filename="fail_doc.bin")
            up2 = await web_client.post("/api/files/upload?async=1", data=form2, headers={"X-CSRF-Token": csrf})
            self.assertEqual(up2.status, 202)
            tid2 = (await up2.json())["transfer_id"]
            if tid2 in ipc._async_transfer_tasks:
                await ipc._async_transfer_tasks[tid2]
            rec2 = self.tm.get_transfer(tid2)
            staged2 = Path(rec2.file_path)
            self.assertEqual(rec2.status, TransferState.TRANSFERRING)
            self.assertTrue(staged2.is_file())

            async with ws_connect(f"ws://127.0.0.1:{self.ws_port}") as ws:
                await ws.send(
                    SnowMessage.create_request(
                        "auth_request",
                        {"device_id": self.phone_id, "auth_token": self.phone_token},
                    ).to_json()
                )
                await ws.recv()
                await ws.send(
                    SnowMessage.create_request(
                        "file_transfer_update",
                        {"transfer_id": tid2, "status": "FAILED", "error": "Receiver storage full"},
                    ).to_json()
                )
                await ws.recv()

            self.assertEqual(rec2.status, TransferState.FAILED)
            self.assertEqual(rec2.error_message, "Receiver storage full")
            self.assertFalse(staged2.exists())
            st2 = await web_client.get(f"/api/files/transfers/{tid2}/status")
            self.assertEqual(st2.status, 200)
            st2_body = await st2.json()
            self.assertEqual(st2_body["data"]["state"], "FAILED")
            self.assertEqual(st2_body["data"]["error_message"], "Receiver storage full")

            # Missing transfer -> 404 NOT_FOUND
            st_404 = await web_client.get("/api/files/transfers/missing-tid-404/status")
            self.assertEqual(st_404.status, 404)

            # 2-hour (> 7200s) background cleanup prunes abandoned staged files only
            stage_dir = Path(tempfile.gettempdir()) / "snow_web_uploads"
            stage_dir.mkdir(parents=True, exist_ok=True)
            abandoned = stage_dir / f"v714_abandoned_{uuid.uuid4().hex[:8]}.bin"
            fresh = stage_dir / f"v714_fresh_{uuid.uuid4().hex[:8]}.bin"
            abandoned.write_bytes(b"old-abandoned")
            fresh.write_bytes(b"fresh-staged")
            old_ts = time.time() - 7300.0
            os.utime(abandoned, (old_ts, old_ts))
            try:
                core_srv = SnowCoreServer(config=self.cfg, db_manager=self.db, device_identity=self.host_ident)
                core_srv.storage_manager = self.sm
                core_srv.transfer_manager = self.tm
                core_srv._run_maintenance_once()
                self.assertFalse(abandoned.exists(), "Abandoned staged upload > 2h must be pruned")
                self.assertTrue(fresh.exists(), "Recent staged upload < 2h must remain untouched")
            finally:
                abandoned.unlink(missing_ok=True)
                fresh.unlink(missing_ok=True)

            # Verify app.js upload progress polling uses 0-50% staging, 50-100% /api/files/transfers/... polling
            app_js = (REPO_ROOT / "src" / "snow" / "web" / "static" / "app.js").read_text(encoding="utf-8")
            self.assertIn("Math.min(50, Math.round((e.loaded / e.total) * 50))", app_js)
            self.assertIn("/api/files/transfers/${encodeURIComponent(serverTid)}/status", app_js)
            self.assertIn("Math.min(99, 50 + Math.round((curOff / tot) * 49))", app_js)
            self.assertIn('st?.status === "NOT_FOUND"', app_js)
        finally:
            await web_client.close()

    async def test_06_authenticated_wss_networks_list_and_network_proposals_list(self) -> None:
        """Authenticated WSS handles networks_list (Head + linked) and network_proposals_list without warnings."""
        net_id = "SNW-NET-5678ABCD"
        peer_net_id = "SNW-NET-9999FFFF"
        self.db.ensure_active_network(
            network_name="Primary Mesh",
            owner_device_id=self.host_ident.device_id,
            network_id=net_id,
            head_device_id=self.host_ident.device_id,
            head_snow_id=self.host_ident.snow_id,
            head_device_name=self.host_ident.device_name,
        )
        self.db.add_network_membership(net_id, self.phone_id, role="member")
        self.db.link_networks(
            local_network_id=net_id,
            peer_network_id=peer_net_id,
            peer_network_name="Linked Lab Mesh",
            peer_head_device_id=str(uuid.uuid4()),
            peer_head_snow_id="SNW-PEER-0001",
        )
        prop = self.db.create_network_membership_proposal(
            target_network_id=net_id,
            candidate_device_id=str(uuid.uuid4()),
            candidate_device_name="Candidate Tablet",
            candidate_snow_id="SNW-CAND-2222",
            sponsor_device_id=self.host_ident.device_id,
        )
        # Restrict device profile to verify networks_list is control-plane exempt
        self.db.set_setting(f"device_profile:{self.phone_id}", "files_only")

        ws_url = f"ws://127.0.0.1:{self.ws_port}"

        # 1) Unauthenticated client MUST be rejected
        async with ws_connect(ws_url) as ws_unauth:
            await ws_unauth.send(SnowMessage.create_request("networks_list", {}).to_json())
            unauth_resp = SnowMessage.from_json(await ws_unauth.recv())
            self.assertEqual(unauth_resp.type, MessageType.ERROR)
            self.assertEqual(unauth_resp.error["code"], ErrorCode.UNAUTHORIZED)

        # 2) Authenticated peer receives active networks + Head metadata + linked networks & proposals with 0 warnings
        ws_logger = logging.getLogger("snow.network.ws_server")
        warn_records: list[str] = []

        class _WarnCapture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                if record.levelno >= logging.WARNING:
                    warn_records.append(self.format(record))

        wh = _WarnCapture()
        ws_logger.addHandler(wh)
        try:
            async with ws_connect(ws_url) as ws:
                await ws.send(
                    SnowMessage.create_request(
                        "auth_request",
                        {"device_id": self.phone_id, "auth_token": self.phone_token},
                    ).to_json()
                )
                auth_ok = SnowMessage.from_json(await ws.recv())
                self.assertEqual(auth_ok.payload["status"], "success")

                await ws.send(SnowMessage.create_request("networks_list", {}).to_json())
                nets_resp = SnowMessage.from_json(await ws.recv())
                self.assertEqual(nets_resp.type, MessageType.RESPONSE)
                self.assertEqual(nets_resp.payload["status"], "success")
                nets = nets_resp.payload["data"]["networks"]
                self.assertEqual(len(nets), 1)
                self.assertEqual(nets[0]["network_id"], net_id)
                self.assertEqual(nets[0]["head_device_id"], self.host_ident.device_id)
                self.assertEqual(nets[0]["head_snow_id"], self.host_ident.snow_id)
                self.assertEqual(nets[0]["linked_networks"][0]["peer_network_id"], peer_net_id)

                await ws.send(SnowMessage.create_request("network_proposals_list", {}).to_json())
                props_resp = SnowMessage.from_json(await ws.recv())
                self.assertEqual(props_resp.type, MessageType.RESPONSE)
                self.assertEqual(props_resp.payload["status"], "success")
                props = props_resp.payload["data"]["proposals"]
                self.assertEqual(len(props), 1)
                self.assertEqual(props[0]["proposal_id"], prop["proposal_id"])
        finally:
            ws_logger.removeHandler(wh)

        self.assertEqual(warn_records, [], f"Unexpected warning spam: {warn_records}")


if __name__ == "__main__":
    unittest.main()
