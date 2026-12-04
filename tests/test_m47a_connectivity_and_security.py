import asyncio
import datetime
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from snow.core.config import CoreConfig
from snow.core.server import SnowCoreServer
from snow.mcp.tunnel import TunnelManager
from snow.network.relay_client import RelayTunnelClient
from snow.network.ws_server import SnowWebSocketServer
from snow.protocol import SnowMessage
from snow.relay.mcp_forwarder import RelayMcpForwarder
from snow.relay.server import RelayConfig, SnowRelayServer
from snow.security.db import DatabaseManager, normalize_host_address, parse_host_and_port
from snow.security.identity import DeviceIdentity, load_or_create_device_key_identity
from snow.security.pairing import PairingManager
from snow.security.session import SessionManager
from snow.security.tls import ensure_tls_certificate
from snow.web.server import SnowWebServer


def _make_self_signed_cert(cert_path: Path, key_path: Path, valid_days: int) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SNOW-Test-Host")])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=valid_days))
    )
    cert = builder.sign(key, hashes.SHA256())
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class TestM47AConnectivityAndSecurity(unittest.IsolatedAsyncioTestCase):
    async def test_tls_persists_across_ip_changes_and_rotates_near_expiry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            cert_path = tmp_dir / "server.crt"
            key_path = tmp_dir / "server.key"

            info1 = ensure_tls_certificate(cert_path, key_path, active_ips=["192.168.1.10"])
            self.assertEqual(64, len(info1.fingerprint_sha256.replace(":", "")))
            info2 = ensure_tls_certificate(cert_path, key_path, active_ips=["172.20.10.2"])
            self.assertEqual(info1.fingerprint_sha256, info2.fingerprint_sha256)
            self.assertEqual(info1.not_valid_after, info2.not_valid_after)

            exp_cert = tmp_dir / "exp.crt"
            exp_key = tmp_dir / "exp.key"
            _make_self_signed_cert(exp_cert, exp_key, valid_days=5)
            old_exp_bytes = exp_cert.read_bytes()
            info_exp = ensure_tls_certificate(exp_cert, exp_key, active_ips=["192.168.1.10"])
            self.assertNotEqual(old_exp_bytes, exp_cert.read_bytes())
            self.assertGreater(
                info_exp.not_valid_after,
                datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30),
            )

    async def test_pairing_strips_forged_host_approval_and_sanitizes_tuple_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "snow_devices.db"
            db_seed = DatabaseManager(db_path)
            db_seed.insert_paired_device(
                device_id="peer-legacy",
                device_name="Pixel",
                platform="android",
                trust_tier="peer",
                auth_token_hash="hash123",
                last_known_host="192.168.1.55",
            )

            # Inject corrupted tuple-formatted host row BEFORE re-initializing DatabaseManager
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "UPDATE paired_devices SET last_known_host = ? WHERE device_id = ?",
                ("('192.168.1.55', 52431)", "peer-legacy"),
            )
            conn.commit()
            conn.close()

            self.assertEqual(("192.168.1.55", 52431), parse_host_and_port("('192.168.1.55', 52431)"))
            self.assertEqual("fe80::1", normalize_host_address("('fe80::1', 52431, 0, 12)"))

            db = DatabaseManager(db_path)
            legacy_dev = db.get_paired_device("peer-legacy")
            self.assertIsNotNone(legacy_dev)
            self.assertEqual("192.168.1.55", legacy_dev.last_known_host)

            db.insert_paired_device(
                device_id="peer-tuple-insert",
                device_name="Phone B",
                platform="android",
                trust_tier="peer",
                auth_token_hash="hash456",
                last_known_host="('10.20.30.40', 61000)",
                last_known_port=8767,
            )
            inserted = db.get_paired_device("peer-tuple-insert")
            self.assertEqual("10.20.30.40", inserted.last_known_host)

            # Verify host_owner_approved in incoming pair_request cannot self-commit merge
            host_uuid = "4b8b8e21-0000-4000-8000-000000000001"
            db.ensure_active_network("HostNet", host_uuid, network_id="SNW-NET-AA11BB22")
            pairing_mgr = PairingManager()
            pin = pairing_mgr.generate_pin()
            cfg = CoreConfig(
                bind_host="127.0.0.1",
                port=18765,
                transfer_root=str(tmp),
                tls_enabled=False,
            )
            host_ident = DeviceIdentity(
                device_id=host_uuid,
                device_name="WinHost",
                created_at="2026-01-01T00:00:00Z",
                snow_id="SNW-HOST-1111",
            )
            ws_srv = SnowWebSocketServer(
                config=cfg,
                pairing_manager=pairing_mgr,
                device_identity=host_ident,
                db_manager=db,
                session_manager=SessionManager(),
            )

            sent_payloads: list[dict] = []

            class _FakeWs:
                remote_address = ("192.168.1.88", 51234)

                async def send(self, txt: str) -> None:
                    sent_payloads.append(json.loads(txt))

            client = MagicMock()
            client.websocket = _FakeWs()
            client.session = MagicMock()
            client.connection_id = "conn-pair-1"
            client.remote_address = "192.168.1.88"
            client.authenticated = False

            forger_uuid = "4b8b8e21-0000-4000-8000-000000000002"
            pair_msg = SnowMessage.create_request(
                action="pair_request",
                data={
                    "device_id": forger_uuid,
                    "device_name": "Evil Peer",
                    "device_type": "android",
                    "pin": pin,
                    "client_network_id": "SNW-NET-CC33DD44",
                    "pairing_mode": "merge_network",
                    "network_decision": "merge",
                    "client_merge_approved": True,
                    "host_owner_approved": True,
                    "trust_tier": "owner",
                    "transfer_port": 8769,
                    "snow_id": "SNW-PEER-2222",
                    "cert_fingerprint": "CD" * 32,
                },
            )
            await ws_srv._handle_pairing_request(client, pair_msg, "pair_request", pair_msg.payload["data"])
            self.assertTrue(sent_payloads)
            resp_envelope = sent_payloads[-1]["payload"]
            resp = resp_envelope.get("data") or resp_envelope
            self.assertNotEqual("MERGED", resp.get("network_action"))
            self.assertTrue(resp.get("network_conflict"))
            self.assertEqual("SNW-NET-AA11BB22", db.get_active_network()["network_id"])
            stored_peer = db.get_paired_device(forger_uuid)
            self.assertIsNotNone(stored_peer)
            self.assertEqual("192.168.1.88", stored_peer.last_known_host)
            self.assertEqual("CD" * 32, stored_peer.cert_fingerprint)
            self.assertEqual("SNW-PEER-2222", db.get_setting(f"device_snow_id:{forger_uuid}"))

            # Verify auth_request refreshes cert_fingerprint, name, platform, and canonical snow_id
            auth_token = resp["auth_token"]
            auth_msg = SnowMessage.create_request(
                action="auth_request",
                data={
                    "device_id": forger_uuid,
                    "auth_token": auth_token,
                    "device_name": "Realme P4 Pro",
                    "device_type": "android",
                    "snow_id": "SNW-PEER-9999",
                    "cert_fingerprint": "EF" * 32,
                    "transfer_port": 8769,
                },
            )
            client2 = MagicMock()
            client2.websocket = _FakeWs()
            client2.session = MagicMock()
            client2.connection_id = "conn-auth-1"
            client2.remote_address = "192.168.1.88"
            await ws_srv._handle_auth_request(client2, auth_msg, auth_msg.payload["data"])
            refreshed = db.get_paired_device(forger_uuid)
            self.assertEqual("Realme P4 Pro", refreshed.device_name)
            self.assertEqual("EF" * 32, refreshed.cert_fingerprint)
            self.assertEqual("SNW-PEER-9999", db.get_setting(f"device_snow_id:{forger_uuid}"))

    async def test_relay_hub_ping_refreshes_snow_route_and_failover_resolves_net_and_snow(self) -> None:
        relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, enabled=True))
        await relay.start()
        try:
            relay_port = relay._site._server.sockets[0].getsockname()[1]
            with tempfile.TemporaryDirectory() as tmp:
                dev_key = load_or_create_device_key_identity(data_dir=Path(tmp))
                dev_id = "win-dev-route-1"
                net_id = "SNW-NET-AAAA7777"

                async with aiohttp.ClientSession() as session:
                    ch_resp = await session.post(
                        f"http://127.0.0.1:{relay_port}/v1/hub/challenge",
                        json={"snow_id": dev_key.snow_id, "public_key": dev_key.public_key_b64, "device_id": dev_id, "network_id": net_id},
                    )
                    ch_data = await ch_resp.json()
                    sig = dev_key.sign_device_hub_challenge(
                        ch_data,
                        device_id=dev_id,
                        network_id=net_id,
                        audience=ch_data["audience"],
                    )
                    sess_resp = await session.post(
                        f"http://127.0.0.1:{relay_port}/v1/hub/session",
                        json={
                            "challenge_id": ch_data["challenge_id"],
                            "snow_id": dev_key.snow_id,
                            "public_key": dev_key.public_key_b64,
                            "signature": sig,
                            "device_id": dev_id,
                            "network_id": net_id,
                        },
                    )
                    hub_token = (await sess_resp.json())["token"]

                    ws = await session.ws_connect(f"ws://127.0.0.1:{relay_port}/v1/tunnel")
                    await ws.send_json(
                        {
                            "type": "hello",
                            "hub_token": hub_token,
                            "snow_id": dev_key.snow_id,
                            "device_id": dev_id,
                            "network_id": net_id,
                            "mcp_tunnel": True,
                            "register_network_coordinator": True,
                        }
                    )
                    ack = await ws.receive_json()
                    self.assertTrue(ack["success"])
                    relay._snow_routes[dev_key.snow_id]["last_seen"] = 1.0
                    await ws.send_json({"type": "ping", "time": 1234})
                    pong = None
                    for _ in range(5):
                        msg_json = await ws.receive_json(timeout=2.0)
                        if msg_json.get("type") == "pong":
                            pong = msg_json
                            break
                    self.assertIsNotNone(pong)
                    self.assertGreater(relay._snow_routes[dev_key.snow_id]["last_seen"], 100.0)

                    # Both /u/<NET-ID>/mcp and X-Snow-Id failover resolve cleanly
                    req_net = make_mocked_request("GET", f"/u/{net_id}/mcp", match_info={"snow_id": net_id})
                    target_n, route_n, _, code_n = relay._resolve_mcp_target_route(req_net)
                    self.assertEqual(200, code_n)
                    self.assertEqual(net_id, target_n)
                    self.assertEqual(dev_id, route_n["device_id"])

                    req_snow_hdr = make_mocked_request(
                        "GET",
                        "/mcp",
                        headers={"X-Snow-Id": dev_key.snow_id},
                    )
                    target_s, _, _, code_s = relay._resolve_mcp_target_route(req_snow_hdr)
                    self.assertEqual(200, code_s)
                    self.assertEqual(dev_key.snow_id, target_s)

                    req_net_query = make_mocked_request(
                        "GET",
                        f"/mcp?snow_id={net_id}",
                    )
                    target_nq, _, _, code_nq = relay._resolve_mcp_target_route(req_net_query)
                    self.assertEqual(200, code_nq)
                    self.assertEqual(net_id, target_nq)
                    await ws.close()
        finally:
            await relay.stop()

    async def test_mcp_forwarder_and_tunnel_manager_keep_reconnecting_without_network_key_pollution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            dev_key = load_or_create_device_key_identity(data_dir=data_dir / "keys")
            fwd = RelayMcpForwarder(
                relay_ws_url="ws://127.0.0.1:1/v1/tunnel",
                snow_id=dev_key.snow_id,
                device_key_identity=dev_key,
                device_id="win-test-1",
                network_id="",
                auto_reconnect=True,
                reconnect_base_delay=0.05,
                reconnect_max_delay=0.1,
            )
            ok, err_msg = await fwd.start()
            self.assertFalse(ok)
            self.assertIsNotNone(err_msg)
            self.assertTrue(fwd.is_reconnecting)
            await fwd.stop()
            self.assertFalse(fwd.is_reconnecting)

            db = DatabaseManager(data_dir / "snow_devices.db")
            tm = TunnelManager(target_port=8771)
            with patch.dict(os.environ, {"SNOW_DATA_DIR": str(data_dir)}), patch(
                "snow.security.identity.get_default_data_dir", return_value=data_dir
            ):
                res = await tm.start_tunnel(
                    provider="render",
                    port=8771,
                    custom_url="https://127.0.0.1:1",
                    timeout=0.5,
                    db_manager=db,
                )
            self.assertFalse((data_dir / "network_key.json").exists())
            self.assertFalse(res["success"])
            self.assertEqual("RELAY_CONNECT_FAILED", res["status"])
            self.assertTrue(res["reconnecting"])
            status = tm.get_status()
            self.assertTrue(status["reconnecting"])
            self.assertFalse(status["active"])
            await tm.stop_tunnel()

    async def test_relay_tunnel_client_keepalive_no_default_group_and_core_supervisor(self) -> None:
        received_hellos: list[dict] = []
        ping_received = asyncio.Event()

        async def ws_handler(request: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            async for msg in ws:
                if msg.type == aiohttp.WSMsgType.TEXT:
                    data = json.loads(msg.data)
                    if data.get("type") == "hello":
                        received_hellos.append(data)
                        await ws.send_json({"type": "hello_ack", "success": True})
                    elif data.get("type") == "ping":
                        ping_received.set()
                        await ws.send_json({"type": "pong", "time": data.get("time")})
            return ws

        app = web.Application()
        app.router.add_get("/v1/tunnel", ws_handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]

        disconnected_reasons: list[str | None] = []
        with tempfile.TemporaryDirectory() as tmp:
            cert_path = Path(tmp) / "server.crt"
            key_path = Path(tmp) / "server.key"
            _make_self_signed_cert(cert_path, key_path, valid_days=365)

            client = RelayTunnelClient(
                relay_url=f"ws://127.0.0.1:{port}/v1/tunnel",
                device_id="win-core-1",
                group_id="default_group",
                ticket="",
                cert_path=str(cert_path),
                key_path=str(key_path),
                hub_token="hub-tok-xyz",
                network_id="",
                snow_id="SNW-CORE-4455",
                on_disconnected=lambda r: disconnected_reasons.append(r),
                heartbeat_interval_seconds=0.05,
            )
            connected = await client.connect()
            self.assertTrue(connected)
            self.assertTrue(received_hellos)
            self.assertNotIn("network_id", received_hellos[-1])
            self.assertEqual("SNW-CORE-4455", received_hellos[-1].get("snow_id"))
            await asyncio.wait_for(ping_received.wait(), timeout=2.0)
            await client.disconnect()

            # Core supervisor test: connects cleanly to Render Hub & stops cleanly
            db = DatabaseManager(Path(tmp) / "core.db")
            cfg = CoreConfig(
                bind_host="127.0.0.1",
                port=18765,
                tls_enabled=False,
                transfer_root=str(tmp),
                tls_cert_path=str(cert_path),
                tls_key_path=str(key_path),
            )
            core = SnowCoreServer(config=cfg, db_manager=db)
            status = await core.configure_relay(True, relay_url="ws://127.0.0.1:1/v1/tunnel", ticket="t1")
            self.assertTrue(status["enabled"])
            self.assertTrue(status["connecting"])
            await asyncio.sleep(0.05)
            await core.stop()
            post_stop = core.get_relay_status()
            self.assertFalse(post_stop["connected"])
            self.assertFalse(post_stop["connecting"])
        await runner.cleanup()

    async def test_web_oauth_revoke_single_and_revoke_all_directly_on_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db = DatabaseManager(tmp_dir / "snow_devices.db")
            dev_key = load_or_create_device_key_identity(data_dir=tmp_dir)
            db.save_oauth_client(
                client_id="cli-1",
                client_name="Claude Desktop",
                redirect_uris=["http://127.0.0.1/cb"],
                owner_snow_id=dev_key.snow_id,
            )
            db.save_oauth_client(
                client_id="cli-2",
                client_name="Cursor IDE",
                redirect_uris=["http://127.0.0.1/cb"],
                owner_snow_id=dev_key.snow_id,
            )
            with patch.dict(os.environ, {"SNOW_DATA_DIR": str(tmp_dir)}):
                wsrv = SnowWebServer(host="127.0.0.1", port=0, bridge=None, auto_open_browser=False)
                wsrv._resolve_oauth_db_manager = lambda: db
                wsrv._sessions["test-sess"] = {
                    "last_active": time.time(),
                    "csrf_token": "csrf-tok-123",
                }
                cookies = {"snow_session": "test-sess"}
                headers = {"X-CSRF-Token": "csrf-tok-123"}

                async with aiohttp.test_utils.TestClient(aiohttp.test_utils.TestServer(wsrv.create_app())) as tc:
                    r1 = await tc.get("/api/mcp/oauth/clients", cookies=cookies)
                    self.assertEqual(200, r1.status)
                    d1 = await r1.json()
                    self.assertEqual(2, len(d1["clients"]))

                    r2 = await tc.post(
                        "/api/mcp/oauth/clients/revoke",
                        json={"client_id": "cli-1", "confirm": True},
                        cookies=cookies,
                        headers=headers,
                    )
                    self.assertEqual(200, r2.status)
                    d2 = await r2.json()
                    self.assertEqual("CLIENT_REVOKED", d2["status"])
                    self.assertEqual(1, len(db.list_oauth_clients(owner_snow_id=dev_key.snow_id)))

                    r3 = await tc.post(
                        "/api/oauth/clients/revoke-all",
                        json={"confirm": True},
                        cookies=cookies,
                        headers=headers,
                    )
                    self.assertEqual(200, r3.status)
                    d3 = await r3.json()
                    self.assertEqual("ALL_CLIENTS_REVOKED", d3["status"])
                    self.assertEqual(1, d3["revoked_count"])
                    self.assertEqual(0, len(db.list_oauth_clients(owner_snow_id=dev_key.snow_id)))


if __name__ == "__main__":
    unittest.main()
