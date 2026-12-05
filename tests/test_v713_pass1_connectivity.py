"""Real behavioral tests for SNOW v7.1.3 Pass 1 (Track A) Core Connectivity Repair."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
import uuid

import aiohttp
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from snow.capabilities.windows.screen_stream import WindowsScreenStreamManager
from snow.core.config import CoreConfig
from snow.core.server import SnowCoreServer
from snow.core.usb import UsbWatcher
from snow.mcp.bridge import SnowMcpBridge
from snow.mcp.oauth import OAuthServer
from snow.mcp.remote_gateway import RemoteMcpGateway
from snow.network.node import DeviceNode, ReachabilityState
from snow.network.registry import NodeRegistry
from snow.network.relay_client import RelayTunnelClient
from snow.network.router import SessionRouter, is_inbound_capability_allowed_by_profile
from snow.network.transport import (
    PUBLIC_TRANSPORT_MODES,
    TransportType,
    normalize_transport_mode,
    to_public_transport_mode,
)
from snow.network.ws_server import SnowWebSocketServer
from snow.protocol.constants import MessageType
from snow.protocol.models import SnowMessage
from snow.relay.auth import pair_group_id_for_snow_ids
from snow.relay.config import RelayConfig
from snow.relay.mcp_forwarder import RelayMcpForwarder
from snow.relay.server import SnowRelayServer
from snow.security.db import DatabaseManager, hash_token
from snow.security.identity import (
    DeviceIdentity,
    load_or_create_device_key_identity,
    load_or_create_network_key_identity,
)
from snow.security.pairing import PairingManager
from snow.security.session import SessionManager
from snow.security.tls import ensure_tls_certificate
from snow.transfer.http_server import SnowHttpTransferServer
from snow.transfer.manager import TransferDirection, TransferManager, TransferState
from snow.transfer.storage import CHUNK_SIZE, TransferStorageManager

logger = logging.getLogger(__name__)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def _issue_device_hub_token(
    session: aiohttp.ClientSession,
    hub_http: str,
    dev_key,
    device_id: str,
    *,
    network_id: str = "",
    network_ids: list[str] | None = None,
    peer_snow_ids: list[str] | None = None,
) -> dict:
    ch_req = {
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
    r_ch = await session.post(f"{hub_http}/v1/hub/challenge", json=ch_req)
    assert r_ch.status == 200, await r_ch.text()
    ch_data = await r_ch.json()
    sig_b64 = dev_key.sign_device_hub_challenge(
        ch_data,
        device_id=device_id,
        network_id=network_id,
        audience="render-hub-tunnel",
        network_ids=network_ids,
        peer_snow_ids=peer_snow_ids,
    )
    s_req = {
        "challenge_id": ch_data["challenge_id"],
        "snow_id": dev_key.snow_id,
        "public_key": dev_key.public_key_b64,
        "signature": sig_b64,
        "device_id": device_id,
        "audience": "render-hub-tunnel",
    }
    if network_id:
        s_req["network_id"] = network_id
    if network_ids is not None:
        s_req["network_ids"] = network_ids
    if peer_snow_ids is not None:
        s_req["peer_snow_ids"] = peer_snow_ids
    r_sess = await session.post(f"{hub_http}/v1/hub/session", json=s_req)
    assert r_sess.status == 200, await r_sess.text()
    return await r_sess.json()


class TestV713RenderHubAndPairingRepair(unittest.IsolatedAsyncioTestCase):
    """FIX 1: Render Hub MCP group preservation, same-dev reconnect, rendezvous bridge, update_routing, presence auth, and post-pair E2E tunnel reset."""

    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, shared_secret="v713-admin-secret"))
        await self.relay.start()
        self.relay_port = int(self.relay._site._server.sockets[0].getsockname()[1])
        self.hub_http = f"http://127.0.0.1:{self.relay_port}"
        self.relay_ws = f"ws://127.0.0.1:{self.relay_port}/v1/tunnel"

        self.host_dir = self.root / "host"
        self.peer_dir = self.root / "peer"
        self.other_dir = self.root / "other"
        for d in (self.host_dir, self.peer_dir, self.other_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.host_key = load_or_create_device_key_identity(data_dir=self.host_dir)
        self.peer_key = load_or_create_device_key_identity(data_dir=self.peer_dir)
        self.other_key = load_or_create_device_key_identity(data_dir=self.other_dir)

    async def asyncTearDown(self) -> None:
        await self.relay.stop()
        self.tmp.cleanup()

    async def test_mcp_tunnel_preserves_data_groups_and_same_dev_reconnect_supersedes(self) -> None:
        net_id = "SNW-NET-1122AABB"
        host_dev_id = str(uuid.uuid4())
        peer_snow = self.peer_key.snow_id
        expected_pair_gid = pair_group_id_for_snow_ids(self.host_key.snow_id, peer_snow)

        async with aiohttp.ClientSession() as client:
            # 1. Connect data_ws with network_ids + peer_snow_ids
            data_tok = await _issue_device_hub_token(
                client,
                self.hub_http,
                self.host_key,
                host_dev_id,
                network_id=net_id,
                network_ids=[net_id],
                peer_snow_ids=[peer_snow],
            )
            ws_data = await client.ws_connect(self.relay_ws)
            await ws_data.send_json({
                "type": "hello",
                "hub_token": data_tok["token"],
                "snow_id": self.host_key.snow_id,
                "device_id": host_dev_id,
                "network_id": net_id,
                "network_ids": [net_id],
                "peer_snow_ids": [peer_snow],
                "mcp_tunnel": False,
            })
            ack_data = await ws_data.receive_json()
            self.assertTrue(ack_data["success"])
            self.assertEqual(ack_data["peer_snow_ids"], [peer_snow])

            # 2. Connect mcp_ws with NO network_ids/peer_snow_ids -> must NOT shrink data_ws groups or route metadata
            mcp_tok = await _issue_device_hub_token(client, self.hub_http, self.host_key, host_dev_id)
            ws_mcp = await client.ws_connect(self.relay_ws)
            await ws_mcp.send_json({
                "type": "hello",
                "hub_token": mcp_tok["token"],
                "snow_id": self.host_key.snow_id,
                "device_id": host_dev_id,
                "mcp_tunnel": True,
            })
            ack_mcp = await ws_mcp.receive_json()
            self.assertTrue(ack_mcp["success"])

            reg = self.relay.registry._devices[host_dev_id]
            self.assertIn(net_id, reg.group_ids)
            self.assertIn(expected_pair_gid, reg.group_ids)
            route = self.relay._snow_routes[self.host_key.snow_id]
            self.assertIn(net_id, route["group_ids"])
            self.assertIn(expected_pair_gid, route["group_ids"])
            self.assertEqual(route["network_id"], net_id)
            self.assertEqual(route["network_ids"], [net_id])
            self.assertEqual(route["peer_snow_ids"], [peer_snow])

            # 3. Same-device + same-pubkey reconnect on data_ws supersedes stale socket cleanly (code=1000)
            data_tok2 = await _issue_device_hub_token(
                client,
                self.hub_http,
                self.host_key,
                host_dev_id,
                network_id=net_id,
                network_ids=[net_id],
                peer_snow_ids=[peer_snow],
            )
            ws_data2 = await client.ws_connect(self.relay_ws)
            await ws_data2.send_json({
                "type": "hello",
                "hub_token": data_tok2["token"],
                "snow_id": self.host_key.snow_id,
                "device_id": host_dev_id,
                "network_id": net_id,
                "network_ids": [net_id],
                "peer_snow_ids": [peer_snow],
                "mcp_tunnel": False,
            })
            ack_data2 = await ws_data2.receive_json()
            self.assertTrue(ack_data2["success"])
            close_msg = await asyncio.wait_for(ws_data.receive(), timeout=3.0)
            self.assertEqual(close_msg.type, aiohttp.WSMsgType.CLOSE)
            self.assertEqual(close_msg.data, 1000)
            self.assertIn("SESSION_SUPERSEDED", str(close_msg.extra))

            # 4. Different device_id with same key without takeover MUST still be fenced with 4009
            other_tok = await _issue_device_hub_token(client, self.hub_http, self.host_key, "different-device-id")
            ws_conflict = await client.ws_connect(self.relay_ws)
            await ws_conflict.send_json({
                "type": "hello",
                "hub_token": other_tok["token"],
                "snow_id": self.host_key.snow_id,
                "device_id": "different-device-id",
                "mcp_tunnel": False,
            })
            c_msg = await asyncio.wait_for(ws_conflict.receive(), timeout=3.0)
            self.assertEqual(c_msg.type, aiohttp.WSMsgType.CLOSE)
            self.assertEqual(c_msg.data, 4009)
            await ws_conflict.close()

            # 5. /v1/presence auth: unauthenticated -> 401; wrong group -> 403; authorized -> 200
            r_unauth = await client.get(f"{self.hub_http}/v1/presence", params={"device_id": host_dev_id})
            self.assertEqual(r_unauth.status, 401)
            unrelated_tok = await _issue_device_hub_token(client, self.hub_http, self.other_key, "other-dev-id")
            r_cross = await client.get(
                f"{self.hub_http}/v1/presence",
                params={"device_id": host_dev_id},
                headers={"Authorization": f"Bearer {unrelated_tok['token']}"},
            )
            self.assertEqual(r_cross.status, 403)
            r_admin = await client.get(
                f"{self.hub_http}/v1/presence",
                params={"device_id": host_dev_id},
                headers={"Authorization": "Bearer v713-admin-secret"},
            )
            self.assertEqual(r_admin.status, 200)
            r_self = await client.get(
                f"{self.hub_http}/v1/presence",
                params={"device_id": host_dev_id},
                headers={"Authorization": f"Bearer {data_tok2['token']}"},
            )
            self.assertEqual(r_self.status, 200)

            await ws_mcp.close()
            await ws_data2.close()

    async def test_rendezvous_bridge_routing_mcp_isolation_inband_update_and_post_pair_e2e_reset(self) -> None:
        host_dev_id = str(uuid.uuid4())
        joiner_dev_id = str(uuid.uuid4())
        (self.host_dir / "tls").mkdir(parents=True, exist_ok=True)
        (self.peer_dir / "tls").mkdir(parents=True, exist_ok=True)
        host_tls = ensure_tls_certificate(
            self.host_dir / "tls" / "server.crt",
            self.host_dir / "tls" / "server.key",
        )
        joiner_tls = ensure_tls_certificate(
            self.peer_dir / "tls" / "server.crt",
            self.peer_dir / "tls" / "server.key",
        )

        host_db = DatabaseManager(self.host_dir / "host.db")
        host_cfg = CoreConfig(
            bind_host="127.0.0.1",
            port=_free_port(),
            ipc_port=_free_port(),
            transfer_port=_free_port(),
            transfer_root=str(self.host_dir / "transfers"),
            tls_enabled=False,
            discovery_enabled=False,
        )
        host_ident = DeviceIdentity(host_dev_id, "HostPC", "2026-01-01T00:00:00Z")
        host_core = SnowCoreServer(
            config=host_cfg,
            db_manager=host_db,
            device_identity=host_ident,
        )
        host_core.relay_enabled = True
        host_core.relay_url = self.relay_ws

        async with aiohttp.ClientSession() as http:
            # 1. Host connects data_ws + mcp_ws (no shared group with joiner yet)
            host_tok_init = await _issue_device_hub_token(
                http, self.hub_http, self.host_key, host_dev_id, peer_snow_ids=[]
            )
            host_rc = RelayTunnelClient(
                relay_url=self.relay_ws,
                device_id=host_dev_id,
                group_id=f"dev_{self.host_key.snow_id}",
                ticket="",
                cert_path=str(host_tls.cert_path),
                key_path=str(host_tls.key_path),
                hub_token=host_tok_init["token"],
                snow_id=self.host_key.snow_id,
            )
            host_rc.request_dispatcher = host_core._handle_incoming_relay_request
            host_core.relay_client = host_rc
            self.assertTrue(await host_rc.connect())

            # Also connect an MCP-only peer (other_dev_id) and confirm relay_frame never routes to mcp_ws
            other_dev_id = str(uuid.uuid4())
            probe_dev_id = str(uuid.uuid4())
            probe_key = load_or_create_device_key_identity(data_dir=self.host_dir / "probe_key")
            other_tok = await _issue_device_hub_token(
                http,
                self.hub_http,
                self.other_key,
                other_dev_id,
                peer_snow_ids=[self.host_key.snow_id, probe_key.snow_id],
            )
            ws_other_mcp = await http.ws_connect(self.relay_ws)
            await ws_other_mcp.send_json({
                "type": "hello",
                "hub_token": other_tok["token"],
                "snow_id": self.other_key.snow_id,
                "device_id": other_dev_id,
                "peer_snow_ids": [self.host_key.snow_id, probe_key.snow_id],
                "mcp_tunnel": True,
            })
            self.assertTrue((await ws_other_mcp.receive_json())["success"])
            # Unpaired host -> Cross-group routing denied; same-pair probe -> MCP-only isolation
            cross_ws, cross_err = self.relay._lookup_relay_target_ws(host_dev_id, other_dev_id)
            self.assertIsNone(cross_ws)
            self.assertIn("Cross-group routing denied", cross_err or "")

            probe_tok = await _issue_device_hub_token(
                http,
                self.hub_http,
                probe_key,
                probe_dev_id,
                peer_snow_ids=[self.other_key.snow_id],
            )
            ws_probe = await http.ws_connect(self.relay_ws)
            await ws_probe.send_json({
                "type": "hello",
                "hub_token": probe_tok["token"],
                "snow_id": probe_key.snow_id,
                "device_id": probe_dev_id,
                "peer_snow_ids": [self.other_key.snow_id],
                "mcp_tunnel": False,
            })
            self.assertTrue((await ws_probe.receive_json())["success"])
            mcp_only_ws, mcp_only_err = self.relay._lookup_relay_target_ws(probe_dev_id, other_dev_id)
            self.assertIsNone(mcp_only_ws)
            self.assertIn("only has MCP tunnel", mcp_only_err or "")
            await ws_probe.close()

            # 2. Joiner ALREADY has an active persistent data_ws before opening bootstrap socket!
            joiner_persist_tok = await _issue_device_hub_token(
                http, self.hub_http, self.peer_key, joiner_dev_id
            )
            ws_joiner_persist = await http.ws_connect(self.relay_ws)
            await ws_joiner_persist.send_json({
                "type": "hello",
                "hub_token": joiner_persist_tok["token"],
                "snow_id": self.peer_key.snow_id,
                "device_id": joiner_dev_id,
                "mcp_tunnel": False,
            })
            self.assertTrue((await ws_joiner_persist.receive_json())["success"])
            persist_reg_ws = self.relay.registry._devices[joiner_dev_id].ws_session

            # 3. Host opens PIN rendezvous; joiner redeems bootstrap_token and pairs via _rendezvous_bridges
            pin = host_core.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
            with patch.object(host_core, "_load_instance_device_key", return_value=self.host_key):
                with patch.dict(os.environ, {"SNOW_DEFAULT_HUB_URL": self.hub_http, "SNOW_ALLOW_DEV_HUB_HTTP": "1"}):
                    rdv_id = await host_core.open_rendezvous_for_pairing(pin=pin, await_sync=True)
            self.assertTrue(rdv_id)

            r_join = await http.post(
                f"{self.hub_http}/v1/rendezvous/join",
                json={"snow_id": self.host_key.snow_id, "pin": pin, "client_device_id": joiner_dev_id},
            )
            self.assertEqual(r_join.status, 200)
            join_data = await r_join.json()

            bs_client = RelayTunnelClient(
                relay_url=self.relay_ws,
                device_id=joiner_dev_id,
                group_id=f"dev_{self.host_key.snow_id}",
                ticket="",
                cert_path=str(joiner_tls.cert_path),
                key_path=str(joiner_tls.key_path),
                bootstrap_token=join_data["bootstrap_token"],
            )
            bs_client.set_peer_pinned_fingerprint(host_dev_id, host_tls.fingerprint_sha256)
            self.assertTrue(await bs_client.connect())
            # Joiner's persistent registration MUST remain intact!
            self.assertIs(self.relay.registry._devices[joiner_dev_id].ws_session, persist_reg_ws)

            with patch.object(host_core, "_load_instance_device_key", return_value=self.host_key):
                with patch.object(host_core, "_trigger_relay_resync_safe", new_callable=AsyncMock):
                    self.assertTrue(await bs_client.initiate_e2e_tunnel(host_dev_id, timeout=5.0))
                    await bs_client.send_message(
                        host_dev_id,
                        SnowMessage.create_request(
                            "pair_request",
                            {
                                "device_id": joiner_dev_id,
                                "device_name": "Joiner Phone",
                                "pin": pin,
                                "snow_id": self.peer_key.snow_id,
                                "cert_fingerprint": joiner_tls.fingerprint_sha256,
                            },
                        ),
                    )
                    pair_resp = await bs_client.receive_message(host_dev_id, timeout=5.0)
            self.assertIsNotNone(pair_resp)
            self.assertEqual(pair_resp.payload.get("status"), "success")
            self.assertEqual(host_db.get_setting(f"device_snow_id:{joiner_dev_id}"), self.peer_key.snow_id)
            self.assertEqual(host_rc._pinned_fingerprints.get(joiner_dev_id), joiner_tls.fingerprint_sha256)

            # Give host _dispatch_incoming_request a tick to close ephemeral bootstrap tunnel
            await asyncio.sleep(0.05)
            self.assertNotIn(joiner_dev_id, host_rc._tunnels)
            await bs_client.disconnect()

            # Persistent registration MUST STILL be untouched after bootstrap close!
            self.assertIs(self.relay.registry._devices[joiner_dev_id].ws_session, persist_reg_ws)
            await ws_joiner_persist.close()

            # 4. In-band update_routing: reject spoofed peer_snow_ids, accept valid signed update
            self.assertTrue(host_rc.needs_routing_refresh([], [self.peer_key.snow_id]))
            bad_upd = await host_rc.update_routing(host_tok_init["token"], [], [self.other_key.snow_id])
            self.assertFalse(bad_upd)

            fresh_host_tok = await _issue_device_hub_token(
                http,
                self.hub_http,
                self.host_key,
                host_dev_id,
                peer_snow_ids=[self.peer_key.snow_id],
            )
            ok_upd = await host_rc.update_routing(fresh_host_tok["token"], [], [self.peer_key.snow_id])
            self.assertTrue(ok_upd)
            self.assertFalse(host_rc.needs_routing_refresh([], [self.peer_key.snow_id]))
            expected_pair = pair_group_id_for_snow_ids(self.host_key.snow_id, self.peer_key.snow_id)
            self.assertIn(expected_pair, self.relay.registry._devices[host_dev_id].group_ids)

            # 5. Peer connects persistent authenticated RelayTunnelClient and completes a fresh pinned E2E tunnel
            peer_tok = await _issue_device_hub_token(
                http,
                self.hub_http,
                self.peer_key,
                joiner_dev_id,
                peer_snow_ids=[self.host_key.snow_id],
            )
            peer_rc = RelayTunnelClient(
                relay_url=self.relay_ws,
                device_id=joiner_dev_id,
                group_id=f"dev_{self.peer_key.snow_id}",
                ticket="",
                cert_path=str(joiner_tls.cert_path),
                key_path=str(joiner_tls.key_path),
                hub_token=peer_tok["token"],
                snow_id=self.peer_key.snow_id,
                peer_snow_ids=[self.host_key.snow_id],
            )
            peer_rc.set_peer_pinned_fingerprint(host_dev_id, host_tls.fingerprint_sha256)
            self.assertTrue(await peer_rc.connect())
            self.assertTrue(await peer_rc.initiate_e2e_tunnel(host_dev_id, timeout=5.0))
            await peer_rc.send_message(host_dev_id, SnowMessage.create_request("ping", {}))
            pong_resp = await peer_rc.receive_message(host_dev_id, timeout=5.0)
            self.assertIsNotNone(pong_resp)
            self.assertEqual(pong_resp.payload.get("action"), "pong")

            # Also verify stale TLS ClientHello reset when peer reconnects without host knowing
            await peer_rc.close_tunnel(host_dev_id, preserve_pin=True)
            self.assertTrue(await peer_rc.initiate_e2e_tunnel(host_dev_id, timeout=5.0))

            await peer_rc.disconnect()
            await ws_other_mcp.close()
            await host_rc.disconnect()

    async def test_acquire_hub_session_retries_transient_503(self) -> None:
        dev_db = DatabaseManager(self.host_dir / "retry.db")
        cfg = CoreConfig(
            bind_host="127.0.0.1",
            port=_free_port(),
            ipc_port=_free_port(),
            transfer_port=_free_port(),
            transfer_root=str(self.host_dir / "tx"),
            tls_enabled=False,
            discovery_enabled=False,
        )
        core = SnowCoreServer(
            config=cfg,
            db_manager=dev_db,
            device_identity=DeviceIdentity(str(uuid.uuid4()), "RetryPC", "2026-01-01T00:00:00Z"),
        )
        calls = {"challenge": 0}

        async def _flaky_challenge(req):
            calls["challenge"] += 1
            if calls["challenge"] == 1:
                return aiohttp.web.json_response({"error": "cold start"}, status=503)
            return await self.relay.handle_hub_challenge(req)

        async def _forward_session(req):
            return await self.relay.handle_hub_session(req)

        proxy_app = aiohttp.web.Application()
        proxy_app.router.add_post("/v1/hub/challenge", _flaky_challenge)
        proxy_app.router.add_post("/v1/hub/session", _forward_session)
        proxy_runner = aiohttp.web.AppRunner(proxy_app)
        await proxy_runner.setup()
        proxy_site = aiohttp.web.TCPSite(proxy_runner, "127.0.0.1", 0)
        await proxy_site.start()
        proxy_port = int(proxy_site._server.sockets[0].getsockname()[1])
        try:
            with patch.object(core, "_load_instance_device_key", return_value=self.host_key):
                ok, tok, _, err = await core._acquire_relay_hub_session(f"http://127.0.0.1:{proxy_port}", timeout=8.0)
        finally:
            await proxy_runner.cleanup()
        self.assertTrue(ok, err)
        self.assertTrue(tok.startswith("shs1_"))
        self.assertEqual(calls["challenge"], 2)


class TestV713OAuthAndClaudeMcpParity(unittest.IsolatedAsyncioTestCase):
    """FIX 2: End-to-end Claude Mobile OAuth 2.1 + RFC 9728 path-inserted well-known + Basic auth + MCP tools/call over Render Hub."""

    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = DatabaseManager(self.root / "mcp.db")
        self.dev_key = load_or_create_device_key_identity(data_dir=self.root)
        self.ipc_secret = "v713-ipc-owner-secret"

        self.bridge = SnowMcpBridge(is_owner_channel=False)
        self.bridge._get_secret = lambda: self.ipc_secret
        self.bridge.capability_engine = MagicMock()
        self.bridge.capability_engine.db_manager = self.db
        self.bridge.list_devices = AsyncMock(return_value={"success": True, "devices": [{"device_id": "dev-1"}]})
        self.bridge.windows_system_info = AsyncMock(return_value={"success": True, "data": {"hostname": "SNOW-WIN"}})

        self.gateway = RemoteMcpGateway(host="127.0.0.1", port=0, bridge=self.bridge)
        self.gw_runner = aiohttp.web.AppRunner(self.gateway.app)
        await self.gw_runner.setup()
        self.gw_site = aiohttp.web.TCPSite(self.gw_runner, "127.0.0.1", 0)
        await self.gw_site.start()
        self.gw_port = int(self.gw_site._server.sockets[0].getsockname()[1])

        self.relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, shared_secret="relay-secret"))
        await self.relay.start()
        self.relay_port = int(self.relay._site._server.sockets[0].getsockname()[1])
        self.hub_http = f"http://127.0.0.1:{self.relay_port}"
        self.relay_ws = f"ws://127.0.0.1:{self.relay_port}/v1/tunnel"

        self.forwarder = RelayMcpForwarder(
            relay_ws_url=self.relay_ws,
            snow_id=self.dev_key.snow_id,
            local_gateway_url=f"http://127.0.0.1:{self.gw_port}",
            device_key_identity=self.dev_key,
            hub_http_url=self.hub_http,
            device_id=str(uuid.uuid4()),
        )
        ok_fwd, err_fwd = await self.forwarder.start()
        self.assertTrue(ok_fwd, err_fwd)

    async def asyncTearDown(self) -> None:
        await self.forwarder.stop()
        await self.relay.stop()
        await self.gw_runner.cleanup()
        self.tmp.cleanup()

    async def test_claude_mobile_oauth_and_mcp_e2e_via_render_hub(self) -> None:
        sid = self.dev_key.snow_id
        async with aiohttp.ClientSession() as http:
            # 1. Path-inserted RFC 9728 discovery + HEAD + OPTIONS + X-Forwarded-Prefix
            r_wk = await http.get(f"{self.hub_http}/.well-known/oauth-protected-resource/u/{sid}/mcp")
            self.assertEqual(r_wk.status, 200)
            wk_json = await r_wk.json()
            self.assertEqual(wk_json["resource"], f"{self.hub_http}/u/{sid}/mcp")
            self.assertEqual(wk_json["authorization_servers"], [f"{self.hub_http}/u/{sid}"])

            r_head = await http.head(f"{self.hub_http}/.well-known/oauth-authorization-server/u/{sid}")
            self.assertEqual(r_head.status, 200)

            r_as = await http.get(f"{self.hub_http}/.well-known/oauth-authorization-server/u/{sid}")
            self.assertEqual(r_as.status, 200)
            as_json = await r_as.json()
            self.assertEqual(as_json["issuer"], f"{self.hub_http}/u/{sid}")
            self.assertEqual(as_json["token_endpoint"], f"{self.hub_http}/u/{sid}/oauth/token")
            self.assertIn("client_secret_basic", as_json["token_endpoint_auth_methods_supported"])

            r_opt = await http.options(f"{self.hub_http}/u/{sid}/mcp")
            self.assertEqual(r_opt.status, 204)
            self.assertEqual(r_opt.headers.get("Access-Control-Allow-Origin"), "*")
            self.assertIn("POST", r_opt.headers.get("Allow", ""))

            # 2. Proxied GET /mcp returns immediate 405 with Allow + CORS headers
            r_get_mcp = await http.get(f"{self.hub_http}/u/{sid}/mcp")
            self.assertEqual(r_get_mcp.status, 405)
            self.assertEqual(r_get_mcp.headers.get("Allow"), "POST, DELETE, OPTIONS")
            self.assertEqual(r_get_mcp.headers.get("Access-Control-Allow-Origin"), "*")

            # 3. Redirect URI & scope security validation
            for bad_uri in (
                "javascript:alert(1)",
                "file:///etc/passwd",
                "intent://scan/#Intent;end",
                "https://claude.ai/*",
                "https://claude.ai/cb#frag",
                "http://evil.example.com/cb",
                "https://169.254.169.254/latest",
            ):
                r_bad = await http.post(
                    f"{self.hub_http}/u/{sid}/oauth/register",
                    json={"client_name": "Bad", "redirect_uris": [bad_uri]},
                )
                self.assertEqual(r_bad.status, 400, f"Expected 400 for {bad_uri}")

            # 4. Register client with custom mobile scheme + client_secret_basic + Claude scopes
            r_reg = await http.post(
                f"{self.hub_http}/u/{sid}/oauth/register",
                json={
                    "client_name": "Claude Mobile",
                    "redirect_uris": ["claude://oauth/callback", "com.anthropic.claude://cb"],
                    "scope": "openid profile email offline_access claudeai mcp:tools",
                    "token_endpoint_auth_method": "client_secret_basic",
                },
            )
            self.assertEqual(r_reg.status, 201)
            reg_data = await r_reg.json()
            self.assertEqual(reg_data["token_endpoint_auth_method"], "client_secret_basic")
            client_id = reg_data["client_id"]
            client_secret = reg_data["client_secret"]

            # 5. Authorize with PKCE S256
            code_verifier = "claude_mobile_pkce_verifier_0123456789abcdefghijklmnopqrstuvwxyz"
            challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
            r_auth = await http.post(
                f"{self.hub_http}/u/{sid}/oauth/authorize",
                json={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": "claude://oauth/callback",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "openid offline_access claudeai",
                    "decision": "approve",
                    "ipc_secret": self.ipc_secret,
                },
                allow_redirects=False,
            )
            self.assertEqual(r_auth.status, 302)
            loc = r_auth.headers["Location"]
            self.assertTrue(loc.startswith("claude://oauth/callback?code="))
            auth_code = loc.split("code=", 1)[1].split("&", 1)[0]

            # 6. Exchange code using Authorization: Basic (RFC 6749 §2.3.1)
            basic_b64 = base64.b64encode(f"{client_id}:{client_secret}".encode("utf-8")).decode("ascii")
            r_tok = await http.post(
                f"{self.hub_http}/u/{sid}/oauth/token",
                headers={"Authorization": f"Basic {basic_b64}"},
                data={
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": "claude://oauth/callback",
                    "code_verifier": code_verifier,
                },
            )
            self.assertEqual(r_tok.status, 200, await r_tok.text())
            tok_json = await r_tok.json()
            access_token = tok_json["access_token"]

            # 7. Unauthenticated POST /mcp carries prefix-aware resource_metadata
            r_401 = await http.post(f"{self.hub_http}/u/{sid}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            self.assertEqual(r_401.status, 401)
            self.assertIn(f"{self.hub_http}/u/{sid}/.well-known/oauth-protected-resource", r_401.headers.get("WWW-Authenticate", ""))

            # 8. Full initialize -> tools/list -> tools/call over Render Hub
            mcp_hdrs = {"Authorization": f"Bearer {access_token}"}
            r_init = await http.post(
                f"{self.hub_http}/u/{sid}/mcp",
                headers=mcp_hdrs,
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            )
            self.assertEqual(r_init.status, 200)
            sess_id = r_init.headers.get("Mcp-Session-Id")
            self.assertTrue(sess_id)
            mcp_hdrs["Mcp-Session-Id"] = sess_id

            r_list = await http.post(
                f"{self.hub_http}/u/{sid}/mcp",
                headers=mcp_hdrs,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            )
            self.assertEqual(r_list.status, 200)
            tools = (await r_list.json())["result"]["tools"]
            self.assertGreaterEqual(len(tools), 50)

            r_call = await http.post(
                f"{self.hub_http}/u/{sid}/mcp",
                headers=mcp_hdrs,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "snow_windows_system_info", "arguments": {}},
                },
            )
            self.assertEqual(r_call.status, 200)
            call_json = await r_call.json()
            self.assertIn("SNOW-WIN", json.dumps(call_json))


class TestV713ClipboardTransportUsbTransferAndScreen(unittest.IsolatedAsyncioTestCase):
    """FIX 3, FIX 4, FIX 5: clipboard_push, bilateral transport_mode_sync, track-devices USB, 256 KiB transfer, screen viewer/re-encode/STREAM_AVAILABLE."""

    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = DatabaseManager(self.root / "core.db")
        self.phone_id = str(uuid.uuid4())
        self.phone_token = "phone-secret-token"
        self.db.insert_paired_device(
            device_id=self.phone_id,
            device_name="Pixel Phone",
            auth_token_hash=hash_token(self.phone_token),
            trust_tier="owner",
            platform="android",
        )

    async def asyncTearDown(self) -> None:
        self.tmp.cleanup()

    async def test_clipboard_push_alias_dedup_and_5tier_wss_and_relay(self) -> None:
        cfg = CoreConfig(
            bind_host="127.0.0.1",
            port=_free_port(),
            ipc_port=_free_port(),
            transfer_port=_free_port(),
            transfer_root=str(self.root / "tx"),
            tls_enabled=False,
            discovery_enabled=False,
        )
        core = SnowCoreServer(
            config=cfg,
            db_manager=self.db,
            device_identity=DeviceIdentity(str(uuid.uuid4()), "WinHost", "2026-01-01T00:00:00Z"),
        )
        set_calls: list[str] = []

        def _fake_set_clipboard_sync(text: str):
            set_calls.append(text)
            return {"success": True, "status": "SUCCESS", "length": len(text)}

        core.windows_clipboard.set_clipboard_sync = _fake_set_clipboard_sync

        # 1. Denied under files_only & not_allowed
        for blocked_prof in ("files_only", "not_allowed"):
            self.db.set_setting(f"device_profile:{self.phone_id}", blocked_prof)
            allowed, _ = is_inbound_capability_allowed_by_profile(self.db, self.phone_id, "clipboard_push")
            self.assertFalse(allowed)
            denied_resp = await core._handle_incoming_relay_request(
                self.phone_id,
                SnowMessage.create_request("clipboard_push", {"text": "blocked"}),
            )
            self.assertEqual(denied_resp.type, MessageType.ERROR)

        # 2. Allowed under clipboard_only over Relay + dedup by (origin_device_id, event_id)
        self.db.set_setting(f"device_profile:{self.phone_id}", "clipboard_only")
        r1 = await core._handle_incoming_relay_request(
            self.phone_id,
            SnowMessage.create_request(
                "clipboard_push",
                {"text": "hello-pass1", "origin_device_id": self.phone_id, "event_id": "evt-abc-1"},
            ),
        )
        self.assertEqual(r1.type, MessageType.RESPONSE)
        self.assertEqual(r1.payload["status"], "success")
        self.assertEqual(set_calls, ["hello-pass1"])

        # Duplicate event_id over direct WSS must deduplicate cleanly without re-writing
        sent_wss: list[dict] = []
        fake_ws = MagicMock()
        fake_ws.send = AsyncMock(side_effect=lambda txt: sent_wss.append(json.loads(txt)))
        fake_client = MagicMock(connection_id="conn-1", remote_address=("127.0.0.1", 1234), websocket=fake_ws)
        sess = core.ws_server.session_manager.create_session(self.phone_id, "conn-1", "owner")
        await core.ws_server._dispatch_authenticated_request(
            fake_client,
            SnowMessage.create_request(
                "clipboard_push",
                {"text": "hello-pass1", "origin_device_id": self.phone_id, "event_id": "evt-abc-1"},
            ),
            "clipboard_push",
            {"text": "hello-pass1", "origin_device_id": self.phone_id, "event_id": "evt-abc-1"},
            sess,
        )
        self.assertTrue(sent_wss[-1]["payload"]["data"]["deduplicated"])
        self.assertEqual(set_calls, ["hello-pass1"])

    async def test_bilateral_transport_mode_sync_and_5_public_modes(self) -> None:
        self.assertEqual(PUBLIC_TRANSPORT_MODES, ("auto", "usb", "hotspot", "wifi", "remote"))
        self.assertEqual(to_public_transport_mode("wifi_lan"), "wifi")
        self.assertEqual(to_public_transport_mode("remote_relay"), "remote")
        self.assertEqual(normalize_transport_mode("wifi"), "wifi_lan")
        self.assertEqual(normalize_transport_mode("remote"), "remote_relay")

        node_reg = NodeRegistry(db_manager=self.db)
        node_reg.register_node(
            DeviceNode(
                device_id=self.phone_id,
                device_name="Pixel Phone",
                platform="android",
                host="192.168.1.50",
                wss_port=8765,
                transport="wifi_lan",
                is_paired=True,
                reachability_state=ReachabilityState.CONNECTED_SESSION,
            )
        )
        ws_srv = SnowWebSocketServer(
            config=CoreConfig(bind_host="127.0.0.1", port=_free_port(), transfer_root=str(self.root / "tx"), tls_enabled=False),
            device_identity=DeviceIdentity(str(uuid.uuid4()), "WinHost", "2026-01-01T00:00:00Z"),
            db_manager=self.db,
            node_registry=node_reg,
        )
        router = SessionRouter(node_registry=node_reg, ws_server=ws_srv, db_manager=self.db)
        ws_srv.session_router = router
        ws_srv._is_running = True

        # Active inbound WSS session on Wi-Fi LAN
        outbound_pushed: list[tuple[str, dict]] = []

        async def _fake_send_req(conn_id: str, action: str, payload: dict, timeout: float = 2.0):
            outbound_pushed.append((action, payload))
            return SnowMessage.create_response(correlation_id="c1", payload={"status": "success"})

        ws_srv.send_request = _fake_send_req
        fake_conn = MagicMock(connection_id="conn-wifi", is_active=True)
        ws_srv.connection_manager._connections["conn-wifi"] = fake_conn
        sess = ws_srv.session_manager.create_session(self.phone_id, "conn-wifi", "owner")

        router.mark_route_verified(self.phone_id, TransportType.WIFI_LAN, host="192.168.1.50", is_active=True)
        router.mark_route_verified(self.phone_id, TransportType.HOTSPOT, host="192.168.43.5", is_active=False)

        # 1. PC switches mode to hotspot -> pushes transport_mode_sync with public mode
        res = await router.set_manual_transport_mode(self.phone_id, "hotspot", allow_probe=False)
        self.assertTrue(res["success"])
        self.assertEqual(res["public_mode"], "hotspot")
        self.assertEqual(outbound_pushed[-1][0], "transport_mode_sync")
        self.assertEqual(outbound_pushed[-1][1]["mode"], "hotspot")

        # 2. Inbound transport_mode_sync to "remote" MUST fail closed when E2E relay is unverified
        peer_replies: list[dict] = []
        peer_ws = MagicMock()
        peer_ws.send = AsyncMock(side_effect=lambda t: peer_replies.append(json.loads(t)))
        peer_client = MagicMock(connection_id="conn-wifi", remote_address=("192.168.1.50", 9000), websocket=peer_ws)

        await ws_srv._dispatch_authenticated_request(
            peer_client,
            SnowMessage.create_request("transport_mode_sync", {"mode": "remote"}),
            "transport_mode_sync",
            {"mode": "remote"},
            sess,
        )
        self.assertEqual(peer_replies[-1]["type"], "error")
        self.assertEqual(self.db.get_setting(f"device_transport_override:{self.phone_id}"), "hotspot")

        # 3. With verified E2E relay tunnel, inbound transport_mode_sync to "remote" succeeds and persists
        fake_rc = MagicMock()
        fake_rc._is_connected = True
        fake_rc._tunnels = {self.phone_id: MagicMock(handshake_done=True)}
        router.relay_enabled = True
        router.relay_client = fake_rc

        await ws_srv._dispatch_authenticated_request(
            peer_client,
            SnowMessage.create_request("transport_mode_sync", {"mode": "remote"}),
            "transport_mode_sync",
            {"mode": "remote"},
            sess,
        )
        self.assertEqual(peer_replies[-1]["type"], "response")
        self.assertEqual(peer_replies[-1]["payload"]["data"]["mode"], "remote")
        self.assertEqual(self.db.get_setting(f"device_transport_override:{self.phone_id}"), "remote_relay")

    async def test_usb_watcher_track_devices_subsecond_attach_detach(self) -> None:
        state_file = self.root / "adb_state.txt"
        state_file.write_text("", encoding="utf-8")
        shim_py = self.root / "fake_adb.py"
        shim_py.write_text(
            f"""
import sys, time
from pathlib import Path
state_p = Path({repr(str(state_file))})
if len(sys.argv) > 1 and sys.argv[1] == "track-devices":
    last = None
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        try:
            cur = state_p.read_text(encoding="utf-8").strip()
        except OSError:
            time.sleep(0.03)
            continue
        if cur == "__EXIT__":
            break
        if cur != last:
            last = cur
            payload = (cur + "\\n").encode("utf-8") if cur else b""
            try:
                sys.stdout.buffer.write(f"{{len(payload):04x}}".encode("ascii"))
                if payload:
                    sys.stdout.buffer.write(payload)
                sys.stdout.buffer.flush()
            except OSError:
                break
        time.sleep(0.03)
""",
            encoding="utf-8",
        )
        if sys.platform == "win32":
            shim_bin = self.root / "adb_shim.cmd"
            shim_bin.write_text(f'@echo off\r\n"{sys.executable}" "{shim_py}" %*\r\n', encoding="utf-8")
        else:
            shim_bin = self.root / "adb_shim.sh"
            shim_bin.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{shim_py}" "$@"\n', encoding="utf-8")
            shim_bin.chmod(0o755)

        attached: list[str] = []
        detached: list[str] = []
        poll_events: list[str] = []

        watcher = UsbWatcher(
            port=8765,
            poll_interval=10.0,  # long poll interval proves attach/detach came from track-devices!
            adb_bin=shim_bin,
            on_usb_attached=lambda s, _snap: attached.append(s),
            on_usb_detached=lambda s: detached.append(s),
        )

        def _fake_adb_list(_bin=None):
            txt = state_file.read_text(encoding="utf-8").strip()
            poll_events.append(txt)
            if not txt:
                return []
            serial, status = txt.split("\t", 1)
            return [{"serial": serial, "status": status, "model": "Pixel"}]

        with patch("snow.core.usb.get_connected_adb_devices", side_effect=_fake_adb_list), \
             patch("snow.core.usb.get_usb_status", return_value={"reverse_active": True}), \
             patch("snow.core.usb.setup_usb_forward", return_value=(True, "ok", ["tcp:8769"])), \
             patch("snow.core.usb.remove_usb_forward", return_value=(True, "ok")):
            await watcher.start()
            try:
                await asyncio.sleep(0.15)
                t0 = time.monotonic()
                state_file.write_text("SER-SUBSEC-1\tdevice", encoding="utf-8")
                for _ in range(40):
                    if "SER-SUBSEC-1" in attached:
                        break
                    await asyncio.sleep(0.05)
                attach_elapsed = time.monotonic() - t0
                self.assertIn("SER-SUBSEC-1", attached)
                self.assertLess(attach_elapsed, 1.5)

                t1 = time.monotonic()
                state_file.write_text("", encoding="utf-8")
                for _ in range(40):
                    if "SER-SUBSEC-1" in detached:
                        break
                    await asyncio.sleep(0.05)
                detach_elapsed = time.monotonic() - t1
                self.assertIn("SER-SUBSEC-1", detached)
                self.assertLess(detach_elapsed, 1.5)
            finally:
                try:
                    state_file.write_text("__EXIT__", encoding="utf-8")
                except OSError:
                    pass
                await watcher.stop()
                await asyncio.sleep(0.08)

    async def test_256kib_loopback_transfer_throughput_and_range_resume(self) -> None:
        self.assertEqual(CHUNK_SIZE, 256 * 1024)
        tx_dir = self.root / "tx_root"
        storage = TransferStorageManager(root_dir=tx_dir)
        tm = TransferManager()
        cfg = CoreConfig(bind_host="127.0.0.1", port=_free_port(), transfer_port=0, transfer_root=str(tx_dir), tls_enabled=False)
        srv = SnowHttpTransferServer(config=cfg, db_manager=self.db, transfer_manager=tm, storage_manager=storage)
        await srv.start()
        base_url = f"http://127.0.0.1:{srv.bound_port}"
        try:
            payload = os.urandom(4 * 1024 * 1024)  # 4 MiB benchmark payload
            sha = hashlib.sha256(payload).hexdigest()
            tx_id = uuid.uuid4().hex
            tm.create_transfer(
                device_id=self.phone_id,
                file_name="bench_4mb.bin",
                file_size=len(payload),
                sha256=sha,
                direction=TransferDirection.UPLOAD,
                transfer_id=tx_id,
            )
            hdrs = {"Authorization": f"Bearer {self.phone_token}", "X-Snow-Device-Id": self.phone_id}
            async with aiohttp.ClientSession() as http:
                t_up = time.monotonic()
                mid = 1024 * 1024
                r1 = await http.post(
                    f"{base_url}/api/v1/transfers/upload/{tx_id}",
                    headers={**hdrs, "Content-Range": f"bytes 0-{mid - 1}/{len(payload)}"},
                    data=payload[:mid],
                )
                self.assertEqual(r1.status, 206)
                r2 = await http.post(
                    f"{base_url}/api/v1/transfers/upload/{tx_id}",
                    headers={**hdrs, "Content-Range": f"bytes {mid}-{len(payload) - 1}/{len(payload)}"},
                    data=payload[mid:],
                )
                self.assertEqual(r2.status, 200)
                up_mbps = (len(payload) / (1024 * 1024)) / max(1e-4, time.monotonic() - t_up)

                dl_id = uuid.uuid4().hex
                tm.create_transfer(
                    device_id=self.phone_id,
                    file_name="bench_4mb.bin",
                    file_size=len(payload),
                    sha256=sha,
                    direction=TransferDirection.DOWNLOAD,
                    transfer_id=dl_id,
                    file_path=str(tx_dir / "bench_4mb.bin"),
                )
                t_dl = time.monotonic()
                r_dl = await http.get(f"{base_url}/api/v1/transfers/download/{dl_id}", headers=hdrs)
                self.assertEqual(r_dl.status, 200)
                dl_bytes = await r_dl.read()
                dl_mbps = (len(dl_bytes) / (1024 * 1024)) / max(1e-4, time.monotonic() - t_dl)
                self.assertEqual(hashlib.sha256(dl_bytes).hexdigest(), sha)
                logger.info("Loopback 256 KiB transfer benchmark: upload=%.1f MB/s download=%.1f MB/s", up_mbps, dl_mbps)
        finally:
            await srv.stop()

    async def test_screen_viewer_proxy_oversized_relay_reencode_and_stream_available(self) -> None:
        cfg = CoreConfig(
            bind_host="127.0.0.1",
            port=_free_port(),
            ipc_port=_free_port(),
            transfer_port=0,
            transfer_root=str(self.root / "screen_tx"),
            tls_enabled=False,
            discovery_enabled=False,
        )
        core = SnowCoreServer(
            config=cfg,
            db_manager=self.db,
            device_identity=DeviceIdentity(str(uuid.uuid4()), "ScreenHost", "2026-01-01T00:00:00Z"),
        )
        # 1. local_dashboard_proxy is authorized in both Core and WindowsScreenStreamManager
        mgr = core._ensure_screen_stream_manager()
        self.assertTrue(mgr.is_target_authorized("local_dashboard_proxy"))
        mgr.target_device_ids = [self.phone_id]
        self.assertTrue(mgr.add_viewer("local_dashboard_proxy"))

        # 2. Oversized JPEG (> 524288 bytes) is re-encoded via Pillow instead of dropped
        big_img = Image.effect_noise((1920, 1080), 90).convert("RGB")
        buf = io.BytesIO()
        big_img.save(buf, format="JPEG", quality=98)
        big_jpeg = buf.getvalue()
        self.assertGreater(len(big_jpeg), 524288)

        sent_frames: list[tuple[str, dict, bytes]] = []
        fake_rc = MagicMock()
        fake_rc._is_connected = True
        fake_rc._tunnels = {self.phone_id: MagicMock(handshake_done=True)}

        async def _capture_frame(tid: str, meta: dict, frame_bytes: bytes):
            sent_frames.append((tid, meta, frame_bytes))

        fake_rc.send_screen_frame = _capture_frame
        core.relay_enabled = True
        core.relay_client = fake_rc

        await core._on_pc_screen_frame_ready(
            {"target_device_ids": [self.phone_id], "fps": 12.0, "session_id": "s1"},
            big_jpeg,
        )
        self.assertEqual(len(sent_frames), 1)
        self.assertLessEqual(len(sent_frames[0][2]), 524288)
        self.assertGreater(len(sent_frames[0][2]), 0)

        # 3. HTTP screen frame ingest emits STREAM_AVAILABLE to subscribed WSS peer
        events_sent: list[dict] = []
        peer_ws = MagicMock()
        peer_ws.state = 1
        peer_ws.send = AsyncMock(side_effect=lambda txt: events_sent.append(json.loads(txt)))
        core.ws_server.connection_manager._connections["c-screen"] = MagicMock(
            connection_id="c-screen", websocket=peer_ws
        )
        core.ws_server.session_manager.create_session(self.phone_id, "c-screen", "owner")

        http_srv = SnowHttpTransferServer(
            config=cfg,
            db_manager=self.db,
            transfer_manager=TransferManager(),
            storage_manager=TransferStorageManager(root_dir=self.root / "screen_tx"),
            on_screen_frame_ingested=core._on_http_screen_frame_ingested,
        )
        SnowHttpTransferServer._screen_sessions.clear()
        await http_srv.start()
        try:
            small_buf = io.BytesIO()
            Image.new("RGB", (64, 64), color=(10, 120, 220)).save(small_buf, format="JPEG", quality=75)
            async with aiohttp.ClientSession() as http:
                r_frame = await http.post(
                    f"http://127.0.0.1:{http_srv.bound_port}/api/v1/screen/frame",
                    headers={
                        "Authorization": f"Bearer {self.phone_token}",
                        "X-Snow-Device-Id": self.phone_id,
                        "Content-Type": "image/jpeg",
                        "X-Snow-Sender-Id": self.phone_id,
                        "X-Snow-Session-Id": "android-stream-1",
                        "X-Snow-Frame-Width": "64",
                        "X-Snow-Frame-Height": "64",
                    },
                    data=small_buf.getvalue(),
                )
                self.assertEqual(r_frame.status, 200)
            stream_evts = [
                e for e in events_sent
                if (e.get("payload") or {}).get("action") == "screen_stream_event"
                and (e.get("payload") or {}).get("data", {}).get("event_type") == "STREAM_AVAILABLE"
            ]
            self.assertEqual(len(stream_evts), 1)
            self.assertEqual(stream_evts[0]["payload"]["data"]["sender_device_id"], self.phone_id)
        finally:
            SnowHttpTransferServer._screen_sessions.clear()
            await http_srv.stop()


if __name__ == "__main__":
    unittest.main()
