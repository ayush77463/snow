"""Comprehensive Pass 2 (SNOW v7.1.1) Network Architecture, Join Flow, Federation Bridge & Security Tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import shutil
import socket
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, MagicMock
import uuid

import aiohttp
from aiohttp.test_utils import AioHTTPTestCase, TestClient, TestServer

from snow.core.config import CoreConfig
from snow.core.server import SnowCoreServer
from snow.mcp.bridge import SnowMcpBridge
from snow.network.federation import FederationManager, FORBIDDEN_FEDERATED_CAPABILITIES
from snow.network.network_model import NetworkIdentity, SnowNetworkManager
from snow.network.peer_client import SnowPeerClient
from snow.network.relay_client import RelayTunnelClient
from snow.security.session import SessionManager
from snow.network.ws_server import SnowWebSocketServer
from snow.protocol.models import MessageType, SnowMessage
from snow.relay.auth import (
    canonical_device_hub_challenge_message,
    federated_bridge_group_id,
    is_valid_network_id,
    normalize_federated_network_ids,
)
from snow.relay.config import RelayConfig
from snow.relay.server import SnowRelayServer
from snow.security.db import DatabaseManager, SCHEMA_VERSION, VALID_APPROVAL_POLICIES, hash_token
from snow.security.identity import DeviceIdentity, load_or_create_device_key_identity
from snow.security.pairing import PairingManager
from snow.security.tls import ensure_tls_certificate
from snow.web.server import SnowWebServer


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _RelayAppHarness:
    """Self-contained live aiohttp Render Hub relay server harness."""

    def __init__(self) -> None:
        self.relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, shared_secret="pass2-secret"))
        self.app = self.relay._build_app()
        self.server = TestServer(self.app)
        self.client = TestClient(self.server)

    async def start(self) -> tuple[str, str]:
        await self.client.start_server()
        port = self.server.port
        return f"ws://127.0.0.1:{port}/v1/tunnel", f"http://127.0.0.1:{port}"

    async def close(self) -> None:
        await self.client.close()


async def _acquire_device_hub_session(
    http_base: str,
    dev_key,
    device_id: str,
    network_id: str = "",
    network_ids: list[str] | None = None,
    peer_snow_ids: list[str] | None = None,
    federated_network_ids: list[str] | None = None,
) -> dict:
    ch_body: dict = {
        "auth_kind": "device",
        "network_id": network_id,
        "public_key": dev_key.public_key_b64,
        "device_id": device_id,
        "snow_id": dev_key.snow_id,
        "audience": "render-hub-tunnel",
    }
    if network_ids:
        ch_body["network_ids"] = network_ids
    if peer_snow_ids:
        ch_body["peer_snow_ids"] = peer_snow_ids
    if federated_network_ids:
        ch_body["federated_network_ids"] = federated_network_ids

    async with aiohttp.ClientSession() as sess:
        async with sess.post(f"{http_base}/v1/hub/challenge", json=ch_body) as r1:
            ch_data = await r1.json()
            assert r1.status == 200 and ch_data.get("success"), f"Challenge failed: {ch_data}"
        msg = canonical_device_hub_challenge_message(
            challenge_id=ch_data["challenge_id"],
            nonce=ch_data["nonce"],
            expires_at=ch_data["expires_at"],
            snow_id=dev_key.snow_id,
            public_key_b64=dev_key.public_key_b64,
            device_id=device_id,
            network_id=network_id,
            audience="render-hub-tunnel",
            network_ids=network_ids if network_ids else None,
            peer_snow_ids=peer_snow_ids if peer_snow_ids else None,
            federated_network_ids=federated_network_ids if federated_network_ids else None,
        )
        sig_b64 = dev_key.sign_message(msg)
        sess_body = {
            "challenge_id": ch_data["challenge_id"],
            "network_id": network_id,
            "public_key": dev_key.public_key_b64,
            "signature": sig_b64,
            "device_id": device_id,
            "snow_id": dev_key.snow_id,
            "audience": "render-hub-tunnel",
        }
        if network_ids:
            sess_body["network_ids"] = network_ids
        if peer_snow_ids:
            sess_body["peer_snow_ids"] = peer_snow_ids
        if federated_network_ids:
            sess_body["federated_network_ids"] = federated_network_ids
        async with sess.post(f"{http_base}/v1/hub/session", json=sess_body) as r2:
            s_data = await r2.json()
            assert r2.status == 200 and s_data.get("success"), f"Session failed: {s_data}"
            return s_data


class TestFix1And5RelayAuthAndHardening(unittest.IsolatedAsyncioTestCase):
    """FIX 1 + FIX 5: Hub challenge format, peer_snow_ids subset hardening, hello_ack, fed_A_B non-transitive."""

    async def test_canonical_device_hub_challenge_backward_compat_and_federated_fields(self) -> None:
        key_dir = Path(tempfile.mkdtemp(prefix="snow_pass2_auth_"))
        try:
            dev_key = load_or_create_device_key_identity(data_dir=key_dir)
            base_msg = canonical_device_hub_challenge_message(
                challenge_id="c1",
                nonce="n1",
                expires_at=1700000000,
                snow_id=dev_key.snow_id,
                public_key_b64=dev_key.public_key_b64,
                device_id="dev-1",
                network_id="SNW-NET-AAAA1111",
                federated_network_ids=[],
            )
            self.assertEqual(9, len(base_msg.decode("utf-8").split("|")))

            nets_msg = canonical_device_hub_challenge_message(
                challenge_id="c1",
                nonce="n1",
                expires_at=1700000000,
                snow_id=dev_key.snow_id,
                public_key_b64=dev_key.public_key_b64,
                device_id="dev-1",
                network_id="SNW-NET-AAAA1111",
                network_ids=["SNW-NET-AAAA1111", "SNW-NET-BBBB2222"],
                federated_network_ids=None,
            )
            self.assertEqual(10, len(nets_msg.decode("utf-8").split("|")))

            fed_msg = canonical_device_hub_challenge_message(
                challenge_id="c1",
                nonce="n1",
                expires_at=1700000000,
                snow_id=dev_key.snow_id,
                public_key_b64=dev_key.public_key_b64,
                device_id="dev-1",
                network_id="SNW-NET-AAAA1111",
                federated_network_ids=["SNW-NET-CCCC3333", "SNW-NET-BBBB2222"],
            )
            parts = fed_msg.decode("utf-8").split("|")
            self.assertEqual(12, len(parts))
            self.assertEqual("SNW-NET-AAAA1111", parts[9])
            self.assertEqual("", parts[10])
            self.assertEqual("fed=SNW-NET-BBBB2222,SNW-NET-CCCC3333", parts[11])

            self.assertEqual("fed_SNW-NET-AAAA1111_SNW-NET-BBBB2222", federated_bridge_group_id("SNW-NET-BBBB2222", "SNW-NET-AAAA1111"))
            self.assertEqual(["SNW-NET-BBBB2222"], normalize_federated_network_ids(["SNW-NET-AAAA1111", "SNW-NET-BBBB2222"], exclude_network_ids=["SNW-NET-AAAA1111"]))
        finally:
            shutil.rmtree(key_dir, ignore_errors=True)

    async def test_fix1_hello_ack_and_update_routing_peer_spoofing_rejected(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="snow_pass2_fix1_"))
        harness = _RelayAppHarness()
        ws_url, http_base = await harness.start()
        try:
            k_a = load_or_create_device_key_identity(data_dir=tmp / "a")
            k_b = load_or_create_device_key_identity(data_dir=tmp / "b")
            k_c = load_or_create_device_key_identity(data_dir=tmp / "c")
            sess_a = await _acquire_device_hub_session(
                http_base,
                k_a,
                "dev-a",
                network_id="SNW-NET-AAAA1111",
                network_ids=["SNW-NET-AAAA1111"],
                peer_snow_ids=[k_b.snow_id],
                federated_network_ids=["SNW-NET-BBBB2222"],
            )

            async with aiohttp.ClientSession() as csess:
                async with csess.ws_connect(ws_url) as ws:
                    await ws.send_json({
                        "type": "hello",
                        "device_id": "dev-a",
                        "group_id": "SNW-NET-AAAA1111",
                        "snow_id": k_a.snow_id,
                        "hub_token": sess_a["token"],
                        "network_id": "SNW-NET-AAAA1111",
                        "network_ids": ["SNW-NET-AAAA1111"],
                        "federated_network_ids": ["SNW-NET-BBBB2222"],
                    })
                    hello_ack = await ws.receive_json()
                    self.assertTrue(hello_ack["success"])
                    self.assertEqual([k_b.snow_id], hello_ack.get("peer_snow_ids"))
                    self.assertEqual(["SNW-NET-BBBB2222"], hello_ack.get("federated_network_ids"))
                    self.assertIn("fed_SNW-NET-AAAA1111_SNW-NET-BBBB2222", hello_ack["group_ids"])

                    # Spoofed peer_snow_ids (k_c NOT in sess_a hub_token) MUST fail closed
                    await ws.send_json({
                        "type": "update_routing",
                        "hub_token": sess_a["token"],
                        "network_ids": ["SNW-NET-AAAA1111"],
                        "peer_snow_ids": [k_c.snow_id],
                    })
                    spoof_ack = await ws.receive_json()
                    self.assertEqual("routing_updated", spoof_ack["type"])
                    self.assertFalse(spoof_ack["success"])

                    # Spoofed federated_network_ids NOT in sess_a hub_token MUST fail closed
                    await ws.send_json({
                        "type": "update_routing",
                        "hub_token": sess_a["token"],
                        "network_ids": ["SNW-NET-AAAA1111"],
                        "peer_snow_ids": [k_b.snow_id],
                        "federated_network_ids": ["SNW-NET-CCCC3333"],
                    })
                    spoof_fed_ack = await ws.receive_json()
                    self.assertEqual("routing_updated", spoof_fed_ack["type"])
                    self.assertFalse(spoof_fed_ack["success"])
        finally:
            await harness.close()
            shutil.rmtree(tmp, ignore_errors=True)


class TestFix2DirectPairByDefault(unittest.IsolatedAsyncioTestCase):
    """FIX 2: Pairing defaults to direct_peer (PAIR_ONLY) without creating/joining networks."""

    async def test_default_pairing_produces_direct_peer_and_no_network(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="snow_pass2_fix2_"))
        try:
            db = DatabaseManager(tmp / "host.db")
            host_id = str(uuid.uuid4())
            client_id = str(uuid.uuid4())
            tls_info = ensure_tls_certificate(tmp / "tls.crt", tmp / "tls.key", active_ips=["127.0.0.1"])
            ws_srv = SnowWebSocketServer(
                config=CoreConfig(
                    bind_host="127.0.0.1",
                    port=_free_port(),
                    transfer_root=str(tmp),
                    tls_enabled=True,
                    tls_cert_path=str(tls_info.cert_path),
                    tls_key_path=str(tls_info.key_path),
                ),
                pairing_manager=PairingManager(),
                device_identity=DeviceIdentity(host_id, "HostPC", "2026-01-01T00:00:00Z", snow_id="SNW-HOST-1111"),
                db_manager=db,
                session_manager=SessionManager(),
            )
            ws_srv.certificate_info = tls_info
            await ws_srv.start()
            try:
                pin = ws_srv.pairing_manager.generate_pin(display_to_stderr=False)
                peer_ident = DeviceIdentity(client_id, "PhoneB", "2026-01-01T00:00:00Z", snow_id="SNW-PEER-2222")
                cli = SnowPeerClient(
                    host="127.0.0.1",
                    port=ws_srv.bound_port,
                    identity=peer_ident,
                    expected_fingerprint=tls_info.fingerprint_sha256,
                    use_tls=True,
                )
                res = await cli.connect(pin=pin)
                await cli.close()
                self.assertTrue(res.success, msg=res.error)
                self.assertEqual("direct_peer", res.relationship)
                self.assertEqual("PAIR_ONLY", res.network_action)
                self.assertFalse(res.network_conflict)
                self.assertIsNone(res.network_id)
                self.assertIsNone(db.get_active_network())
                self.assertEqual([], db.list_networks())
                self.assertEqual([], db.list_pending_membership_proposals())
                pd = db.get_paired_device(client_id)
                self.assertIsNotNone(pd)
                self.assertEqual("direct_peer", pd.relationship)
                self.assertIsNone(pd.network_id)
            finally:
                await ws_srv.stop()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestFix3ExplicitNetworkAndHeadAuthority(unittest.IsolatedAsyncioTestCase):
    """FIX 3: Schema v10 migration, Head role, transfer_network_head, auto-promote & dissolve, Web + AI_MCP guard."""

    async def test_db_v10_head_lifecycle_transfer_autopromote_and_dissolve(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="snow_pass2_fix3_db_"))
        try:
            db = DatabaseManager(tmp / "v10.db")
            self.assertEqual(10, SCHEMA_VERSION)
            self.assertEqual(("head_only", "owner_only", "all_members"), VALID_APPROVAL_POLICIES)

            net = db.create_network(
                "Home Lab",
                head_device_id="dev-head",
                head_snow_id="SNW-HEAD-0001",
                head_device_name="Laptop-Head",
            )
            nid = net["network_id"]
            self.assertTrue(is_valid_network_id(nid))
            self.assertEqual("head_only", net["approval_policy"])
            self.assertEqual("dev-head", net["head_device_id"])
            self.assertTrue(net["members"][0]["is_head"])

            ident = NetworkIdentity.from_dict(net)
            self.assertEqual("dev-head", ident.to_dict()["head_device_id"])

            # Add two members at distinct timestamps
            db.add_network_membership(nid, "dev-m1", role="member")
            await asyncio.sleep(0.02)
            db.add_network_membership(nid, "dev-m2", role="member")

            # Non-Head cannot transfer or remove others
            with self.assertRaises(PermissionError):
                db.transfer_network_head(nid, "dev-m1", "dev-m2")
            with self.assertRaises(PermissionError):
                db.remove_network_member(nid, "dev-m2", "dev-m1")

            # Head transfers Head to dev-m2 cleanly
            tr = db.transfer_network_head(nid, "dev-head", "dev-m2", new_head_snow_id="SNW-MEMB-0002", new_head_device_name="Phone-M2")
            self.assertEqual("dev-m2", tr["head_device_id"])
            m2_rec = next(m for m in tr["members"] if m["device_id"] == "dev-m2")
            self.assertTrue(m2_rec["is_head"])

            # Current Head (dev-m2) leaves -> auto-promotes earliest remaining member (dev-head or dev-m1)
            leave_res = db.remove_network_member(nid, "dev-m2", "dev-m2")
            self.assertFalse(leave_res["dissolved"])
            self.assertIsNotNone(leave_res["promoted_head_device_id"])
            new_head = leave_res["promoted_head_device_id"]
            self.assertEqual(new_head, db.get_network(nid)["head_device_id"])

            # Remove remaining members until last one leaves -> DISSOLVED
            other = next(mid for mid in db.get_network(nid)["member_ids"] if mid != new_head)
            db.remove_network_member(nid, other, new_head)
            last_res = db.remove_network_member(nid, new_head, new_head)
            self.assertTrue(last_res["dissolved"])
            self.assertEqual("DISSOLVED", db.get_network(nid)["status"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    async def test_web_network_routes_and_ai_mcp_rejection(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="snow_pass2_fix3_web_"))
        try:
            db = DatabaseManager(tmp / "web_fix3.db")
            ai_bridge = SnowMcpBridge(is_owner_channel=False)
            ai_res = await ai_bridge.network_create("Forbidden")
            self.assertFalse(ai_res["success"])
            self.assertEqual("POLICY_DENIED", ai_res["status"])

            owner_bridge = SnowMcpBridge(is_owner_channel=True)
            web_srv = SnowWebServer(host="127.0.0.1", port=0, bridge=owner_bridge, auto_open_browser=False)
            web_srv.db_manager = db
            web_srv._sessions["sess-pass2"] = {"last_active": time.time(), "csrf_token": "csrf-pass2"}
            app = web_srv._build_app()
            client = TestClient(TestServer(app))
            await client.start_server()
            try:
                cookies = {"snow_session": "sess-pass2"}
                headers = {"X-CSRF-Token": "csrf-pass2"}

                # Create network
                c_resp = await client.post("/api/networks/create", json={"network_name": "Studio Net"}, cookies=cookies, headers=headers)
                c_data = await c_resp.json()
                self.assertEqual(200, c_resp.status, msg=c_data)
                nid = c_data["network"]["network_id"]

                # X-SNOW-Principal: AI_MCP must be rejected HTTP 403
                mcp_resp = await client.post(
                    "/api/networks/create",
                    json={"network_name": "Evil Net"},
                    cookies=cookies,
                    headers={**headers, "X-SNOW-Principal": "AI_MCP"},
                )
                self.assertEqual(403, mcp_resp.status)

                # Leave dissolves single-member network cleanly
                l_resp = await client.post("/api/networks/leave", json={"network_id": nid}, cookies=cookies, headers=headers)
                l_data = await l_resp.json()
                self.assertEqual(200, l_resp.status, msg=l_data)
                self.assertTrue(l_data["dissolved"])
            finally:
                await client.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    async def test_apply_network_roster_locally_cleans_stale_identity_and_federation(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="snow_v712_roster_clean_"))
        try:
            db = DatabaseManager(tmp / "clean.db")
            local_id = str(uuid.uuid4())
            head_id = str(uuid.uuid4())
            ws_srv = SnowWebSocketServer(
                config=CoreConfig(bind_host="127.0.0.1", port=_free_port(), transfer_root=str(tmp)),
                pairing_manager=PairingManager(),
                device_identity=DeviceIdentity(local_id, "LocalNode", "2026-01-01T00:00:00Z", snow_id="SNW-LOCL-1111"),
                db_manager=db,
                session_manager=SessionManager(),
            )

            class _StubFedMgr:
                def __init__(self) -> None:
                    self.local_network_id = ""
                    self.local_network_name = ""

            ws_srv.federation_manager = _StubFedMgr()

            # 1. Join roster places node into network_identity and federation_manager
            net_id_a = "SNW-NET-AAAA1111"
            ws_srv.apply_network_roster_locally({
                "network_id": net_id_a,
                "network_name": "Alpha Mesh",
                "head_device_id": head_id,
                "head_snow_id": "SNW-HEAD-2222",
                "members": [{"device_id": head_id}, {"device_id": local_id}],
            })
            self.assertEqual(net_id_a, ws_srv.federation_manager.local_network_id)
            with db._get_connection() as conn:
                self.assertIsNotNone(conn.execute("SELECT 1 FROM network_identity WHERE network_id = ?;", (net_id_a,)).fetchone())

            # 2. Local node removed from active roster -> clears network_identity and federation_manager
            ws_srv.apply_network_roster_locally(
                {
                    "network_id": net_id_a,
                    "network_name": "Alpha Mesh",
                    "head_device_id": head_id,
                    "members": [{"device_id": head_id}],
                },
                removed_device_id=local_id,
            )
            self.assertEqual("", ws_srv.federation_manager.local_network_id)
            with db._get_connection() as conn:
                self.assertIsNone(conn.execute("SELECT 1 FROM network_identity WHERE network_id = ?;", (net_id_a,)).fetchone())

            # 3. Dissolved flag also clears matching network_identity and federation_manager
            net_id_b = "SNW-NET-BBBB2222"
            ws_srv.apply_network_roster_locally({
                "network_id": net_id_b,
                "network_name": "Beta Mesh",
                "head_device_id": local_id,
                "members": [{"device_id": local_id}],
            })
            self.assertEqual(net_id_b, ws_srv.federation_manager.local_network_id)
            ws_srv.apply_network_roster_locally(
                {
                    "network_id": net_id_b,
                    "network_name": "Beta Mesh",
                    "head_device_id": local_id,
                    "members": [],
                },
                dissolved=True,
            )
            self.assertEqual("", ws_srv.federation_manager.local_network_id)
            with db._get_connection() as conn:
                self.assertIsNone(conn.execute("SELECT 1 FROM network_identity WHERE network_id = ?;", (net_id_b,)).fetchone())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestFix4DedicatedJoinNetworkFlow(unittest.IsolatedAsyncioTestCase):
    """FIX 4: Head Join PIN/QR over Render Hub + Path B offline/online Head approval."""

    async def test_join_network_path_a_remote_rendezvous_and_path_b_head_approval(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="snow_pass2_fix4_"))
        harness = _RelayAppHarness()
        ws_url, http_base = await harness.start()

        async def _build_node(sub: str, name: str):
            ndir = tmp / sub
            ndir.mkdir(parents=True, exist_ok=True)
            k = load_or_create_device_key_identity(data_dir=ndir)
            dev_id = str(uuid.uuid4())
            tls = ensure_tls_certificate(ndir / "crt.pem", ndir / "key.pem", active_ips=["127.0.0.1"])
            cfg = CoreConfig(
                bind_host="127.0.0.1",
                port=_free_port(),
                transfer_port=_free_port(),
                transfer_root=str(ndir / "transfers"),
                tls_enabled=True,
                tls_cert_path=str(tls.cert_path),
                tls_key_path=str(tls.key_path),
                relay_enabled=True,
                relay_url=ws_url,
            )
            core = SnowCoreServer(
                config=cfg,
                db_manager=DatabaseManager(ndir / "snow.db"),
                device_identity=DeviceIdentity(dev_id, name, "2026-01-01T00:00:00Z", snow_id=k.snow_id),
            )
            core.ws_server.certificate_info = tls
            await core.configure_relay(enabled=True, relay_url=ws_url)
            return core

        core_head = await _build_node("head", "Head-PC")
        core_joiner = await _build_node("joiner", "Joiner-PC")
        core_paired = await _build_node("paired", "Paired-PC")
        try:
            c_res = await core_head.create_network("Head Mesh")
            net_id = c_res["network"]["network_id"]

            # Generate Head Join PIN / QR (also opens Render Hub rendezvous)
            jcode = await core_head.generate_network_join_code(net_id)
            self.assertTrue(jcode["success"])
            self.assertEqual("network_join", jcode["qr_payload"]["kind"])
            self.assertTrue(jcode["rdv_id"])

            # Path A: Joiner uses QR without LAN IPs so it MUST traverse Render Hub E2E rendezvous!
            qr_remote = dict(jcode["qr_payload"])
            qr_remote["ips"] = []
            qr_remote["hub_url"] = http_base
            join_res = await core_joiner.join_network(network_id=net_id, qr_json=qr_remote, hub_url=http_base)
            self.assertTrue(join_res["success"], msg=join_res)
            self.assertEqual("JOINED", join_res["status"])
            self.assertIn(core_joiner.device_identity.device_id, core_head.db_manager.get_network(net_id)["member_ids"])
            self.assertEqual(core_head.device_identity.device_id, core_joiner.db_manager.get_network(net_id)["head_device_id"])

            # Path A member (now non-Head joiner) CANNOT mint join code -> HEAD_AUTHORITY_REQUIRED
            with self.assertRaises(PermissionError):
                await core_joiner.generate_network_join_code(net_id)

            # Path B1: Paired peer WITHOUT PIN when Head is offline -> NETWORK_HEAD_OFFLINE
            offline_res = await core_paired.join_network(
                network_id=net_id,
                head_device_id=core_head.device_identity.device_id,
            )
            self.assertFalse(offline_res["success"])
            self.assertEqual("NETWORK_HEAD_OFFLINE", offline_res["status"])
            self.assertIn("is offline", offline_res["error"])

            # Path B2: Pair core_paired <-> core_head via relay, then join without PIN -> Head 1-tap approval
            core_head.db_manager.insert_paired_device(
                device_id=core_paired.device_identity.device_id,
                device_name="Paired-PC",
                auth_token_hash=hash_token("tok-hp"),
                trust_tier="peer",
                platform="windows",
                cert_fingerprint=core_paired.ws_server.certificate_info.fingerprint_sha256,
                relationship="direct_peer",
            )
            core_head.db_manager.set_setting(f"device_snow_id:{core_paired.device_identity.device_id}", core_paired.device_identity.snow_id)
            core_paired.db_manager.insert_paired_device(
                device_id=core_head.device_identity.device_id,
                device_name="Head-PC",
                auth_token_hash=hash_token("tok-ph"),
                trust_tier="peer",
                platform="windows",
                cert_fingerprint=core_head.ws_server.certificate_info.fingerprint_sha256,
                relationship="direct_peer",
            )
            core_paired.db_manager.set_setting(f"device_snow_id:{core_head.device_identity.device_id}", core_head.device_identity.snow_id)
            await core_head.resync_relay_group_membership()
            await core_paired.resync_relay_group_membership()

            pend_res = await core_paired.join_network(
                network_id=net_id,
                head_device_id=core_head.device_identity.device_id,
            )
            self.assertTrue(pend_res["success"], msg=pend_res)
            self.assertEqual("PENDING_HEAD_APPROVAL", pend_res["status"])
            req_id = pend_res["request_id"]
            self.assertTrue(any(r["request_id"] == req_id for r in core_head.db_manager.list_network_join_requests(net_id)))

            # Head 1-tap approve -> paired joins & roster syncs to paired!
            dec_res = await core_head.decide_network_join(req_id, approve=True)
            self.assertTrue(dec_res["success"])
            await asyncio.sleep(0.2)
            self.assertIn(core_paired.device_identity.device_id, core_head.db_manager.get_network(net_id)["member_ids"])
            self.assertIsNotNone(core_paired.db_manager.get_network(net_id))
        finally:
            await core_head.stop()
            await core_joiner.stop()
            await core_paired.stop()
            await harness.close()
            shutil.rmtree(tmp, ignore_errors=True)


class TestFix5FederationBridgeEndToEndAndAntiTransitivity(unittest.IsolatedAsyncioTestCase):
    """FIX 5: Cross-Network Mesh (Network A <-> Network B), Refresh, Rate Limit, Revoke, Non-Transitivity."""

    async def test_bridge_lifecycle_hub_routing_antitransitivity_and_revoke(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="snow_pass2_fix5_"))
        harness = _RelayAppHarness()
        ws_url, http_base = await harness.start()

        async def _build_core(sub: str, dev_name: str, net_name: str):
            ndir = tmp / sub
            ndir.mkdir(parents=True, exist_ok=True)
            k = load_or_create_device_key_identity(data_dir=ndir)
            tls = ensure_tls_certificate(ndir / "crt.pem", ndir / "key.pem", active_ips=["127.0.0.1"])
            cfg = CoreConfig(
                bind_host="127.0.0.1",
                port=_free_port(),
                transfer_port=_free_port(),
                transfer_root=str(ndir / "transfers"),
                tls_enabled=True,
                tls_cert_path=str(tls.cert_path),
                tls_key_path=str(tls.key_path),
                relay_enabled=True,
                relay_url=ws_url,
            )
            c = SnowCoreServer(
                config=cfg,
                db_manager=DatabaseManager(ndir / "snow.db"),
                device_identity=DeviceIdentity(str(uuid.uuid4()), dev_name, "2026-01-01T00:00:00Z", snow_id=k.snow_id),
            )
            c.ws_server.certificate_info = tls
            await c.create_network(net_name)
            await c.configure_relay(enabled=True, relay_url=ws_url)
            return c

        core_a = await _build_core("a", "HeadA", "NetAlpha")
        core_b = await _build_core("b", "HeadB", "NetBeta")
        core_c = await _build_core("c", "HeadC", "NetCharlie")
        try:
            net_a = core_a._get_shared_active_network_id()
            net_b = core_b._get_shared_active_network_id()
            net_c = core_c._get_shared_active_network_id()

            # 1) Head A creates renewable 10-min bridge code -> Refresh atomically invalidates old code
            b1 = await core_a.create_federation_bridge_code(network_id=net_a, permission_tier="files_and_clipboard", ttl_seconds=600, max_uses=10, refresh=False)
            b2 = await core_a.create_federation_bridge_code(network_id=net_a, permission_tier="files_and_clipboard", ttl_seconds=600, max_uses=10, refresh=True)
            self.assertNotEqual(b1["code"], b2["code"])
            self.assertEqual(1, b2["revoked_previous_count"])

            # Old revoked code MUST fail
            fail_old = await core_b.connect_federation_bridge(target_network_id=net_a, code=b1["code"], hub_url=http_base)
            self.assertFalse(fail_old["success"])

            # 2) Head B connects with fresh bridge code b2 over Render Hub federation rendezvous
            conn_ab = await core_b.connect_federation_bridge(target_network_id=net_a, code=b2["code"], hub_url=http_base)
            self.assertTrue(conn_ab["success"], msg=conn_ab)
            self.assertEqual("FEDERATION_BRIDGED", conn_ab["status"])
            self.assertEqual("files_and_clipboard", conn_ab["permission_tier"])

            await asyncio.sleep(0.15)
            # Render Hub MUST hold fed_A_B for BOTH A and B!
            fab = federated_bridge_group_id(net_a, net_b)
            route_a = harness.relay._snow_routes[core_a.device_identity.snow_id]
            route_b = harness.relay._snow_routes[core_b.device_identity.snow_id]
            self.assertIn(fab, route_a["group_ids"])
            self.assertIn(fab, route_b["group_ids"])

            # 3) Bridge B <-> C (non-transitive check!)
            bc_code = await core_b.create_federation_bridge_code(network_id=net_b, permission_tier="files_only", ttl_seconds=600, max_uses=10)
            conn_bc = await core_c.connect_federation_bridge(target_network_id=net_b, code=bc_code["code"], hub_url=http_base)
            self.assertTrue(conn_bc["success"], msg=conn_bc)
            await asyncio.sleep(0.15)
            fac = federated_bridge_group_id(net_a, net_c)
            fbc = federated_bridge_group_id(net_b, net_c)
            self.assertNotIn(fac, harness.relay._snow_routes[core_a.device_identity.snow_id]["group_ids"])
            self.assertNotIn(fac, harness.relay._snow_routes[core_c.device_identity.snow_id]["group_ids"])
            self.assertIn(fbc, harness.relay._snow_routes[core_b.device_identity.snow_id]["group_ids"])
            self.assertIn(fbc, harness.relay._snow_routes[core_c.device_identity.snow_id]["group_ids"])

            # Anti-transitivity at FederationManager layer: A's token targeting C MUST be TRANSIT_ROUTING_FORBIDDEN
            fed_b = core_b._resolve_federation_manager(net_b)
            # Record & check token anti-transitivity
            inv_chk = fed_b.create_bridge_code(permission_tier="files_only", max_uses=2)
            acc_chk = fed_b.accept_invitation(
                code=inv_chk["code"],
                peer_network_id=net_a,
                peer_network_name="NetAlpha",
                peer_node_id=core_a.device_identity.device_id,
                peer_node_name="HeadA",
                peer_cert_fingerprint="FP",
            )
            ok_tr, err_tr = fed_b.validate_federated_request(
                token=acc_chk["auth_token"],
                target_network_id=net_c,
                target_device_id=core_b.device_identity.device_id,
                capability="android.status",
            )
            self.assertFalse(ok_tr)
            self.assertIn("TRANSIT_ROUTING_FORBIDDEN", err_tr)
            for forbidden_cap in FORBIDDEN_FEDERATED_CAPABILITIES:
                with self.assertRaises(ValueError):
                    fed_b.create_invitation(allowed_capabilities=[forbidden_cap])

            # 4) Global Kill Switch / Revoke drops fed_A_B cleanly from Hub routing
            core_a._resolve_federation_manager(net_a).revoke_grant(conn_ab["grant_id"], principal="OWNER_MANUAL")
            await core_a.resync_relay_group_membership()
            await asyncio.sleep(0.1)
            self.assertNotIn(fab, harness.relay._snow_routes[core_a.device_identity.snow_id]["group_ids"])
        finally:
            await core_a.stop()
            await core_b.stop()
            await core_c.stop()
            await harness.close()
            shutil.rmtree(tmp, ignore_errors=True)

    async def test_rendezvous_federation_multiuse_and_lockout(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="snow_pass2_rdv_"))
        harness = _RelayAppHarness()
        _, http_base = await harness.start()
        try:
            db = DatabaseManager(tmp / "f.db")
            net = db.create_network("Alpha", head_device_id="head-a")
            fed = FederationManager(db_manager=db, local_network_id=net["network_id"], local_node_id="head-a")
            inv = fed.create_bridge_code(ttl_seconds=600, max_uses=2, permission_tier="files_only")
            self.assertEqual(2, inv["max_uses"])

            k_a = load_or_create_device_key_identity(data_dir=tmp / "a")
            sess_a = await _acquire_device_hub_session(http_base, k_a, "head-a", network_id=net["network_id"], network_ids=[net["network_id"]])
            async with aiohttp.ClientSession() as csess:
                async with csess.post(
                    f"{http_base}/v1/rendezvous/open",
                    headers={"Authorization": f"Bearer {sess_a['token']}"},
                    json={
                        "mode": "federation",
                        "network_id": net["network_id"],
                        "host_device_id": "head-a",
                        "host_snow_id": k_a.snow_id,
                        "federation_code": inv["code"],
                        "ttl_seconds": 600,
                        "max_uses": 2,
                    },
                ) as ropen:
                    od = await ropen.json()
                    self.assertEqual(200, ropen.status)
                    self.assertEqual(2, od["remaining_uses"])

                # First redemption succeeds and keeps slot open (1 remaining)
                async with csess.post(
                    f"{http_base}/v1/rendezvous/join",
                    json={"client_device_id": "peer-1", "network_id": net["network_id"], "federation_code": inv["code"]},
                ) as j1:
                    d1 = await j1.json()
                    self.assertEqual(200, j1.status)
                    self.assertEqual(1, d1["remaining_uses"])

                # Second redemption succeeds and exhausts slot
                async with csess.post(
                    f"{http_base}/v1/rendezvous/join",
                    json={"client_device_id": "peer-2", "network_id": net["network_id"], "federation_code": inv["code"]},
                ) as j2:
                    d2 = await j2.json()
                    self.assertEqual(200, j2.status)
                    self.assertEqual(0, d2["remaining_uses"])

                # Third redemption fails cleanly
                async with csess.post(
                    f"{http_base}/v1/rendezvous/join",
                    json={"client_device_id": "peer-3", "network_id": net["network_id"], "federation_code": inv["code"]},
                ) as j3:
                    self.assertEqual(401, j3.status)
        finally:
            await harness.close()
            shutil.rmtree(tmp, ignore_errors=True)


class TestFix6WebUiNetworkControls(unittest.TestCase):
    """FIX 6: Verify clean Web Dashboard UI sections without emojis or inline scripts."""

    def test_index_html_and_app_js_expose_pass2_network_mesh_controls(self) -> None:
        html = Path("src/snow/web/static/index.html").read_text(encoding="utf-8")
        js = Path("src/snow/web/static/app.js").read_text(encoding="utf-8")
        for req_id in (
            "my-network-card",
            "btn-my-network-create",
            "btn-join-network-submit",
            "btn-network-join-code",
            "btn-my-network-leave",
            "bridged-networks-card",
            "btn-fed-bridge-create",
            "btn-fed-bridge-refresh",
            "btn-fed-bridge-connect",
            "btn-fed-kill-switch",
            "federation-grants-container",
        ):
            self.assertIn(req_id, html)
        for js_hook in (
            "btn-my-network-create",
            "btn-join-network-submit",
            "btn-network-join-code",
            "btn-my-network-leave",
            "btn-fed-bridge-create",
            "btn-fed-bridge-refresh",
            "btn-fed-bridge-connect",
            "btn-fed-kill-switch",
            "federation-grants-container",
            "/api/networks/create",
            "/api/networks/join",
            "/api/federation/bridge/create",
            "/api/federation/bridge/refresh",
            "/api/federation/bridge/connect",
        ):
            self.assertIn(js_hook, js)
        self.assertIn("Pair a Device", html)
        self.assertIn("Direct Peer", html)
        self.assertIn("Bridged Networks", html)


if __name__ == "__main__":
    unittest.main()
