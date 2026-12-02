"""Comprehensive tests for SNOW v7.1.1 Single-Pass Repair (Track 1)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock

import aiohttp
from aiohttp.test_utils import TestClient, TestServer

from snow.core.config import CoreConfig
from snow.core.ipc import IPC_PROTOCOL_VERSION, SnowIpcServer
from snow.core.server import SnowCoreServer
from snow.mcp.bridge import SnowMcpBridge
from snow.protocol.models import SnowMessage
from snow.network.router import SessionRouter, classify_transport_badge
from snow.network.transport import (
    VALID_TRANSPORT_MODES,
    TransportType,
    normalize_transport_mode,
    ui_transport_mode,
)
from snow.network.ws_server import SessionManager, SnowWebSocketServer
from snow.relay.config import RelayConfig
from snow.relay.server import SnowRelayServer
from snow.security.db import DatabaseManager, hash_token
from snow.security.pairing import PairingManager
from snow.security.identity import (
    DeviceIdentity,
    load_or_create_device_key_identity,
    load_or_create_network_key_identity,
)
from snow.transfer.http_server import SnowHttpTransferServer
from snow.transfer.manager import TransferManager
from snow.transfer.storage import TransferStorageManager
from snow.updater import CURRENT_VERSION

REPO_ROOT = Path(__file__).resolve().parent.parent


async def _register_hub_device(
    session: aiohttp.ClientSession,
    hub_base: str,
    dev_key,
    device_id: str,
    network_ids: list[str] | None = None,
    peer_snow_ids: list[str] | None = None,
    *,
    network_key=None,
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
    if network_key is not None:
        ch_req["network_public_key"] = network_key.public_key_b64
        ch_req["has_network_attestation"] = True

    ch_resp = await session.post(f"{hub_base}/v1/hub/challenge", json=ch_req)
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
    if network_key is not None:
        sess_req["network_public_key"] = network_key.public_key_b64
        sess_req["network_attestation"] = network_key.sign_network_attestation(
            snow_id=dev_key.snow_id,
            network_id=network_key.network_id,
            challenge_id=str(ch_data["challenge_id"]),
            nonce=str(ch_data.get("nonce") or ""),
        )
    sess_resp = await session.post(f"{hub_base}/v1/hub/session", json=sess_req)
    sess_data = await sess_resp.json(content_type=None)
    return sess_resp.status, sess_data


class TestV711VersionAndUiInvariants(unittest.TestCase):
    def test_v711_version_and_web_ui_cleanup(self) -> None:
        import snow

        self.assertEqual("7.1.1", snow.__version__)
        self.assertEqual("7.1.1", CURRENT_VERSION)
        self.assertEqual("7.1.1", CoreConfig().version)

        pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        iss_txt = (REPO_ROOT / "packaging" / "windows" / "snow_setup.iss").read_text(encoding="utf-8")
        app_js = (REPO_ROOT / "src" / "snow" / "web" / "static" / "app.js").read_text(encoding="utf-8")
        index_html = (REPO_ROOT / "src" / "snow" / "web" / "static" / "index.html").read_text(encoding="utf-8")

        self.assertIn('version = "7.1.1"', pyproject_txt)
        self.assertIn('#define MyAppVersion "7.1.1"', iss_txt)
        self.assertIn("v7.1.1", index_html)
        self.assertIn('"7.1.1"', app_js)

        # Policy dropdown & policy badge removed
        self.assertNotIn("net-policy-select", app_js)
        self.assertNotIn("All Members Vote", app_js)
        self.assertNotIn(">Owner Only<", app_js)
        self.assertNotIn("Policy: ${", app_js)

        # Strictly 5 transport UI modes: auto, usb, wifi, hotspot, remote
        self.assertNotIn("Local Only (Policy)", app_js)
        self.assertNotIn("Remote Policy", app_js)
        self.assertNotIn('<option value="local_only"', app_js)
        self.assertNotIn('<option value="remote_only"', app_js)
        for val in ("auto", "usb", "wifi", "hotspot", "remote"):
            self.assertIn(f'<option value="{val}"', app_js)

        # Universal clipboard sync omits single-device scoping
        self.assertNotIn('/api/clipboard/sync", "POST", {\n                direction: "both",\n                device_id:', app_js)
        self.assertNotIn('/api/clipboard/sync", "POST", { direction: "both", device_id: resolveTargetDeviceId()', app_js)


class TestV711UnifiedPerMemberNetworkConsent(unittest.IsolatedAsyncioTestCase):
    def test_form_network_join_subset_and_merge_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "consent.db")

            # 1. Standalone A + Standalone B -> form_network requires mutual approval
            p_form = db.create_network_membership_proposal(
                target_network_id="",
                candidate_device_id="dev-b",
                sponsor_device_id="dev-a",
                action_type="form_network",
                candidate_device_name="PhoneB",
            )
            self.assertEqual(["dev-a", "dev-b"], p_form["required_voter_ids"])
            self.assertEqual("PENDING", p_form["status"])
            # Idempotent retry returns same pending proposal
            p_form_dup = db.create_network_membership_proposal(
                target_network_id=p_form["target_network_id"],
                candidate_device_id="dev-b",
                sponsor_device_id="dev-a",
                action_type="form_network",
            )
            self.assertEqual(p_form["proposal_id"], p_form_dup["proposal_id"])

            v_a = db.cast_membership_vote(p_form["proposal_id"], "dev-a", "approve")
            self.assertEqual("PENDING", v_a["status"])
            v_b = db.cast_membership_vote(p_form["proposal_id"], "dev-b", "approve")
            self.assertEqual("APPROVED_FULL", v_b["status"])
            net_ab = v_b["resulting_network_id"]
            self.assertIsNotNone(net_ab)
            self.assertEqual(["dev-a", "dev-b"], db.list_network_member_ids(net_ab))
            self.assertEqual([net_ab], [n["network_id"] for n in db.list_device_networks("dev-a")])

            # Standalone X + Standalone Y decline -> REJECTED immediately
            p_rej_form = db.create_network_membership_proposal(
                target_network_id="",
                candidate_device_id="dev-y",
                sponsor_device_id="dev-x",
                action_type="form_network",
            )
            v_dec = db.cast_membership_vote(p_rej_form["proposal_id"], "dev-y", "reject")
            self.assertEqual("REJECTED", v_dec["status"])
            self.assertEqual([], db.list_device_networks("dev-y"))

            # 2. Existing network AB + Standalone C -> C is eligible voter!
            p_join_c_declines = db.create_network_membership_proposal(
                target_network_id=net_ab,
                candidate_device_id="dev-c",
                sponsor_device_id="dev-a",
                action_type="join_network",
            )
            self.assertEqual(sorted(["dev-a", "dev-b", "dev-c"]), p_join_c_declines["required_voter_ids"])
            v_c_no = db.cast_membership_vote(p_join_c_declines["proposal_id"], "dev-c", "reject")
            self.assertEqual("REJECTED", v_c_no["status"])
            self.assertEqual(["dev-a", "dev-b"], db.list_network_member_ids(net_ab))

            # C approves, A approves, B rejects -> APPROVED_SUBSET {dev-a, dev-c}; AB remains intact!
            p_join_subset = db.create_network_membership_proposal(
                target_network_id=net_ab,
                candidate_device_id="dev-c",
                sponsor_device_id="dev-a",
                action_type="invite_peers",
            )
            db.cast_membership_vote(p_join_subset["proposal_id"], "dev-a", "approve")
            db.cast_membership_vote(p_join_subset["proposal_id"], "dev-c", "approve")
            v_sub = db.cast_membership_vote(p_join_subset["proposal_id"], "dev-b", "reject")
            self.assertEqual("APPROVED_SUBSET", v_sub["status"])
            net_ac = v_sub["resulting_network_id"]
            self.assertNotEqual(net_ab, net_ac)
            self.assertEqual(["dev-a", "dev-b"], db.list_network_member_ids(net_ab))
            self.assertEqual(["dev-a", "dev-c"], db.list_network_member_ids(net_ac))
            self.assertEqual(sorted([net_ab, net_ac]), sorted(n["network_id"] for n in db.list_device_networks("dev-a")))

            # 3. Two existing networks AB + DE -> merge_networks partial consent keeps both & creates overlap
            net_de = db.ensure_active_network("NetDE", "dev-d", member_ids=["dev-d", "dev-e"])["network_id"]
            p_merge = db.create_network_membership_proposal(
                target_network_id=net_ab,
                source_network_id=net_de,
                candidate_device_id="dev-d",
                sponsor_device_id="dev-a",
                action_type="merge_networks",
            )
            self.assertEqual(["dev-a", "dev-b", "dev-d", "dev-e"], p_merge["required_voter_ids"])
            db.cast_membership_vote(p_merge["proposal_id"], "dev-a", "approve")
            db.cast_membership_vote(p_merge["proposal_id"], "dev-d", "approve")
            db.cast_membership_vote(p_merge["proposal_id"], "dev-e", "reject")
            v_m_sub = db.cast_membership_vote(p_merge["proposal_id"], "dev-b", "reject")
            self.assertEqual("APPROVED_SUBSET", v_m_sub["status"])
            net_ad = v_m_sub["resulting_network_id"]
            self.assertEqual(["dev-a", "dev-b"], db.list_network_member_ids(net_ab))
            self.assertEqual(["dev-d", "dev-e"], db.list_network_member_ids(net_de))
            self.assertEqual(["dev-a", "dev-d"], db.list_network_member_ids(net_ad))

    async def test_ws_pair_verify_consent_server_derived_voters_and_live_push(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = DatabaseManager(root / "ws_consent.db")
            host_id = "11111111-1111-4111-8111-111111111111"
            db.ensure_active_network("MainNet", host_id, network_id="SNW-NET-1234ABCD")
            db.insert_paired_device("dev-b", "PC-B", hash_token("tok-b"), network_id="SNW-NET-1234ABCD", relationship="member")
            db.add_network_membership("SNW-NET-1234ABCD", "dev-b", role="member")

            pm = PairingManager()
            pin = pm.generate_pin()
            sess_mgr = SessionManager()
            ws_srv = SnowWebSocketServer(
                config=CoreConfig(bind_host="127.0.0.1", port=18765, transfer_root=str(root), tls_enabled=False),
                pairing_manager=pm,
                device_identity=DeviceIdentity(host_id, "HostA", "2026-01-01T00:00:00Z", snow_id="SNW-AAAA-1111"),
                db_manager=db,
                session_manager=sess_mgr,
            )

            sent_b: list[dict] = []
            ws_b = MagicMock(remote_address=("127.0.0.1", 50001))
            ws_b.state = 1
            ws_b.send = AsyncMock(side_effect=lambda p: sent_b.append(json.loads(p)))
            cli_b = ws_srv.connection_manager.register(ws_b)
            sess_mgr.create_session("dev-b", cli_b.connection_id, trust_tier="peer")

            sent_c: list[dict] = []
            ws_c = MagicMock(remote_address=("127.0.0.1", 50002))
            ws_c.state = 1
            ws_c.send = AsyncMock(side_effect=lambda p: sent_c.append(json.loads(p)))
            cli_c = ws_srv.connection_manager.register(ws_c)

            dev_c_id = "33333333-3333-4333-8333-333333333333"
            pair_msg = SnowMessage.create_request(
                action="pair_verify",
                data={
                    "device_id": dev_c_id,
                    "device_name": "PhoneC",
                    "platform": "android",
                    "pin": pin,
                },
            )
            await ws_srv._handle_pairing_request(cli_c, pair_msg, "pair_verify", pair_msg.payload["data"])
            await asyncio.sleep(0.05)

            pair_data = (sent_c[0].get("payload") or {}).get("data") or {}
            self.assertEqual("CONSENT_PENDING", pair_data["network_action"])
            self.assertEqual("direct_peer", pair_data["relationship"])
            prop_id = pair_data["membership_proposal_id"]
            self.assertTrue(prop_id)
            self.assertEqual(sorted([host_id, "dev-b", dev_c_id]), pair_data["proposal"]["required_voter_ids"])

            # Live network_proposal_event CREATED pushed to connected peer dev-b and candidate dev_c_id
            ev_b = [m for m in sent_b if (m.get("payload") or {}).get("action") == "network_proposal_event"]
            ev_c = [m for m in sent_c if (m.get("payload") or {}).get("action") == "network_proposal_event"]
            self.assertTrue(ev_b and ev_b[-1]["payload"]["data"]["event"] == "CREATED")
            self.assertTrue(ev_c and ev_c[-1]["payload"]["data"]["event"] == "CREATED")

            # Caller tries spoofing voter_device_id + finalize=True + online_member_ids -> ignored!
            sess_c = sess_mgr.get_session_by_connection(cli_c.connection_id)
            spoof_vote = SnowMessage.create_request(
                action="network_proposal_vote",
                data={
                    "proposal_id": prop_id,
                    "decision": "approve",
                    "voter_device_id": host_id,
                    "online_member_ids": [dev_c_id],
                    "finalize": True,
                },
            )
            await ws_srv._dispatch_authenticated_request(cli_c, spoof_vote, "network_proposal_vote", spoof_vote.payload["data"], sess_c)
            await asyncio.sleep(0.05)
            vote_resp_c = sent_c[-1]["payload"]["data"]["proposal"]
            # Recorded strictly under authenticated session.device_id == dev_c_id and still PENDING!
            self.assertEqual([dev_c_id], vote_resp_c["approvals"])
            self.assertEqual("PENDING", vote_resp_c["status"])

            # dev-b approves via WSS, then host approves via IPC -> settles APPROVED_FULL!
            sess_b = sess_mgr.get_session_by_connection(cli_b.connection_id)
            vote_b_msg = SnowMessage.create_request(
                action="network_proposal_vote",
                data={"proposal_id": prop_id, "decision": "approve"},
            )
            await ws_srv._dispatch_authenticated_request(cli_b, vote_b_msg, "network_proposal_vote", vote_b_msg.payload["data"], sess_b)

            fake_core = MagicMock()
            fake_core.db_manager = db
            fake_core.device_identity = DeviceIdentity(host_id, "HostA", "2026-01-01T00:00:00Z")
            fake_core.ws_server = ws_srv
            fake_core.node_registry = None
            import hashlib
            import hmac
            ipc = SnowIpcServer(core_server=fake_core, config=CoreConfig(port=18765, ipc_port=0))
            # Non-owner IPC caller is denied owner voting cleanly
            denied_res, _ = await ipc._dispatch_request(
                {
                    "version": IPC_PROTOCOL_VERSION,
                    "op": "network_proposal_vote",
                    "request_id": "v0",
                    "payload": {"proposal_id": prop_id, "decision": "approve"},
                },
                is_connection_authenticated=True,
            )
            self.assertFalse(denied_res["success"])
            self.assertEqual("POLICY_DENIED", denied_res["status"])

            owner_tok = hmac.new(
                ipc._secret.encode("utf-8"), b"SNOW_OWNER_AUTHORIZATION", hashlib.sha256
            ).hexdigest()
            ipc_res, _ = await ipc._dispatch_request(
                {
                    "version": IPC_PROTOCOL_VERSION,
                    "op": "network_proposal_vote",
                    "request_id": "v1",
                    "owner_token": owner_tok,
                    "payload": {"proposal_id": prop_id, "decision": "approve", "voter_device_id": "spoofed"},
                },
                is_connection_authenticated=True,
            )
            await asyncio.sleep(0.05)
            self.assertTrue(ipc_res["success"])
            self.assertEqual("APPROVED_FULL", ipc_res["data"]["proposal"]["status"])
            self.assertIn(dev_c_id, db.list_network_member_ids("SNW-NET-1234ABCD"))
            resolved_b = [m for m in sent_b if (m.get("payload") or {}).get("action") == "network_proposal_event" and m["payload"]["data"]["event"] == "RESOLVED"]
            self.assertTrue(resolved_b)


class TestV711TransportModesBilateralRemote(unittest.IsolatedAsyncioTestCase):
    async def test_5_modes_make_before_break_and_bilateral_sync(self) -> None:
        self.assertEqual(("auto", "usb", "hotspot", "wifi_lan", "remote_relay"), VALID_TRANSPORT_MODES)
        self.assertEqual("wifi_lan", normalize_transport_mode("wifi"))
        self.assertEqual("remote_relay", normalize_transport_mode("remote"))
        self.assertEqual("remote_relay", normalize_transport_mode("remote_only"))
        self.assertEqual("auto", normalize_transport_mode("local_only"))
        self.assertEqual("wifi", ui_transport_mode("wifi_lan"))
        self.assertEqual("remote", ui_transport_mode("remote_relay"))

        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "router.db")
            db.insert_paired_device("peer-1", "PhoneOne", hash_token("t1"), platform="android", connection_mode="auto")

            ws_cli_sent: list[dict] = []
            ws_sock = MagicMock()
            ws_sock.state = 1
            ws_sock.send = AsyncMock(side_effect=lambda raw: ws_cli_sent.append(json.loads(raw)))
            ws_sock.close = AsyncMock()
            conn_mgr = MagicMock()
            conn_mgr.all_connections.return_value = ["c-peer1"]
            conn_obj = MagicMock(connection_id="c-peer1", websocket=ws_sock, is_active=True)
            conn_mgr.get.return_value = conn_obj
            conn_mgr.unregister = MagicMock(return_value=conn_obj)
            sess_mgr = SessionManager()
            sess_mgr.create_session("peer-1", "c-peer1", trust_tier="peer")
            ws_srv = MagicMock(connection_manager=conn_mgr, session_manager=sess_mgr)

            node_reg = MagicMock()
            node_obj = MagicMock(device_id="peer-1", transport="wifi_lan", connection_mode="auto", is_connected=True)
            node_reg.get_node.return_value = node_obj

            # 1) Make-Before-Break ABORT when relay tunnel verification fails -> local route stays intact
            bad_relay = MagicMock(_is_connected=False)
            router = SessionRouter(
                node_registry=node_reg,
                ws_server=ws_srv,
                db_manager=db,
                relay_client=bad_relay,
                relay_enabled=False,
                local_device_id="host-pc",
            )
            router.register_discovered_route("peer-1", transport="wifi_lan", host="192.168.1.50", port=8765)
            router._active_route_type["peer-1"] = TransportType.WIFI_LAN

            fail_res = await router.set_manual_transport_mode("peer-1", "remote", allow_probe=True)
            self.assertFalse(fail_res["success"])
            self.assertEqual("ROUTE_UNAVAILABLE", fail_res["status"])
            self.assertEqual(TransportType.WIFI_LAN, router._active_route_type["peer-1"])
            ws_sock.close.assert_not_called()

            # 2) Make-Before-Break SUCCESS when relay TLS + E2E ping succeeds -> sends transport_mode_sync & closes local WSS
            good_relay = MagicMock()
            good_relay._is_connected = True
            good_relay._tunnels = {"peer-1": MagicMock(handshake_done=True)}
            good_relay.initiate_e2e_tunnel = AsyncMock(return_value=True)
            good_relay.send_message = AsyncMock(return_value=True)
            good_relay.receive_message = AsyncMock(
                return_value=SnowMessage.create_response(correlation_id="", payload={"status": "success", "action": "pong"})
            )
            good_relay.send_request = AsyncMock(
                return_value=SnowMessage.create_response(correlation_id="", payload={"status": "success", "action": "pong"})
            )
            router.relay_client = good_relay
            router.relay_enabled = True

            ok_res = await router.set_manual_transport_mode("peer-1", "remote", allow_probe=True)
            self.assertTrue(ok_res["success"])
            self.assertEqual("remote_relay", ok_res["mode"])
            self.assertEqual("remote", ok_res["ui_mode"])
            self.assertEqual("Remote • Uses Data", ok_res["transport_badge"])
            self.assertEqual("Remote • Uses Data", classify_transport_badge("remote_relay", connection_mode="remote"))

            relay_sent_actions = [
                call.args[1].action
                for call in good_relay.send_message.await_args_list
                if len(call.args) >= 2 and hasattr(call.args[1], "action")
            ]
            self.assertIn("ping", relay_sent_actions)
            self.assertIn("transport_mode_sync", relay_sent_actions)
            sync_calls = [
                call.args[1].payload["data"]
                for call in good_relay.send_message.await_args_list
                if len(call.args) >= 2 and getattr(call.args[1], "action", None) == "transport_mode_sync"
            ]
            self.assertEqual("remote", sync_calls[0]["mode"])
            ws_sock.close.assert_awaited()

            # 3) Incoming transport_mode_sync on receiving peer symmetrically updates connection mode
            real_ws = SnowWebSocketServer(
                config=CoreConfig(bind_host="127.0.0.1", port=18766, transfer_root=tmp, tls_enabled=False),
                pairing_manager=PairingManager(),
                device_identity=DeviceIdentity("22222222-2222-4222-8222-222222222222", "PeerWin", "2026-01-01T00:00:00Z"),
                db_manager=db,
                session_manager=SessionManager(),
            )
            real_ws.core_server = MagicMock(session_router=router, is_paused=False)
            rx_pkts: list[dict] = []
            rx_cli = MagicMock(connection_id="c-in", websocket=MagicMock(send=AsyncMock(side_effect=lambda s: rx_pkts.append(json.loads(s)))))
            sess_in = SessionManager().create_session("peer-1", "c-in", trust_tier="peer")
            in_spoof = SnowMessage.create_request(action="transport_mode_sync", data={"device_id": "spoof", "mode": "wifi"})
            await real_ws._dispatch_authenticated_request(rx_cli, in_spoof, "transport_mode_sync", in_spoof.payload["data"], sess_in)
            self.assertEqual("remote", db.get_setting("device_connection_mode:peer-1"))

            in_msg = SnowMessage.create_request(action="transport_mode_sync", data={"device_id": "peer-1", "mode": "wifi"})
            await real_ws._dispatch_authenticated_request(rx_cli, in_msg, "transport_mode_sync", in_msg.payload["data"], sess_in)
            self.assertEqual("wifi_lan", db.get_setting("device_connection_mode:peer-1"))
            self.assertEqual("wifi", rx_pkts[-1]["payload"]["data"]["ui_mode"])


class TestV711RelayHubAuthDualSocketAndRendezvous(unittest.IsolatedAsyncioTestCase):
    async def test_network_id_spoofing_403_dual_socket_and_cross_network_rendezvous(self) -> None:
        relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, shared_secret="test-secret-v711"))
        await relay.start()
        port = relay._site._server.sockets[0].getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        ws_url = f"ws://127.0.0.1:{port}/v1/tunnel"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            k_a = load_or_create_device_key_identity(data_dir=root / "ka")
            k_b = load_or_create_device_key_identity(data_dir=root / "kb")
            k_att = load_or_create_device_key_identity(data_dir=root / "katt")
            net_key = load_or_create_network_key_identity(data_dir=root / "nk")
            net_a = net_key.network_id
            net_b = "SNW-NET-BBBB2222"

            async with aiohttp.ClientSession() as session:
                # 1. Legitimate attested registration by A into net_a (without vouching attacker)
                st_a, res_a = await _register_hub_device(
                    session, base, k_a, "dev-a", [net_a], [k_b.snow_id], network_key=net_key
                )
                self.assertEqual(200, st_a)
                tok_a = res_a["token"]

                # Attacker X tries claiming net_a -> blocked 403!
                st_att, _ = await _register_hub_device(session, base, k_att, "dev-att", [net_a])
                self.assertEqual(403, st_att)

                # Attacker X on its own network cannot resolve SNW-NET-A via directory -> 403!
                st_att_own, res_att_own = await _register_hub_device(session, base, k_att, "dev-att", ["SNW-NET-EEEE9999"])
                self.assertEqual(200, st_att_own)

                # 2. Dual-socket coexistence for dev-a (mcp_tunnel=True AND mcp_tunnel=False)
                tok_a_mcp = (await _register_hub_device(session, base, k_a, "dev-a", [net_a], [k_b.snow_id], network_key=net_key))[1]["token"]
                ws_a_data = await session.ws_connect(ws_url)
                await ws_a_data.send_json({
                    "type": "hello",
                    "hub_token": tok_a,
                    "snow_id": k_a.snow_id,
                    "device_id": "dev-a",
                    "network_id": net_a,
                    "network_ids": [net_a],
                    "mcp_tunnel": False,
                    "register_network_coordinator": True,
                })
                ack_data = await ws_a_data.receive_json(timeout=2.0)
                self.assertTrue(ack_data["success"])

                ws_a_mcp = await session.ws_connect(ws_url)
                await ws_a_mcp.send_json({
                    "type": "hello",
                    "hub_token": tok_a_mcp,
                    "snow_id": k_a.snow_id,
                    "device_id": "dev-a",
                    "network_id": net_a,
                    "network_ids": [net_a],
                    "mcp_tunnel": True,
                    "register_network_coordinator": True,
                })
                ack_mcp = await ws_a_mcp.receive_json(timeout=2.0)
                self.assertTrue(ack_mcp["success"])
                self.assertFalse(ws_a_data.closed)
                self.assertTrue(relay._snow_routes[k_a.snow_id]["mcp_tunnel"])
                self.assertIsNotNone(relay._snow_routes[k_a.snow_id].get("mcp_ws"))
                self.assertIsNotNone(relay._snow_routes[k_a.snow_id].get("data_ws"))
                self.assertTrue(relay._network_coordinators[net_a].hosts["dev-a"].mcp_tunnel)
                orig_data_server_ws = relay.registry._devices["dev-a"].ws_session

                # Closing mcp socket leaves data socket alive AND coordinator host alive!
                await ws_a_mcp.close()
                await asyncio.sleep(0.05)
                self.assertIn("dev-a", relay.registry._devices)
                self.assertEqual("ONLINE_RELAY", relay.registry._devices["dev-a"].state)
                self.assertIs(relay.registry._devices["dev-a"].ws_session, orig_data_server_ws)
                self.assertIn("dev-a", relay._network_coordinators[net_a].hosts)

                # Attacker dir resolve on net_a returns 403
                bad_dir = await session.get(
                    f"{base}/v1/directory/resolve/{net_a}",
                    headers={"Authorization": f"Bearer {res_att_own['token']}"},
                )
                self.assertEqual(403, bad_dir.status)

                # 3. Cross-network rendezvous bridging without kicking B's persistent socket on net_b
                _, res_b = await _register_hub_device(session, base, k_b, "dev-b", [net_b])
                ws_b_persist = await session.ws_connect(ws_url)
                await ws_b_persist.send_json({
                    "type": "hello",
                    "hub_token": res_b["token"],
                    "snow_id": k_b.snow_id,
                    "device_id": "dev-b",
                    "network_id": net_b,
                    "network_ids": [net_b],
                    "mcp_tunnel": False,
                })
                self.assertTrue((await ws_b_persist.receive_json(timeout=2.0))["success"])
                orig_b_server_ws = relay.registry._devices["dev-b"].ws_session

                rdv_open = await session.post(
                    f"{base}/v1/rendezvous/open",
                    headers={"Authorization": f"Bearer {tok_a}"},
                    json={
                        "mode": "pairing",
                        "network_id": net_a,
                        "host_device_id": "dev-a",
                        "host_snow_id": k_a.snow_id,
                        "pin": "654321",
                    },
                )
                self.assertEqual(200, rdv_open.status)
                rdv_join = await session.post(
                    f"{base}/v1/rendezvous/join",
                    json={"client_device_id": "dev-b", "client_snow_id": k_b.snow_id, "snow_id": k_a.snow_id, "pin": "654321"},
                )
                self.assertEqual(200, rdv_join.status)
                bs_tok = (await rdv_join.json())["bootstrap_token"]

                ws_b_bs = await session.ws_connect(ws_url)
                await ws_b_bs.send_json({"type": "hello", "bootstrap_token": bs_tok, "device_id": "dev-b"})
                self.assertTrue((await ws_b_bs.receive_json(timeout=2.0))["success"])
                # B's persistent socket in net_b was NOT replaced/kicked!
                self.assertIs(relay.registry._devices["dev-b"].ws_session, orig_b_server_ws)

                async def _recv_relay_frame(sock) -> dict:
                    for _ in range(5):
                        pkt = await sock.receive_json(timeout=2.0)
                        if pkt.get("type") == "relay_frame":
                            return pkt
                    self.fail(f"No relay_frame received; last pkt={pkt!r}")
                    return {}

                # Cross-network bidirectional relay exchange succeeds over rendezvous bridge
                await ws_b_bs.send_json({"type": "relay_frame", "target": "dev-a", "payload_b64": "SEVMTE8="})
                in_a = await _recv_relay_frame(ws_a_data)
                self.assertEqual("dev-b", in_a["source"])
                await ws_a_data.send_json({"type": "relay_frame", "target": "dev-b", "payload_b64": "V09STEQ="})
                in_b = await _recv_relay_frame(ws_b_bs)
                self.assertEqual("dev-a", in_b["source"])
                self.assertEqual("V09STEQ=", in_b["payload_b64"])

                await ws_b_bs.close()
                await asyncio.sleep(0.05)
                self.assertIs(relay.registry._devices["dev-b"].ws_session, orig_b_server_ws)
                await ws_b_persist.close()
                await ws_a_data.close()
        await relay.stop()


class TestV711UniversalClipboardAndScreenShareFanOut(unittest.IsolatedAsyncioTestCase):
    async def test_universal_clipboard_both_and_concurrent_screen_fanout_and_acl(self) -> None:
        # 1. Universal clipboard direction="both" fans out to ALL connected authorized peers
        bridge = SnowMcpBridge.__new__(SnowMcpBridge)
        bridge.windows_clipboard_get = AsyncMock(return_value={"success": True, "data": {"text": "Universal Text"}})
        bridge.list_devices = AsyncMock(
            return_value={
                "success": True,
                "devices": [
                    {"device_id": "local", "is_local": True, "is_connected": True},
                    {"device_id": "peer-phone", "is_local": False, "is_connected": True, "permission_profile": "full_control"},
                    {"device_id": "peer-pc2", "is_local": False, "is_connected": True, "permission_profile": "clipboard_only"},
                    {"device_id": "peer-blocked", "is_local": False, "is_connected": True, "permission_profile": "files_only"},
                ],
            }
        )
        pushed_to: list[str] = []

        async def _push(text: str, device_id: str = ""):
            pushed_to.append(device_id)
            return {"success": True, "device_id": device_id}

        bridge.android_clipboard_push = _push  # type: ignore[assignment]
        res = await bridge.sync_clipboard(direction="both")
        self.assertTrue(res["success"])
        self.assertEqual(["peer-phone", "peer-pc2"], res["peers_synced"])
        self.assertEqual(["peer-phone", "peer-pc2"], pushed_to)

        # 2. Concurrent multi-recipient PC screen share fan-out across relay & HTTPS without blocking
        srv = SnowCoreServer.__new__(SnowCoreServer)
        srv.relay_enabled = True
        srv._last_relay_screen_sent_at = {}
        srv._screen_push_in_flight = set()
        srv._screen_relay_push_in_flight = set()
        srv.ws_server = None
        srv.session_router = None

        delivered_https: list[str] = []
        delivered_relay: list[str] = []

        async def _fake_https(tid: str, pc, meta, jpeg_bytes):
            delivered_https.append(tid)

        async def _fake_relay_send(tid: str, meta, raw_bytes):
            if tid == "slow-relay":
                await asyncio.sleep(0.08)
            delivered_relay.append(tid)
            return True

        srv._push_frame_to_peer_https = _fake_https  # type: ignore[method-assign]
        srv.peer_clients = {"peer-https": MagicMock(is_connected=True)}
        srv.relay_client = MagicMock(
            _is_connected=True,
            _tunnels={"slow-relay": MagicMock(handshake_done=True), "fast-relay": MagicMock(handshake_done=True)},
            send_screen_frame=AsyncMock(side_effect=_fake_relay_send),
        )
        await srv._on_pc_screen_frame_ready(
            {"target_device_ids": ["peer-https", "slow-relay", "fast-relay"], "fps": 5.0},
            b"\xff\xd8\xff\xe0MOCK",
        )
        await asyncio.sleep(0.30)
        self.assertEqual(["peer-https"], delivered_https)
        self.assertEqual(["fast-relay", "slow-relay"], delivered_relay)
        self.assertEqual(set(), srv._screen_relay_push_in_flight)

        # 3. Fail-closed HTTP 403 when non-target peer requests screen frame
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = DatabaseManager(root / "http_acl.db")
            db.insert_paired_device("dev-allowed", "AllowedPhone", hash_token("tok-a"))
            db.insert_paired_device("dev-outsider", "OutsiderPhone", hash_token("tok-b"))
            http_srv = SnowHttpTransferServer(
                CoreConfig(auth_required=True),
                db,
                TransferManager(),
                TransferStorageManager(root / "transfers"),
            )
            http_srv.set_session_state(
                device_id="win-pc",
                state="STREAMING",
                session_id="sess-acl",
                target_device_ids=["dev-allowed"],
            )
            http_srv.publish_screen_frame(
                sender_device_id="win-pc",
                frame_bytes=b"\xff\xd8\xff\xe0FRAME",
                meta={
                    "session_id": "sess-acl",
                    "frame_seq": 1,
                    "target_device_ids": ["dev-allowed"],
                },
            )
            async with TestClient(TestServer(http_srv.app)) as cli:
                r_bad = await cli.get(
                    "/api/v1/screen/frame?sender_id=win-pc",
                    headers={"Authorization": "Bearer tok-b", "X-Snow-Device-Id": "dev-outsider"},
                )
                self.assertEqual(403, r_bad.status)
                r_ok = await cli.get(
                    "/api/v1/screen/frame?sender_id=win-pc",
                    headers={"Authorization": "Bearer tok-a", "X-Snow-Device-Id": "dev-allowed"},
                )
                self.assertEqual(200, r_ok.status)


if __name__ == "__main__":
    unittest.main()
