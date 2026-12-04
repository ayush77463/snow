import asyncio
import datetime
import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from snow.core.config import CoreConfig
from snow.core.server import SnowCoreServer
from snow.core.usb import UsbWatcher
from snow.network.node import DeviceNode, ReachabilityProfile
from snow.network.registry import NodeRegistry
from snow.network.relay_client import (
    MAX_RELAY_CHUNK_BYTES,
    MAX_RELAY_TRANSFER_BYTES,
    RelayTunnelClient,
)
from snow.network.router import SessionRouter
from snow.network.ws_server import SnowWebSocketServer
from snow.protocol import SnowMessage
from snow.relay.auth import (
    canonical_device_hub_challenge_message,
    pair_group_id_for_snow_ids,
)
from snow.relay.server import RelayConfig, SnowRelayServer
from snow.security.db import DatabaseManager, SCHEMA_VERSION
from snow.security.identity import (
    DeviceIdentity,
    DeviceKeyIdentity,
    load_or_create_device_key_identity,
)
from snow.security.pairing import PairingManager
from snow.security.session import SessionManager
from snow.web.server import SnowWebServer


def _make_self_signed_cert(cert_path: Path, key_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SNOW-M47B-Peer")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


async def _register_hub_device(
    session: aiohttp.ClientSession,
    hub_base: str,
    dev_key: DeviceKeyIdentity,
    device_id: str,
    network_ids: list[str],
    peer_snow_ids: list[str] | None = None,
) -> str:
    payload_req = {
        "snow_id": dev_key.snow_id,
        "public_key": dev_key.public_key_b64,
        "device_id": device_id,
        "network_ids": network_ids,
        "peer_snow_ids": peer_snow_ids or [],
    }
    if network_ids:
        payload_req["network_id"] = network_ids[0]
    ch_resp = await session.post(f"{hub_base}/v1/hub/challenge", json=payload_req)
    assert ch_resp.status == 200
    ch_data = await ch_resp.json()
    sig = dev_key.sign_device_hub_challenge(
        ch_data,
        device_id=device_id,
        network_id=network_ids[0] if network_ids else "",
        network_ids=network_ids,
        peer_snow_ids=peer_snow_ids or [],
        audience=ch_data["audience"],
    )
    sess_req = {
        "challenge_id": ch_data["challenge_id"],
        "snow_id": dev_key.snow_id,
        "public_key": dev_key.public_key_b64,
        "signature": sig,
        "device_id": device_id,
        "network_ids": network_ids,
        "peer_snow_ids": peer_snow_ids or [],
    }
    if network_ids:
        sess_req["network_id"] = network_ids[0]
    sess_resp = await session.post(f"{hub_base}/v1/hub/session", json=sess_req)
    assert sess_resp.status == 200
    sess_data = await sess_resp.json()
    return str(sess_data["token"])


class TestM47BMultiGroupHubRouting(unittest.IsolatedAsyncioTestCase):
    async def test_overlapping_networks_pair_only_and_disjoint_blocking(self) -> None:
        relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, enabled=True))
        await relay.start()
        port = relay._site._server.sockets[0].getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        ws_url = f"ws://127.0.0.1:{port}/v1/tunnel"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            k_a = load_or_create_device_key_identity(data_dir=root / "a")
            k_b = load_or_create_device_key_identity(data_dir=root / "b")
            k_c = load_or_create_device_key_identity(data_dir=root / "c")
            k_d = load_or_create_device_key_identity(data_dir=root / "d")

            net1 = "SNW-NET-1111AAAA"
            net2 = "SNW-NET-2222BBBB"

            async with aiohttp.ClientSession() as session:
                tok_a = await _register_hub_device(session, base, k_a, "dev-a", [net1, net2], [k_b.snow_id, k_c.snow_id])
                tok_b = await _register_hub_device(session, base, k_b, "dev-b", [net1], [k_d.snow_id])
                tok_c = await _register_hub_device(session, base, k_c, "dev-c", [net2], [k_a.snow_id])
                tok_d = await _register_hub_device(session, base, k_d, "dev-d", [], [k_b.snow_id])

                ws_a = await session.ws_connect(ws_url)
                ws_b = await session.ws_connect(ws_url)
                ws_c = await session.ws_connect(ws_url)
                ws_d = await session.ws_connect(ws_url)

                for ws, tok, k, did, nets, peers, reg_net in [
                    (ws_a, tok_a, k_a, "dev-a", [net1, net2], [], True),
                    (ws_b, tok_b, k_b, "dev-b", [net1], [k_d.snow_id], True),
                    (ws_c, tok_c, k_c, "dev-c", [net2], [], True),
                    (ws_d, tok_d, k_d, "dev-d", [], [k_b.snow_id], False),
                ]:
                    await ws.send_json(
                        {
                            "type": "hello",
                            "hub_token": tok,
                            "snow_id": k.snow_id,
                            "device_id": did,
                            "network_ids": nets,
                            "peer_snow_ids": peers,
                            "network_id": nets[0] if nets else "",
                            "register_network_coordinator": reg_net,
                        }
                    )
                    ack = await ws.receive_json(timeout=2.0)
                    self.assertTrue(ack["success"])

                # A <-> B succeeds via Net1
                await ws_a.send_json({"type": "relay_frame", "target": "dev-b", "payload_b64": "QUFB"})
                msg_b = await ws_b.receive_json(timeout=2.0)
                self.assertEqual("dev-a", msg_b.get("source"))

                # A <-> C succeeds via Net2
                await ws_a.send_json({"type": "relay_frame", "target": "dev-c", "payload_b64": "Q0ND"})
                msg_c = await ws_c.receive_json(timeout=2.0)
                self.assertEqual("dev-a", msg_c.get("source"))

                # B <-> D succeeds via mutual pairwise group pair_<lo>_<hi>
                await ws_b.send_json({"type": "relay_frame", "target": "dev-d", "payload_b64": "RERE"})
                msg_d = await ws_d.receive_json(timeout=2.0)
                self.assertEqual("dev-b", msg_d.get("source"))
                self.assertTrue(pair_group_id_for_snow_ids(k_b.snow_id, k_d.snow_id).startswith("pair_"))

                # Disjoint peers B -> C and D -> C MUST be blocked
                await ws_b.send_json({"type": "relay_frame", "target": "dev-c", "payload_b64": "WEJC"})
                err_bc = await ws_b.receive_json(timeout=2.0)
                self.assertEqual("relay_error", err_bc.get("type"))

                await ws_d.send_json({"type": "relay_frame", "target": "dev-c", "payload_b64": "WERD"})
                err_dc = await ws_d.receive_json(timeout=2.0)
                self.assertEqual("relay_error", err_dc.get("type"))

                # Directory isolation: D can resolve B, denied 403 on C
                res_db = await session.get(
                    f"{base}/v1/directory/resolve/{k_b.snow_id}",
                    headers={"Authorization": f"Bearer {tok_d}"},
                )
                self.assertEqual(200, res_db.status)
                res_dc = await session.get(
                    f"{base}/v1/directory/resolve/{k_c.snow_id}",
                    headers={"Authorization": f"Bearer {tok_d}"},
                )
                self.assertEqual(403, res_dc.status)

                # Multi-coordinator cleanup: closing B keeps Net1 coordinator A active!
                self.assertIn(net1, relay._network_coordinators)
                self.assertIn("dev-a", relay._network_coordinators[net1].hosts)
                self.assertIn("dev-b", relay._network_coordinators[net1].hosts)
                await ws_b.close()
                await asyncio.sleep(0.05)
                self.assertIn(net1, relay._network_coordinators)
                self.assertIn("dev-a", relay._network_coordinators[net1].hosts)
                await ws_a.close()
                await asyncio.sleep(0.05)
                self.assertNotIn(net1, relay._network_coordinators)
                await ws_c.close()
                await ws_d.close()
        await relay.stop()


class TestM47BChunkedRelayDataPlane(unittest.IsolatedAsyncioTestCase):
    async def test_relay_chunked_file_transfer_multichunk_empty_limit_cancel_and_router(self) -> None:
        relay = SnowRelayServer(RelayConfig(host="127.0.0.1", port=0, enabled=True))
        await relay.start()
        port = relay._site._server.sockets[0].getsockname()[1]
        ws_url = f"ws://127.0.0.1:{port}/v1/tunnel"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            k_a = load_or_create_device_key_identity(data_dir=root / "ka")
            k_b = load_or_create_device_key_identity(data_dir=root / "kb")
            cert_a, key_a = root / "a.crt", root / "a.key"
            cert_b, key_b = root / "b.crt", root / "b.key"
            _make_self_signed_cert(cert_a, key_a)
            _make_self_signed_cert(cert_b, key_b)

            def _fp(p: Path) -> str:
                cert = x509.load_pem_x509_certificate(p.read_bytes())
                return cert.fingerprint(hashes.SHA256()).hex().upper()

            fp_a, fp_b = _fp(cert_a), _fp(cert_b)
            net_id = "SNW-NET-55667788"

            async with aiohttp.ClientSession() as session:
                tok_a = await _register_hub_device(session, f"http://127.0.0.1:{port}", k_a, "peer-a", [net_id], [k_b.snow_id])
                tok_b = await _register_hub_device(session, f"http://127.0.0.1:{port}", k_b, "peer-b", [net_id], [k_a.snow_id])

                received_files: list[tuple[str, dict, Path]] = []
                rx_saved_dir = root / "rx_saved"
                rx_saved_dir.mkdir(parents=True, exist_ok=True)

                async def _on_file(src_id: str, meta: dict, staged_path: Path) -> dict:
                    saved_copy = rx_saved_dir / f"{len(received_files)}_{staged_path.name}"
                    shutil.copy2(staged_path, saved_copy)
                    received_files.append((src_id, dict(meta), saved_copy))
                    return {"status": "ok", "saved_path": str(saved_copy)}

                ca = RelayTunnelClient(
                    relay_url=ws_url,
                    device_id="peer-a",
                    group_id=net_id,
                    ticket="",
                    cert_path=str(cert_a),
                    key_path=str(key_a),
                    hub_token=tok_a,
                    network_ids=[net_id],
                    snow_id=k_a.snow_id,
                    staging_dir=root / "stage_a",
                )
                cb = RelayTunnelClient(
                    relay_url=ws_url,
                    device_id="peer-b",
                    group_id=net_id,
                    ticket="",
                    cert_path=str(cert_b),
                    key_path=str(key_b),
                    hub_token=tok_b,
                    network_ids=[net_id],
                    snow_id=k_b.snow_id,
                    staging_dir=root / "stage_b",
                )
                cb.file_receive_handler = _on_file
                ca.set_peer_pinned_fingerprint("peer-b", fp_b)
                cb.set_peer_pinned_fingerprint("peer-a", fp_a)

                self.assertTrue(await cb.connect())
                self.assertTrue(await ca.connect())

                try:
                    # 1) Multi-chunk > 64 KiB file
                    big_file = root / "sample_180k.bin"
                    raw_bytes = os.urandom(180 * 1024)
                    big_file.write_bytes(raw_bytes)
                    expected_sha = hashlib.sha256(raw_bytes).hexdigest()
                    progress_events: list[tuple[int, int]] = []

                    res_big = await ca.send_file_via_relay(
                        "peer-b",
                        big_file,
                        transfer_id="tx-big-1",
                        kind="file",
                        progress_cb=lambda sent, tot: progress_events.append((sent, tot)),
                    )
                    self.assertTrue(res_big["success"], res_big)
                    self.assertEqual("Remote • Uses Data", res_big["route_badge"])
                    self.assertEqual(expected_sha, res_big["sha256"])
                    self.assertEqual(1, len(received_files))
                    self.assertEqual(raw_bytes, received_files[0][2].read_bytes())
                    self.assertTrue(any(sent == len(raw_bytes) for sent, _ in progress_events))

                    # 2) 0-byte empty file
                    empty_file = root / "empty.txt"
                    empty_file.write_bytes(b"")
                    res_empty = await ca.send_file_via_relay("peer-b", empty_file, transfer_id="tx-empty-1")
                    self.assertTrue(res_empty["success"], res_empty)
                    self.assertEqual(2, len(received_files))
                    self.assertEqual(b"", received_files[1][2].read_bytes())

                    # 3) Over 100 MiB file rejected immediately without buffering
                    huge_file = root / "oversize.bin"
                    with open(huge_file, "wb") as f:
                        f.seek(MAX_RELAY_TRANSFER_BYTES + 1024)
                        f.write(b"\x01")
                    res_huge = await ca.send_file_via_relay("peer-b", huge_file, transfer_id="tx-huge-1")
                    self.assertFalse(res_huge["success"])
                    self.assertIn("RELAY_QUOTA", str(res_huge.get("status", "") + res_huge.get("error", "")).upper())

                    # 4) Mid-stream cancellation cleans up
                    cancel_flag = {"hit": False}

                    def _cancel_cb() -> bool:
                        if not cancel_flag["hit"]:
                            cancel_flag["hit"] = True
                            return True
                        return False

                    res_cancel = await ca.send_file_via_relay(
                        "peer-b",
                        big_file,
                        transfer_id="tx-cancel-1",
                        cancel_check=_cancel_cb,
                    )
                    self.assertFalse(res_cancel["success"])
                    await asyncio.sleep(0.05)
                    self.assertFalse(list((root / "stage_b").glob("*.part")))

                    # 5) Router _attempt_remote_relay_tunnel streams file_send_request & sets Remote badge
                    reg = NodeRegistry(
                        db_manager=DatabaseManager(root / "router.db"),
                        local_identity=DeviceIdentity("11111111-1111-4111-8111-111111111111", "Win", "2026-01-01T00:00:00Z", snow_id=k_a.snow_id),
                        port=8765,
                        transfer_port=8766,
                    )
                    node_b = DeviceNode(
                        device_id="peer-b",
                        device_name="PhoneB",
                        platform="android",
                        reachability_profile=ReachabilityProfile.ACTIVE_SESSION_PEER,
                        supported_capabilities=["android.files.transfer"],
                        is_paired=True,
                    )
                    reg.register_node(node_b)

                    async def _mock_send_msg(target_id: str, msg: SnowMessage) -> bool:
                        self.assertEqual("peer-b", target_id)
                        self.assertTrue(msg.payload["data"].get("relay_staged"))
                        return True

                    async def _mock_recv_msg(target_id: str, timeout: float = 10.0) -> SnowMessage:
                        return SnowMessage.create_response("c1", {"status": "success"})

                    ca.send_message = _mock_send_msg  # type: ignore[assignment]
                    ca.receive_message = _mock_recv_msg  # type: ignore[assignment]

                    staged_tx = root / "stage_tx.bin"
                    staged_tx.write_bytes(b"hello relay router")
                    from types import SimpleNamespace
                    mock_tm = MagicMock()
                    mock_tm.get_transfer.return_value = SimpleNamespace(
                        file_path=str(staged_tx),
                        file_size=staged_tx.stat().st_size,
                        sha256="",
                        status=SimpleNamespace(value="IN_PROGRESS"),
                    )
                    router = SessionRouter(
                        node_registry=reg,
                        ws_server=None,
                        discovery_service=None,
                        capability_engine=MagicMock(transfer_manager=mock_tm),
                        db_manager=reg.db_manager,
                        relay_enabled=True,
                        relay_client=ca,
                    )
                    out = await router._attempt_remote_relay_tunnel(
                        node_b,
                        "file_send_request",
                        {"transfer_id": "rt-1", "file_name": "stage_tx.bin"},
                        timeout=5.0,
                        attempted_transports=[],
                    )
                    self.assertIsNotNone(out)
                    self.assertEqual("remote_relay", out["transport"])
                    self.assertEqual("Remote • Uses Data", out["route_badge"])
                    self.assertEqual(3, len(received_files))
                    self.assertEqual(b"hello relay router", received_files[2][2].read_bytes())
                finally:
                    await ca.disconnect()
                    await cb.disconnect()
        await relay.stop()


class TestM47BConsentEngineAndSchemaV9(unittest.IsolatedAsyncioTestCase):
    async def test_schema_v9_migration_consent_policies_and_pair_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "v8_legacy.db"
            # Seed a real v8 DB by creating tables, inserting pre-v9 rows, downgrading version to 8
            seed_db = DatabaseManager(db_path)
            seed_db.ensure_active_network("HomeNet", "dev-a", network_id="SNW-NET-AAAA0001")
            seed_db.insert_paired_device("dev-b", "PhoneB", "android", "peer", "h1", network_id="SNW-NET-AAAA0001")
            conn = sqlite3.connect(str(db_path))
            conn.execute("DROP TABLE IF EXISTS network_proposal_votes;")
            conn.execute("DROP TABLE IF EXISTS network_membership_proposals;")
            conn.execute("DROP TABLE IF EXISTS network_memberships;")
            conn.execute("PRAGMA user_version = 8;")
            conn.commit()
            conn.close()

            db = DatabaseManager(db_path)
            self.assertEqual(10, SCHEMA_VERSION)
            v_check_conn = sqlite3.connect(str(db_path))
            v_row = v_check_conn.execute("PRAGMA user_version;").fetchone()
            v_check_conn.close()
            self.assertEqual(10, v_row[0])
            self.assertIn("SNW-NET-AAAA0001", db.get_device_network_ids("dev-a"))
            self.assertIn("SNW-NET-AAAA0001", db.get_device_network_ids("dev-b"))

            # Add member dev-c to SNW-NET-AAAA0001
            db.insert_paired_device("dev-c", "PC-C", "windows", "peer", "h2", network_id="SNW-NET-AAAA0001")
            db.add_network_membership("SNW-NET-AAAA0001", "dev-c", role="member")

            # Test unified per-member consent + subset overlapping formation (dev-b is offline!)
            prop = db.create_network_membership_proposal(
                target_network_id="SNW-NET-AAAA0001",
                candidate_device_id="dev-x",
                sponsor_device_id="dev-a",
                candidate_device_name="PhoneX",
                candidate_snow_id="SNW-XXXX-9999",
            )
            self.assertIn("dev-x", prop["required_voter_ids"])
            v1 = db.cast_membership_vote(
                prop["proposal_id"],
                "dev-a",
                "approve",
                online_member_ids=["dev-a", "dev-c", "dev-x"],
            )
            self.assertEqual("PENDING", v1["status"])
            v1b = db.cast_membership_vote(
                prop["proposal_id"],
                "dev-x",
                "approve",
                online_member_ids=["dev-a", "dev-c", "dev-x"],
            )
            # Offline dev-b did NOT count as approval -> still pending for online dev-c!
            self.assertEqual("PENDING", v1b["status"])

            v2 = db.cast_membership_vote(
                prop["proposal_id"],
                "dev-c",
                "approve",
                online_member_ids=["dev-a", "dev-c", "dev-x"],
                finalize=True,
            )
            self.assertEqual("APPROVED_SUBSET", v2["status"])
            sub_net = v2["resulting_network_id"]
            self.assertNotEqual("SNW-NET-AAAA0001", sub_net)
            # Original S keeps {dev-a, dev-b, dev-c}; S_sub has {dev-a, dev-c, dev-x}
            self.assertEqual(["dev-a", "dev-b", "dev-c"], next(n["member_ids"] for n in db.list_networks() if n["network_id"] == "SNW-NET-AAAA0001"))
            self.assertEqual(["dev-a", "dev-c", "dev-x"], next(n["member_ids"] for n in db.list_networks() if n["network_id"] == sub_net))

            # Duplicate subset vote deduplicates cleanly to exact same sub_net!
            prop_dup = db.create_network_membership_proposal(
                target_network_id="SNW-NET-AAAA0001",
                candidate_device_id="dev-x",
                sponsor_device_id="dev-a",
            )
            db.cast_membership_vote(prop_dup["proposal_id"], "dev-a", "approve", online_member_ids=["dev-a", "dev-c", "dev-x"])
            db.cast_membership_vote(prop_dup["proposal_id"], "dev-x", "approve", online_member_ids=["dev-a", "dev-c", "dev-x"])
            v_dup2 = db.cast_membership_vote(prop_dup["proposal_id"], "dev-c", "approve", online_member_ids=["dev-a", "dev-c", "dev-x"], finalize=True)
            self.assertEqual(sub_net, v_dup2["resulting_network_id"])

            # Unified consent (no owner_only bypass): all members + candidate dev-y must approve to admit into SNW-NET-AAAA0001
            db.set_network_approval_policy("SNW-NET-AAAA0001", "owner_only")
            prop2 = db.create_network_membership_proposal(
                target_network_id="SNW-NET-AAAA0001",
                candidate_device_id="dev-y",
                sponsor_device_id="dev-b",
            )
            v_a = db.cast_membership_vote(prop2["proposal_id"], "dev-a", "approve")
            self.assertEqual("PENDING", v_a["status"])
            db.cast_membership_vote(prop2["proposal_id"], "dev-b", "approve")
            db.cast_membership_vote(prop2["proposal_id"], "dev-c", "approve")
            v_full = db.cast_membership_vote(prop2["proposal_id"], "dev-y", "approve")
            self.assertEqual("APPROVED_FULL", v_full["status"])
            self.assertIn("dev-y", next(n["member_ids"] for n in db.list_networks() if n["network_id"] == "SNW-NET-AAAA0001"))

            # Candidate decline immediately rejects without joining SNW-NET-AAAA0001
            prop3 = db.create_network_membership_proposal(
                target_network_id="SNW-NET-AAAA0001",
                candidate_device_id="dev-z",
                sponsor_device_id="dev-a",
            )
            v_rej = db.cast_membership_vote(prop3["proposal_id"], "dev-z", "reject")
            self.assertEqual("REJECTED", v_rej["status"])
            self.assertEqual([], db.get_device_network_ids("dev-z"))

            # Test pairing_mode='pair_only' in WS server
            pairing_mgr = PairingManager()
            pin = pairing_mgr.generate_pin()
            ws_srv = SnowWebSocketServer(
                config=CoreConfig(bind_host="127.0.0.1", port=18765, transfer_root=str(root), tls_enabled=False),
                pairing_manager=pairing_mgr,
                device_identity=DeviceIdentity("22222222-2222-4222-8222-222222222222", "HostA", "2026-01-01T00:00:00Z", snow_id="SNW-AAAA-0001"),
                db_manager=db,
                session_manager=SessionManager(),
            )
            sent_pkts = []
            c_ws = MagicMock()
            c_ws.connection_id = "conn-pair-only-1"
            c_ws.websocket = MagicMock()
            c_ws.websocket.send = AsyncMock(side_effect=lambda txt: sent_pkts.append(json.loads(txt)))
            c_ws.remote_address = "192.168.1.99"
            c_ws.authenticated = False
            msg = SnowMessage.create_request(
                action="pair_request",
                data={
                    "device_id": "44444444-4444-4444-8444-444444444444",
                    "device_name": "Guest Phone",
                    "device_type": "android",
                    "pin": pin,
                    "pairing_mode": "pair_only",
                },
            )
            await ws_srv._handle_pairing_request(c_ws, msg, "pair_request", msg.payload["data"])
            pair_resp = (sent_pkts[-1].get("payload") or {}).get("data") or {}
            self.assertEqual("PAIR_ONLY", pair_resp["network_action"])
            self.assertEqual("direct_peer", pair_resp["relationship"])
            self.assertNotIn("network_id", pair_resp)


class TestM47BWebFailoverUsbAndLock(unittest.IsolatedAsyncioTestCase):
    async def test_web_routes_lock_pc_qr_failover_usb_and_js_guard(self) -> None:
        # 1) Assert app.js never falls back to hubRes.network_id for local identity banner
        app_js = Path("d:/Codes 2/Snow/src/snow/web/static/app.js").read_text(encoding="utf-8")
        self.assertNotIn("hubRes?.network_id", app_js)
        self.assertNotIn("hubRes.network_id", app_js)
        self.assertIn("remote_relay", app_js)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = DatabaseManager(root / "web_m47b.db")
            db.ensure_active_network("MainNet", "win-local", network_id="SNW-NET-AA11BB22")

            # 2) _find_reachable_lan_host finishes < 2.0s on closed loopback ports
            probe_srv = SnowWebServer(host="127.0.0.1", port=0, bridge=None, auto_open_browser=False)
            t0 = time.monotonic()
            reachable = await probe_srv._find_reachable_lan_host(["127.0.0.1"], 59999, timeout=0.4)
            self.assertIsNone(reachable)
            self.assertLess(time.monotonic() - t0, 2.0)

            # 3) Cached UsbWatcher status resolves _determine_transport -> usb_adb even over NAT loopback
            watcher = UsbWatcher(port=8765)
            watcher._configured_serials.add("SER-M47B-USB")
            ws_srv = SnowWebSocketServer(
                config=CoreConfig(bind_host="127.0.0.1", port=18765, transfer_root=str(root), tls_enabled=False),
                pairing_manager=PairingManager(),
                device_identity=DeviceIdentity("33333333-3333-4333-8333-333333333333", "Host", "2026-01-01T00:00:00Z"),
                db_manager=db,
                session_manager=SessionManager(),
            )
            ws_srv.usb_watcher = watcher
            self.assertEqual("usb_adb", ws_srv._determine_transport("127.0.0.1", "usb_adb"))

            # 4) Web server /api/desktop/lock dispatches remote PC lock via core.device_request
            fake_dm = MagicMock()
            fake_dm.is_ipc_ready = AsyncMock(return_value=True)
            fake_dm.call_ipc = AsyncMock(return_value={"status": "success"})
            fake_dm.list_networks = AsyncMock(return_value={"networks": db.list_networks()})
            fake_bridge = MagicMock()
            fake_bridge.daemon_manager = fake_dm
            fake_bridge.capability_engine = MagicMock(db_manager=db)
            fake_bridge.call = AsyncMock(return_value={"success": True, "status": "SUCCESS"})
            wsrv = SnowWebServer(host="127.0.0.1", port=0, bridge=fake_bridge, auto_open_browser=False)
            wsrv.device_manager = fake_dm
            wsrv._resolve_oauth_db_manager = lambda: db
            wsrv._sessions["sess-1"] = {"last_active": time.time(), "csrf_token": "csrf-1"}
            cookies = {"snow_session": "sess-1"}
            headers = {"X-CSRF-Token": "csrf-1"}

            async with TestClient(TestServer(wsrv.create_app())) as tc:
                r_lock = await tc.post(
                    "/api/desktop/lock",
                    json={"device_id": "pc-remote-2"},
                    cookies=cookies,
                    headers=headers,
                )
                self.assertEqual(200, r_lock.status)
                fake_bridge.call.assert_any_call(
                    "device_request",
                    {
                        "device_id": "pc-remote-2",
                        "action": "windows_lock_screen",
                        "data": {},
                        "timeout": 8.0,
                    },
                    timeout=9.0,
                )
                r_nets = await tc.get("/api/networks", cookies=cookies)
                self.assertEqual(200, r_nets.status)


if __name__ == "__main__":
    unittest.main()
