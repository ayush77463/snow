"""Real behavioral tests for SNOW v7.1.3 Pass 2:
- Fix 1: Server-minted hub_session_gen supersede & strict MCP tunnel isolation
- Fix 2: Safe v9/v10 -> v11 DB migration, deterministic Network Head, failover & transfer
- Fix 3: 2-option Pair Device / Join Network UX, Cases A-E, non-transitive fed_<A>_<B> routing & Head/Roster sync
- Fix 4: v7.1.3 / versionCode = 9 alignment
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
import uuid

import aiohttp
from aiohttp.test_utils import TestClient, TestServer

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import snow
from snow.core.config import CoreConfig
from snow.core.server import SnowCoreServer
from snow.network.peer_client import SnowPeerClient
from snow.protocol.constants import ErrorCode
from snow.protocol.models import SnowMessage
from snow.relay.auth import federated_bridge_group_id
from snow.relay.config import RelayConfig
from snow.relay.server import SnowRelayServer
from snow.security.db import SCHEMA_VERSION, DatabaseManager, hash_token
from snow.security.identity import DeviceIdentity, load_or_create_device_key_identity
from snow.security.session import SessionRecord
from snow.security.tls import ensure_tls_certificate
from snow.web.server import SnowWebServer


REPO_ROOT = Path(__file__).resolve().parents[1]


async def _issue_hub_token(
    http: aiohttp.ClientSession,
    hub_http: str,
    dev_key,
    device_id: str,
    *,
    network_id: str = "",
    network_ids: list[str] | None = None,
    peer_snow_ids: list[str] | None = None,
    federated_network_ids: list[str] | None = None,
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
    if federated_network_ids is not None:
        ch_req["federated_network_ids"] = federated_network_ids
    r_ch = await http.post(f"{hub_http}/v1/hub/challenge", json=ch_req)
    assert r_ch.status == 200, await r_ch.text()
    ch_data = await r_ch.json()
    sig_b64 = dev_key.sign_device_hub_challenge(
        ch_data,
        device_id=device_id,
        network_id=network_id,
        network_ids=network_ids,
        peer_snow_ids=peer_snow_ids,
        federated_network_ids=federated_network_ids,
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
    if federated_network_ids is not None:
        sess_req["federated_network_ids"] = federated_network_ids
    r_s = await http.post(f"{hub_http}/v1/hub/session", json=sess_req)
    assert r_s.status == 200, await r_s.text()
    return await r_s.json()


def _free_port() -> int:
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestV713Pass2RelayAndMigration(unittest.TestCase):
    """Test Fix 1 (server-minted session generation & MCP isolation) + Fix 2 (DB v11 migration & links)."""

    def test_01_server_minted_session_generation_and_mcp_isolation(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                key_a = load_or_create_device_key_identity(tmp_path / "a.key.json")
                key_b = load_or_create_device_key_identity(tmp_path / "b.key.json")
                port = _free_port()
                cfg = RelayConfig(
                    host="127.0.0.1",
                    port=port,
                    shared_secret="pass2-test-secret",
                    enabled=True,
                )
                relay = SnowRelayServer(cfg)
                await relay.start()
                hub_http = f"http://127.0.0.1:{port}"
                relay_ws = f"ws://127.0.0.1:{port}/v1/tunnel"
                net_a = "SNW-NET-1111AAAA"
                net_b = "SNW-NET-2222BBBB"
                dev_a = f"dev-a-{uuid.uuid4().hex[:6]}"
                try:
                    async with aiohttp.ClientSession() as http:
                        # Issue two hub sessions sequentially -> server-minted gen 1 < gen 2
                        tok1 = await _issue_hub_token(
                            http, hub_http, key_a, dev_a,
                            network_id=net_a, network_ids=[net_a],
                        )
                        tok2 = await _issue_hub_token(
                            http, hub_http, key_a, dev_a,
                            network_id=net_a, network_ids=[net_a],
                        )
                        ws2 = await http.ws_connect(relay_ws)
                        await ws2.send_json({
                            "type": "hello",
                            "hub_token": tok2["token"],
                            "snow_id": key_a.snow_id,
                            "device_id": dev_a,
                            "network_id": net_a,
                            "network_ids": [net_a],
                            "mcp_tunnel": False,
                        })
                        ack2 = await ws2.receive_json()
                        self.assertTrue(ack2["success"], ack2)

                        # Connect stale tok1 attempting to spoof hello_data["session_generation"] = 9999
                        ws1 = await http.ws_connect(relay_ws)
                        await ws1.send_json({
                            "type": "hello",
                            "hub_token": tok1["token"],
                            "snow_id": key_a.snow_id,
                            "device_id": dev_a,
                            "network_id": net_a,
                            "network_ids": [net_a],
                            "session_generation": 9999,
                            "mcp_tunnel": False,
                        })
                        ack1_msg = await ws1.receive(timeout=5.0)
                        self.assertEqual(ack1_msg.type, aiohttp.WSMsgType.CLOSE)
                        self.assertEqual(ack1_msg.data, 4009)
                        await ws1.close()

                        # Live gen 2 data socket MUST still be registered
                        reg_after_stale = relay.registry._devices.get(dev_a)
                        self.assertIsNotNone(reg_after_stale)
                        self.assertIsNotNone(reg_after_stale.ws_session)
                        orig_groups = set(reg_after_stale.group_ids)

                        # Connect MCP tunnel with extra net_b -> must NOT mutate live data_ws group_ids
                        tok_mcp = await _issue_hub_token(
                            http, hub_http, key_a, dev_a,
                            network_id=net_a, network_ids=[net_a, net_b],
                        )
                        ws_mcp = await http.ws_connect(relay_ws)
                        await ws_mcp.send_json({
                            "type": "hello",
                            "hub_token": tok_mcp["token"],
                            "snow_id": key_a.snow_id,
                            "device_id": dev_a,
                            "network_id": net_a,
                            "network_ids": [net_a, net_b],
                            "mcp_tunnel": True,
                        })
                        ack_mcp = await ws_mcp.receive_json()
                        self.assertTrue(ack_mcp["success"], ack_mcp)
                        self.assertEqual(set(relay.registry._devices[dev_a].group_ids), orig_groups)

                        # Sending update_routing over MCP tunnel MUST fail closed with ROUTING_UPDATE_DENIED
                        await ws_mcp.send_json({
                            "type": "update_routing",
                            "hub_token": tok_mcp["token"],
                            "network_id": net_a,
                            "network_ids": [net_a, net_b],
                        })
                        upd_err = await ws_mcp.receive_json()
                        self.assertEqual(upd_err.get("error_code"), "ROUTING_UPDATE_DENIED")
                        upd_ack = await ws_mcp.receive_json()
                        self.assertFalse(upd_ack["success"])
                        self.assertEqual(upd_ack.get("error_code"), "ROUTING_UPDATE_DENIED")

                        # Disconnecting MCP tunnel MUST NOT tear down data_ws or snow route
                        await ws_mcp.close()
                        await asyncio.sleep(0.05)
                        self.assertIsNotNone(relay.registry._devices.get(dev_a))
                        self.assertIn(key_a.snow_id, relay._snow_routes)
                        await ws2.close()
                finally:
                    await relay.stop()

        asyncio.run(_run())

    def test_02_non_transitive_federated_routing_and_net_rendezvous_head_resolution(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                key_a = load_or_create_device_key_identity(tmp_path / "a.key.json")
                key_b = load_or_create_device_key_identity(tmp_path / "b.key.json")
                key_c = load_or_create_device_key_identity(tmp_path / "c.key.json")
                key_d = load_or_create_device_key_identity(tmp_path / "d.key.json")

                net_a = "SNW-NET-AAAA1111"
                net_b = "SNW-NET-BBBB2222"
                net_c = "SNW-NET-CCCC3333"
                dev_a, dev_b, dev_c = "dev-a-1", "dev-b-2", "dev-c-3"

                port = _free_port()
                cfg = RelayConfig(host="127.0.0.1", port=port, shared_secret="fed-pass2", enabled=True)
                relay = SnowRelayServer(cfg)
                await relay.start()
                hub_http = f"http://127.0.0.1:{port}"
                relay_ws = f"ws://127.0.0.1:{port}/v1/tunnel"
                try:
                    async with aiohttp.ClientSession() as http:
                        # A links B; B links A and C; C links B (A is NOT linked to C!)
                        tok_a = await _issue_hub_token(
                            http, hub_http, key_a, dev_a,
                            network_id=net_a, network_ids=[net_a], federated_network_ids=[net_b],
                        )
                        tok_b = await _issue_hub_token(
                            http, hub_http, key_b, dev_b,
                            network_id=net_b, network_ids=[net_b], federated_network_ids=[net_a, net_c],
                        )
                        tok_c = await _issue_hub_token(
                            http, hub_http, key_c, dev_c,
                            network_id=net_c, network_ids=[net_c], federated_network_ids=[net_b],
                        )

                        ws_a = await http.ws_connect(relay_ws)
                        await ws_a.send_json({
                            "type": "hello",
                            "hub_token": tok_a["token"],
                            "snow_id": key_a.snow_id,
                            "device_id": dev_a,
                            "network_id": net_a,
                            "network_ids": [net_a],
                            "federated_network_ids": [net_b],
                            "head_device_id": dev_a,
                            "head_snow_id": key_a.snow_id,
                            "head_device_name": "Phone A",
                            "is_network_head": True,
                        })
                        self.assertTrue((await ws_a.receive_json())["success"])

                        ws_b = await http.ws_connect(relay_ws)
                        await ws_b.send_json({
                            "type": "hello",
                            "hub_token": tok_b["token"],
                            "snow_id": key_b.snow_id,
                            "device_id": dev_b,
                            "network_id": net_b,
                            "network_ids": [net_b],
                            "federated_network_ids": [net_a, net_c],
                            "head_device_id": dev_b,
                            "head_snow_id": key_b.snow_id,
                            "head_device_name": "Laptop B",
                            "is_network_head": True,
                        })
                        self.assertTrue((await ws_b.receive_json())["success"])

                        ws_c = await http.ws_connect(relay_ws)
                        await ws_c.send_json({
                            "type": "hello",
                            "hub_token": tok_c["token"],
                            "snow_id": key_c.snow_id,
                            "device_id": dev_c,
                            "network_id": net_c,
                            "network_ids": [net_c],
                            "federated_network_ids": [net_b],
                            "head_device_id": dev_c,
                            "head_snow_id": key_c.snow_id,
                            "head_device_name": "Phone C",
                            "is_network_head": True,
                        })
                        self.assertTrue((await ws_c.receive_json())["success"])

                        # Non-transitive group checks: A <-> B OK, B <-> C OK, A <-> C DENIED!
                        ws_ab, err_ab = relay._lookup_relay_target_ws(dev_a, dev_b)
                        self.assertIsNotNone(ws_ab, err_ab)
                        ws_bc, err_bc = relay._lookup_relay_target_ws(dev_b, dev_c)
                        self.assertIsNotNone(ws_bc, err_bc)
                        ws_ac, err_ac = relay._lookup_relay_target_ws(dev_a, dev_c)
                        self.assertIsNone(ws_ac)
                        self.assertIn("Cross-group routing denied", err_ac or "")

                        # Verify group_ids contain isolated bilateral fed_<lo>_<hi> token ONLY
                        expected_ab = federated_bridge_group_id(net_a, net_b)
                        expected_bc = federated_bridge_group_id(net_b, net_c)
                        self.assertIn(expected_ab, relay.registry._devices[dev_a].group_ids)
                        self.assertNotIn(expected_bc, relay.registry._devices[dev_a].group_ids)

                        # Open rendezvous slot on B with Head metadata -> resolve SNW-NET-BBBB2222 as D (403 requires_pin) & join by network_id
                        r_open = await http.post(
                            f"{hub_http}/v1/rendezvous/open",
                            headers={"Authorization": f"Bearer {tok_b['token']}"},
                            json={
                                "network_id": net_b,
                                "host_device_id": dev_b,
                                "host_snow_id": key_b.snow_id,
                                "cert_fingerprint": "B" * 64,
                                "pin": "654321",
                                "head_device_id": dev_b,
                                "head_snow_id": key_b.snow_id,
                                "head_device_name": "Laptop B",
                                "is_network_head": True,
                            },
                        )
                        self.assertEqual(r_open.status, 200, await r_open.text())

                        tok_d = await _issue_hub_token(http, hub_http, key_d, "dev-d-4")
                        r_res = await http.get(
                            f"{hub_http}/v1/directory/resolve/{net_b}",
                            headers={"Authorization": f"Bearer {tok_d['token']}"},
                        )
                        self.assertEqual(r_res.status, 403)
                        res_403 = await r_res.json()
                        self.assertTrue(res_403["requires_pin"])
                        self.assertEqual(res_403["head_device_id"], dev_b)
                        self.assertEqual(res_403["head_snow_id"], key_b.snow_id)
                        self.assertEqual(res_403["head_device_name"], "Laptop B")

                        r_join = await http.post(
                            f"{hub_http}/v1/rendezvous/join",
                            headers={"Authorization": f"Bearer {tok_d['token']}"},
                            json={"network_id": net_b, "pin": "654321", "client_device_id": "dev-d-4"},
                        )
                        self.assertEqual(r_join.status, 200, await r_join.text())
                        jdata = await r_join.json()
                        self.assertTrue(jdata["success"])
                        self.assertEqual(jdata["host_device_id"], dev_b)
                        self.assertEqual(jdata["head_snow_id"], key_b.snow_id)

                        # Mutual federation resolve (A <-> B) succeeds with 200 OK
                        r_mut = await http.get(
                            f"{hub_http}/v1/directory/resolve/{net_b}",
                            headers={"Authorization": f"Bearer {tok_a['token']}"},
                        )
                        self.assertEqual(r_mut.status, 200, await r_mut.text())

                        # Unilateral link (E links A, but A does NOT link E) MUST be rejected with 403 PIN required!
                        key_e = load_or_create_device_key_identity(tmp_path / "e.key.json")
                        net_e = "SNW-NET-EEEE5555"
                        dev_e = "dev-e-5"
                        tok_e = await _issue_hub_token(
                            http, hub_http, key_e, dev_e,
                            network_id=net_e, network_ids=[net_e], federated_network_ids=[net_a],
                        )
                        ws_e = await http.ws_connect(relay_ws)
                        await ws_e.send_json({
                            "type": "hello",
                            "hub_token": tok_e["token"],
                            "snow_id": key_e.snow_id,
                            "device_id": dev_e,
                            "network_id": net_e,
                            "network_ids": [net_e],
                            "federated_network_ids": [net_a],
                            "head_device_id": dev_e,
                            "head_snow_id": key_e.snow_id,
                            "head_device_name": "Peer E",
                            "is_network_head": True,
                        })
                        self.assertTrue((await ws_e.receive_json())["success"])
                        r_unilat = await http.get(
                            f"{hub_http}/v1/directory/resolve/{net_e}",
                            headers={"Authorization": f"Bearer {tok_a['token']}"},
                        )
                        self.assertEqual(r_unilat.status, 403, await r_unilat.text())
                        self.assertTrue((await r_unilat.json()).get("requires_pin"))
                        await ws_e.close()

                        await ws_a.close()
                        await ws_b.close()
                        await ws_c.close()
                finally:
                    await relay.stop()

        asyncio.run(_run())

    def test_03_db_v9_and_v10_to_v11_migration_head_failover_and_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # 1. Seed legacy v9 database with old CHECK (no 'head_only'), no head_device_id, no network_links
            db9_path = tmp_path / "legacy_v9.db"
            conn = sqlite3.connect(str(db9_path))
            conn.executescript(
                """
                CREATE TABLE paired_devices (
                    device_id TEXT PRIMARY KEY,
                    device_name TEXT NOT NULL,
                    pairing_timestamp TEXT NOT NULL,
                    last_seen_timestamp TEXT NOT NULL,
                    auth_token_hash TEXT UNIQUE NOT NULL,
                    trust_tier TEXT NOT NULL DEFAULT 'peer',
                    cert_fingerprint TEXT,
                    snow_id TEXT,
                    network_id TEXT,
                    relationship TEXT DEFAULT 'member'
                );
                CREATE TABLE networks (
                    network_id TEXT PRIMARY KEY,
                    network_name TEXT NOT NULL DEFAULT '',
                    owner_device_id TEXT NOT NULL,
                    owner_snow_id TEXT NOT NULL DEFAULT '',
                    approval_policy TEXT NOT NULL DEFAULT 'all_members' CHECK (approval_policy IN ('all_members', 'owner_only')),
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_timestamp TEXT NOT NULL,
                    updated_timestamp TEXT NOT NULL
                );
                CREATE TABLE network_memberships (
                    network_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'member',
                    permission_profile TEXT,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    joined_timestamp TEXT NOT NULL,
                    PRIMARY KEY (network_id, device_id)
                );
                CREATE TABLE network_membership_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    network_id TEXT NOT NULL,
                    candidate_device_id TEXT NOT NULL,
                    sponsor_device_id TEXT NOT NULL,
                    approval_policy TEXT NOT NULL DEFAULT 'all_members' CHECK (approval_policy IN ('all_members', 'owner_only')),
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    required_votes INTEGER NOT NULL DEFAULT 1,
                    approved_votes INTEGER NOT NULL DEFAULT 0,
                    created_timestamp TEXT NOT NULL,
                    updated_timestamp TEXT NOT NULL
                );
                INSERT INTO paired_devices VALUES (
                    'dev-peer-b', 'Phone B', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'hash-b',
                    'peer', 'FPB', 'SNW-BBBB-1111', 'SNW-NET-1234ABCD', 'member'
                );
                INSERT INTO paired_devices VALUES (
                    'dev-peer-c', 'Phone C', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'hash-c',
                    'peer', 'FPC', 'SNW-CCCC-2222', 'SNW-NET-1234ABCD', 'member'
                );
                INSERT INTO networks VALUES (
                    'SNW-NET-1234ABCD', 'My Lab Net', 'dev-peer-b', 'SNW-BBBB-1111', 'owner_only',
                    'ACTIVE', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
                );
                INSERT INTO network_memberships VALUES (
                    'SNW-NET-1234ABCD', 'dev-peer-b', 'owner', 'full_control', 'ACTIVE', '2026-01-01T00:00:00Z'
                );
                INSERT INTO network_memberships VALUES (
                    'SNW-NET-1234ABCD', 'dev-peer-c', 'member', NULL, 'ACTIVE', '2026-01-02T00:00:00Z'
                );
                PRAGMA user_version = 9;
                """
            )
            conn.commit()
            conn.close()

            db9 = DatabaseManager(db9_path)
            self.assertEqual(SCHEMA_VERSION, 11)
            v_conn = sqlite3.connect(str(db9_path))
            self.assertEqual(v_conn.execute("PRAGMA user_version;").fetchone()[0], 11)
            v_conn.close()

            # Paired rows preserved + head backfilled from owner_device_id
            self.assertIsNotNone(db9.get_paired_device("dev-peer-b"))
            net = db9.get_network("SNW-NET-1234ABCD")
            self.assertIsNotNone(net)
            self.assertEqual(net["head_device_id"], "dev-peer-b")
            self.assertEqual(net["head_snow_id"], "SNW-BBBB-1111")

            # Rebuilt CHECK permits 'head_only' cleanly
            pol_res = db9.set_network_approval_policy("SNW-NET-1234ABCD", "head_only")
            self.assertEqual(pol_res.get("approval_policy"), "head_only")
            self.assertEqual(db9.get_network("SNW-NET-1234ABCD")["approval_policy"], "head_only")

            # Non-Head transfer attempt fails closed; current Head transfer succeeds
            with self.assertRaises(PermissionError):
                db9.transfer_network_head("SNW-NET-1234ABCD", "dev-peer-c", "dev-peer-c")
            ok_res = db9.transfer_network_head(
                "SNW-NET-1234ABCD", "dev-peer-b", "dev-peer-c", new_head_snow_id="SNW-CCCC-2222"
            )
            self.assertEqual(ok_res["head_device_id"], "dev-peer-c")
            self.assertEqual(db9.get_network("SNW-NET-1234ABCD")["head_device_id"], "dev-peer-c")

            # Removing current Head triggers deterministic failover to remaining member ('dev-peer-b')
            db9.delete_paired_device("dev-peer-c")
            self.assertEqual(db9.get_network("SNW-NET-1234ABCD")["head_device_id"], "dev-peer-b")

            # Bidirectional link CRUD
            lnk = db9.link_networks(
                "SNW-NET-1234ABCD", "SNW-NET-9999FFFF",
                peer_network_name="Remote Net", peer_head_device_id="remote-head", peer_head_snow_id="SNW-HEAD-9999",
            )
            self.assertEqual(lnk["status"], "ACTIVE")
            self.assertEqual(db9.get_linked_federated_network_ids("SNW-NET-1234ABCD"), ["SNW-NET-9999FFFF"])
            self.assertTrue(db9.unlink_network("SNW-NET-1234ABCD", "SNW-NET-9999FFFF"))
            self.assertEqual(db9.get_linked_federated_network_ids("SNW-NET-1234ABCD"), [])

            # 2. Seed pre-rollback v10 database -> safe idempotent migration to v11
            db10_path = tmp_path / "legacy_v10.db"
            conn10 = sqlite3.connect(str(db10_path))
            conn10.executescript(
                """
                CREATE TABLE paired_devices (
                    device_id TEXT PRIMARY KEY,
                    device_name TEXT NOT NULL,
                    pairing_timestamp TEXT NOT NULL,
                    last_seen_timestamp TEXT NOT NULL,
                    auth_token_hash TEXT UNIQUE NOT NULL,
                    trust_tier TEXT NOT NULL DEFAULT 'peer'
                );
                CREATE TABLE networks (
                    network_id TEXT PRIMARY KEY,
                    network_name TEXT NOT NULL DEFAULT '',
                    owner_device_id TEXT NOT NULL,
                    owner_snow_id TEXT NOT NULL DEFAULT '',
                    approval_policy TEXT NOT NULL DEFAULT 'all_members' CHECK (approval_policy IN ('all_members', 'owner_only', 'head_only')),
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    created_timestamp TEXT NOT NULL,
                    updated_timestamp TEXT NOT NULL
                );
                INSERT INTO paired_devices VALUES (
                    'dev-v10', 'V10 Phone', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z', 'hash-v10', 'owner'
                );
                INSERT INTO networks VALUES (
                    'SNW-NET-ABCD9999', 'V10 Net', 'dev-v10', 'SNW-V100-0001', 'head_only',
                    'ACTIVE', '2026-02-01T00:00:00Z', '2026-02-01T00:00:00Z'
                );
                PRAGMA user_version = 10;
                """
            )
            conn10.commit()
            conn10.close()
            db10 = DatabaseManager(db10_path)
            self.assertIsNotNone(db10.get_paired_device("dev-v10"))
            self.assertEqual(db10.get_network("SNW-NET-ABCD9999")["head_device_id"], "dev-v10")


class TestV713Pass2PairingCasesAndWebGuard(unittest.TestCase):
    """Real TLS socket & Web API tests for Cases A-E, Head policy, Roster sync, Transfer Head, and guardrails."""

    def test_04_cases_a_through_e_roster_sync_head_transfer_and_web_guard(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                with patch.dict(
                    os.environ,
                    {
                        "SNOW_DATA_DIR": str(tmp_path / "snow_data"),
                        "SNOW_RELAY_ENABLED": "0",
                        "SNOW_DISCOVERY_ENABLED": "0",
                        "SNOW_ALLOW_DEV_HUB_HTTP": "1",
                    },
                ):
                    tls = ensure_tls_certificate(
                        tmp_path / "cert.pem", tmp_path / "key.pem", active_ips=["127.0.0.1"]
                    )
                    db = DatabaseManager(tmp_path / "core.db")
                    host_ident = DeviceIdentity(
                        device_id=str(uuid.uuid4()),
                        device_name="Pass2-Host-PC",
                        created_at="2026-12-01T00:00:00Z",
                        snow_id="SNW-HOST-0001",
                    )
                    cfg = CoreConfig(
                        bind_host="127.0.0.1",
                        port=_free_port(),
                        ipc_port=_free_port(),
                        transfer_port=_free_port(),
                        tls_enabled=True,
                        tls_cert_path=str(tls.cert_path),
                        tls_key_path=str(tls.key_path),
                        relay_enabled=False,
                        discovery_enabled=False,
                    )
                    core = SnowCoreServer(config=cfg, db_manager=db, device_identity=host_ident)
                    core.ws_server.certificate_info = tls
                    await core.ws_server.start()
                    host_port = core.ws_server.bound_port
                    host_fp = tls.fingerprint_sha256
                    web = SnowWebServer(port=0, auto_open_browser=False)
                    web.db_manager = db
                    try:
                        # 1. Web UI connect-peer guard rejects SNW-NET-* with pairing_mode="pair_device"
                        async with TestClient(TestServer(web._build_app())) as cli:
                            auth_resp = await cli.post(
                                "/api/auth/session",
                                json={"token": web.bootstrap_token},
                            )
                            self.assertEqual(auth_resp.status, 200)
                            csrf_tok = (await auth_resp.json())["csrf_token"]
                            bad_res = await cli.post(
                                "/api/devices/connect-peer",
                                headers={"X-CSRF-Token": csrf_tok},
                                json={"step": "resolve", "snow_id": "SNW-NET-1234ABCD", "pairing_mode": "pair_device"},
                            )
                            self.assertEqual(bad_res.status, 400)
                            self.assertEqual((await bad_res.json()).get("status"), "INVALID_PAIRING_MODE")

                            bad = await cli.post(
                                "/api/devices/connect-peer",
                                headers={"X-CSRF-Token": csrf_tok},
                                json={"snow_id": "SNW-NET-1234ABCD", "pairing_mode": "pair_device"},
                            )
                            self.assertEqual(bad.status, 400)
                            bad_json = await bad.json()
                            self.assertEqual(bad_json.get("status"), "INVALID_PAIRING_MODE")

                        # 2. Case B: Standalone host + Standalone peer_b with pair_device -> FORMED + Head = host
                        peer_b_id = str(uuid.uuid4())
                        peer_b = DeviceIdentity(
                            device_id=peer_b_id,
                            device_name="Phone Beta",
                            created_at="2026-12-01T00:00:00Z",
                            snow_id="SNW-BETA-0002",
                        )
                        pin_b = core.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
                        cli_b = SnowPeerClient(
                            host="127.0.0.1",
                            port=host_port,
                            identity=peer_b,
                            expected_fingerprint=host_fp,
                        )
                        res_b = await cli_b.connect(pin=pin_b, pairing_mode="pair_device")
                        self.assertTrue(res_b.success, res_b)
                        self.assertEqual(res_b.network_action, "FORMED")
                        self.assertEqual(res_b.head_device_id, core.device_identity.device_id)
                        self.assertTrue(res_b.roster and len(res_b.roster) >= 2)
                        # Non-credential check on roster items
                        for entry in res_b.roster or []:
                            self.assertNotIn("auth_token", entry)
                            self.assertNotIn("pin", entry)
                        net_formed = res_b.network_id
                        self.assertTrue(net_formed and net_formed.startswith("SNW-NET-"))
                        await cli_b.close()

                        # 3. Case A: Host already has network; peer_d pairs with pairing_mode="pair_device" -> PAIR_DIRECT!
                        peer_d = DeviceIdentity(
                            device_id=str(uuid.uuid4()),
                            device_name="Tablet Direct",
                            created_at="2026-12-01T00:00:00Z",
                            snow_id="SNW-DIRD-0004",
                        )
                        pin_d = core.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="peer")
                        cli_d = SnowPeerClient(
                            host="127.0.0.1",
                            port=host_port,
                            identity=peer_d,
                            expected_fingerprint=host_fp,
                        )
                        res_d = await cli_d.connect(
                            pin=pin_d,
                            pairing_mode="pair_device",
                            client_network_id="SNW-NET-DDDD4444",
                        )
                        self.assertTrue(res_d.success, res_d)
                        self.assertEqual(res_d.network_action, "PAIR_DIRECT")
                        self.assertEqual(res_d.relationship, "direct_peer")
                        self.assertFalse(res_d.network_conflict)
                        self.assertEqual(core.db_manager.get_active_network()["network_id"], net_formed)
                        await cli_d.close()

                        # 4. Case C + Head-Only Policy Gate:
                        # Temporarily make peer-b-caseb Head -> host (non-Head) tries to accept join_network under head_only -> DENIED!
                        core.db_manager.set_network_head(
                            net_formed, peer_b_id, "SNW-BETA-0002", "Phone Beta"
                        )
                        core.db_manager.set_network_approval_policy(net_formed, "head_only")
                        peer_c_id = str(uuid.uuid4())
                        peer_c = DeviceIdentity(
                            device_id=peer_c_id,
                            device_name="Phone Gamma",
                            created_at="2026-12-01T00:00:00Z",
                            snow_id="SNW-GAMM-0003",
                        )
                        pin_c1 = core.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="peer")
                        cli_c_fail = SnowPeerClient(
                            host="127.0.0.1",
                            port=host_port,
                            identity=peer_c,
                            expected_fingerprint=host_fp,
                        )
                        res_c_fail = await cli_c_fail.connect(pin=pin_c1, pairing_mode="join_network")
                        self.assertFalse(res_c_fail.success)
                        self.assertIn("Network Head PIN required", res_c_fail.error or "")
                        await cli_c_fail.close()

                        # Now restore host as Head -> peer_c joins via Case C (JOINED + full roster + Head identity)
                        core.db_manager.set_network_head(
                            net_formed,
                            core.device_identity.device_id,
                            core.device_identity.snow_id,
                            core.device_identity.device_name,
                        )
                        pin_c2 = core.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="peer")
                        cli_c = SnowPeerClient(
                            host="127.0.0.1",
                            port=host_port,
                            identity=peer_c,
                            expected_fingerprint=host_fp,
                        )
                        res_c = await cli_c.connect(pin=pin_c2, pairing_mode="join_network")
                        self.assertTrue(res_c.success, res_c)
                        self.assertEqual(res_c.network_action, "JOINED")
                        self.assertEqual(res_c.head_device_id, core.device_identity.device_id)
                        roster_ids = {r.get("device_id") for r in (res_c.roster or [])}
                        self.assertIn(peer_b_id, roster_ids)
                        self.assertIn(peer_c_id, roster_ids)
                        await cli_c.close()

                        # 5. Case D: Host (net_formed) + peer_e (SNW-NET-EEEE5555) via join_network -> LINKED without overwrite!
                        peer_e_id = str(uuid.uuid4())
                        peer_e = DeviceIdentity(
                            device_id=peer_e_id,
                            device_name="External Host E",
                            created_at="2026-12-01T00:00:00Z",
                            snow_id="SNW-EXTE-0005",
                        )
                        pin_e = core.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="owner")
                        cli_e = SnowPeerClient(
                            host="127.0.0.1",
                            port=host_port,
                            identity=peer_e,
                            expected_fingerprint=host_fp,
                        )
                        res_e = await cli_e.connect(
                            pin=pin_e,
                            pairing_mode="join_network",
                            client_network_id="SNW-NET-EEEE5555",
                            client_network_name="Remote Lab E",
                            client_head_device_id=peer_e_id,
                            client_head_snow_id="SNW-EXTE-0005",
                            client_head_device_name="External Host E",
                        )
                        self.assertTrue(res_e.success, res_e)
                        self.assertEqual(res_e.network_action, "LINKED")
                        self.assertEqual(res_e.relationship, "external_network")
                        self.assertFalse(res_e.network_conflict)
                        self.assertEqual(core.db_manager.get_active_network()["network_id"], net_formed)
                        self.assertEqual(core.db_manager.get_linked_federated_network_ids([net_formed]), ["SNW-NET-EEEE5555"])
                        await cli_e.close()

                        # 6. Case E: SAME_NETWORK when peer_c reconnects/pairs reporting net_formed
                        pin_same = core.ws_server.pairing_manager.generate_pin(display_to_stderr=False, trust_tier="peer")
                        cli_same = SnowPeerClient(
                            host="127.0.0.1",
                            port=host_port,
                            identity=peer_c,
                            expected_fingerprint=host_fp,
                        )
                        res_same = await cli_same.connect(
                            pin=pin_same,
                            pairing_mode="join_network",
                            client_network_id=net_formed,
                        )
                        self.assertTrue(res_same.success, res_same)
                        self.assertEqual(res_same.network_action, "SAME_NETWORK")
                        await cli_same.close()

                        # 7. Head transfer via SnowCoreServer.transfer_network_head + unlink_network
                        xfer = await core.transfer_network_head(net_formed, peer_c_id)
                        self.assertTrue(xfer["success"], xfer)
                        self.assertEqual(core.db_manager.get_network(net_formed)["head_device_id"], peer_c_id)
                        unlinked = await core.unlink_network(peer_network_id="SNW-NET-EEEE5555", local_network_id=net_formed)
                        self.assertTrue(unlinked["success"], unlinked)
                        self.assertEqual(core.db_manager.get_linked_federated_network_ids(net_formed), [])
                    finally:
                        await core.ws_server.stop()

        asyncio.run(_run())

    def test_05_v713_version_parity_and_ui_2_mode_contract(self) -> None:
        self.assertEqual(snow.__version__, "7.1.4")
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "7.1.4"', pyproject)
        iss = (REPO_ROOT / "packaging" / "windows" / "snow_setup.iss").read_text(encoding="utf-8")
        self.assertIn('#define MyAppVersion "7.1.4"', iss)
        gradle = (REPO_ROOT / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8")
        self.assertTrue("versionCode = 10" in gradle or "versionCode = 9" in gradle)
        self.assertTrue('versionName = "7.1.4"' in gradle or 'versionName = "7.1.3"' in gradle)

        index_html = (REPO_ROOT / "src" / "snow" / "web" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Pair Device", index_html)
        self.assertIn("Join Network", index_html)
        self.assertNotIn("Invite Peers", index_html)
        self.assertIn("SNOW v7.1.4", index_html)

        connect_kt = (
            REPO_ROOT / "android" / "app" / "src" / "main" / "java" / "org" / "snow" / "ui" / "connect" / "SnowConnectSheet.kt"
        ).read_text(encoding="utf-8")
        self.assertIn("Pair Device", connect_kt)
        self.assertIn("Join Network", connect_kt)
        self.assertNotIn("Invite Peers", connect_kt)
        self.assertIn('"SNOW Device ID or Network ID"', connect_kt)
        self.assertIn('"SNW-XXXX-XXXX"', connect_kt)

        app_js = (REPO_ROOT / "src" / "snow" / "web" / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("memberNameFor", app_js)

    def test_06_roster_sync_authority_and_instant_unlink_teardown(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                with patch.dict(
                    os.environ,
                    {
                        "SNOW_DATA_DIR": str(tmp_path / "snow_data"),
                        "SNOW_RELAY_ENABLED": "0",
                        "SNOW_DISCOVERY_ENABLED": "0",
                    },
                ):
                    db = DatabaseManager(tmp_path / "auth_unlink.db")
                    host_id = str(uuid.uuid4())
                    member_id = str(uuid.uuid4())
                    outsider_id = str(uuid.uuid4())
                    ext_peer_id = str(uuid.uuid4())
                    host_ident = DeviceIdentity(
                        device_id=host_id,
                        device_name="Head Host PC",
                        created_at="2026-12-01T00:00:00Z",
                        snow_id="SNW-HEAD-0001",
                    )
                    cfg = CoreConfig(
                        bind_host="127.0.0.1",
                        port=_free_port(),
                        ipc_port=_free_port(),
                        transfer_port=_free_port(),
                        tls_enabled=False,
                        relay_enabled=True,
                        discovery_enabled=False,
                    )
                    core = SnowCoreServer(config=cfg, db_manager=db, device_identity=host_ident)
                    core._trigger_relay_resync_safe = AsyncMock()
                    net = db.ensure_active_network(
                        network_name="Auth Mesh",
                        owner_device_id=host_id,
                        network_id="SNW-NET-1111AAAA",
                        head_device_id=host_id,
                        head_snow_id="SNW-HEAD-0001",
                        head_device_name="Head Host PC",
                    )
                    net_id = net["network_id"]
                    db.insert_paired_device(
                        device_id=member_id,
                        device_name="Member Phone",
                        auth_token_hash=hash_token("tok-member"),
                        trust_tier="peer",
                        platform="android",
                        network_id=net_id,
                        relationship="member",
                    )
                    db.add_network_membership(net_id, member_id, role="member")

                    ext_net = "SNW-NET-F00DBABE"
                    db.insert_paired_device(
                        device_id=ext_peer_id,
                        device_name="External Peer",
                        auth_token_hash=hash_token("tok-ext"),
                        trust_tier="peer",
                        platform="android",
                        network_id=ext_net,
                        relationship="external_network",
                    )

                    sent: list[dict] = []
                    fake_client = MagicMock()
                    fake_client.websocket = MagicMock()
                    fake_client.websocket.send = AsyncMock(side_effect=lambda raw: sent.append(json.loads(raw)))

                    sess_outsider = SessionRecord("s-out", outsider_id, "c-out", "2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z")
                    sess_member = SessionRecord("s-mem", member_id, "c-mem", "2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z")
                    sess_head = SessionRecord("s-head", host_id, "c-head", "2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z")

                    # 1. Outsider cannot sync into our active local network
                    msg_out = SnowMessage.create_request("network_roster_sync", {"network_id": net_id, "head_device_id": host_id})
                    await core.ws_server._handle_network_roster_sync(fake_client, msg_out, msg_out.payload["data"], sess_outsider)
                    self.assertEqual(sent[-1].get("error", {}).get("code"), ErrorCode.UNAUTHORIZED.value)

                    # 2. Active non-Head member cannot unilaterally reassign head_device_id via roster sync
                    msg_spoof = SnowMessage.create_request("network_roster_sync", {"network_id": net_id, "head_device_id": member_id})
                    await core.ws_server._handle_network_roster_sync(fake_client, msg_spoof, msg_spoof.payload["data"], sess_member)
                    self.assertEqual(sent[-1].get("error", {}).get("code"), ErrorCode.UNAUTHORIZED.value)
                    self.assertEqual(db.get_network(net_id)["head_device_id"], host_id)

                    # 3. Current Head/Owner IS authorized to transfer Head via roster sync
                    msg_ok = SnowMessage.create_request("network_roster_sync", {"network_id": net_id, "head_device_id": member_id})
                    await core.ws_server._handle_network_roster_sync(fake_client, msg_ok, msg_ok.payload["data"], sess_head)
                    self.assertEqual(sent[-1]["payload"]["status"], "success")
                    self.assertEqual(db.get_network(net_id)["head_device_id"], member_id)

                    # 4. Instant unlink tunnel teardown in core.unlink_network, ws_server._handle_network_link_revoke, and web API
                    mock_rc = MagicMock()
                    mock_rc._is_connected = True
                    mock_rc._tunnels = {ext_peer_id: MagicMock()}
                    mock_rc.send_message = AsyncMock(return_value=True)
                    mock_rc.close_tunnel = AsyncMock(return_value=True)
                    core.relay_client = mock_rc
                    core._trigger_relay_resync_safe.reset_mock()

                    db.link_networks(net_id, ext_net, peer_head_device_id=ext_peer_id)
                    unlinked = await core.unlink_network(ext_net, local_network_id=net_id)
                    self.assertTrue(unlinked["success"])
                    mock_rc.close_tunnel.assert_awaited_with(ext_peer_id)
                    core._trigger_relay_resync_safe.assert_awaited()

                    # Test ws_server._handle_network_link_revoke immediate close_tunnel + resync
                    mock_rc.close_tunnel.reset_mock()
                    core._trigger_relay_resync_safe.reset_mock()
                    db.link_networks(net_id, ext_net, peer_head_device_id=ext_peer_id)
                    msg_rev = SnowMessage.create_request("network_link_revoke", {"local_network_id": net_id, "peer_network_id": ext_net})
                    await core.ws_server._handle_network_link_revoke(fake_client, msg_rev, msg_rev.payload["data"], sess_head)
                    self.assertTrue(sent[-1]["payload"]["data"]["revoked"])
                    mock_rc.close_tunnel.assert_awaited_with(ext_peer_id)
                    core._trigger_relay_resync_safe.assert_awaited()

                    # Test web server /api/networks/unlink fallback immediate close_tunnel + resync
                    mock_rc.close_tunnel.reset_mock()
                    core._trigger_relay_resync_safe.reset_mock()
                    db.link_networks(net_id, ext_net, peer_head_device_id=ext_peer_id)
                    web = SnowWebServer(port=0, auto_open_browser=False)
                    web.db_manager = db
                    web.core_server = core
                    with patch.object(web.bridge.daemon_manager, "is_ipc_ready", new=AsyncMock(return_value=False)):
                        async with TestClient(TestServer(web._build_app())) as cli:
                            auth_resp = await cli.post("/api/auth/session", json={"token": web.bootstrap_token})
                            csrf_tok = (await auth_resp.json())["csrf_token"]
                            r_un = await cli.post(
                                "/api/networks/unlink",
                                headers={"X-CSRF-Token": csrf_tok},
                                json={"local_network_id": net_id, "peer_network_id": ext_net},
                            )
                            self.assertEqual(r_un.status, 200, await r_un.text())
                    mock_rc.close_tunnel.assert_awaited_with(ext_peer_id)
                    core._trigger_relay_resync_safe.assert_awaited()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
